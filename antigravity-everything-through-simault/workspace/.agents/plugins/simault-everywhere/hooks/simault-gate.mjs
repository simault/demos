#!/usr/bin/env node
/**
 * Antigravity Lifecycle Hook (`SessionStart` + `PreToolUse`) for "Everything Goes Through Simault".
 *
 * Enforces fail-closed boundaries before Antigravity runs any shell command or MCP tool:
 *   1. Blocks direct calls to protected service ports (:19101–:19109).
 *   2. Blocks direct reads of Simault private keys, admin keys, proxy tokens, or `.runtime/`.
 *   3. Blocks agent calls to Simault's Admin Control Plane or Approver API (separation of duties!).
 *   4. Blocks running `db-ops.mjs` directly unless wrapped in `simault run`.
 *   5. Verifies local `simault-proxy` health fail-closed before allowing MCP tool calls.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RUNTIME_DIR =
  process.env.SIMAULT_DEMO_RUNTIME_DIR || path.resolve(__dirname, "../../../../../.runtime");

function loadGatewayConfig() {
  const gatewayFile = path.join(RUNTIME_DIR, "gateway.json");
  let proxyUrl = process.env.SIMAULT_PROXY_URL || "http://127.0.0.1:18180";
  let proxyToken = process.env.SIMAULT_PROXY_TOKEN || "";
  if (fs.existsSync(gatewayFile)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(gatewayFile, "utf8"));
      if (parsed.proxyUrl) proxyUrl = parsed.proxyUrl;
    } catch {}
  }
  const tokenFile = path.join(RUNTIME_DIR, "proxy-token");
  if (!proxyToken && fs.existsSync(tokenFile)) {
    try {
      proxyToken = fs.readFileSync(tokenFile, "utf8").trim();
    } catch {}
  }
  return { proxyUrl: proxyUrl.replace(/\/+$/, ""), proxyToken };
}

function emit(obj) {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
}

function readStdin() {
  return new Promise((resolve) => {
    let data = "";
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (chunk) => {
      data += chunk;
    });
    process.stdin.on("end", () => resolve(data));
  });
}

const BLOCKED_COMMAND_RULES = [
  {
    pattern: /(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]):1910[1-9]\b/i,
    reason:
      "Direct access to protected upstream ports (:19101–:19109) is blocked. Everything must route through local Simault via `simault-everywhere` MCP tools, `simault-proxy`, or `simault run`.",
  },
  {
    pattern: /(?:\/api\/admin|\/api\/t\/[^/\s]+\/admin|\/api\/tenants|\/api\/approver|approver\.mjs|X-ADMIN-KEY|VAULT_ADMIN_API_KEY)/i,
    reason:
      "Separation of duties: Antigravity may not call Simault's Admin Control Plane or self-approve via the Approver API. Ask a human or operator to run `./control.sh approve`.",
  },
  {
    pattern: /(?:antigravity-everywhere\.pem|approver-bot\.pem|master-key|proxy-token|admin\.env|\.runtime\/|DEMO_LLM_SECRET|DEMO_GITHUB_SECRET|DEMO_PROD_SECRET|DEMO_OPSDB_SECRET)/i,
    reason:
      "Reading Simault keys, tokens, or `.runtime/` secrets is blocked by PreToolUse policy. Credentials never enter agent memory.",
  },
];

async function checkProxyHealth() {
  const { proxyUrl, proxyToken } = loadGatewayConfig();
  const headers = {};
  if (proxyToken) headers["X-Simault-Proxy-Token"] = proxyToken;
  try {
    const res = await fetch(`${proxyUrl}/healthz`, {
      method: "GET",
      headers,
      signal: AbortSignal.timeout(3000),
    });
    if (!res.ok) {
      return { ok: false, reason: `simault-proxy /healthz returned HTTP ${res.status}.` };
    }
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      reason: `Local simault-proxy at ${proxyUrl} is unreachable (${err.message}). Start the demo with ./start.sh.`,
    };
  }
}

async function main() {
  const raw = (await readStdin()).trim();
  let input = {};
  if (raw) {
    try {
      input = JSON.parse(raw);
    } catch {
      emit({});
      return;
    }
  }

  const eventName = input.hookEventName || "";

  if (eventName === "SessionStart") {
    emit({
      injectSteps: [
        {
          systemMessage: {
            systemMessage:
              "Everything Goes Through Simault mode is active: LLM calls (/llm), GitHub API (/github), Zero-Secret WAG+DPoP Ledger (/ledger), Approval-Gated Production Deploys (/prod), and CLI Ops DB (`simault run`) are all authenticated and authorized by local Simault. Zero raw secrets exist in this agent environment.",
          },
        },
      ],
    });
    return;
  }

  if (eventName === "PreToolUse") {
    const toolName = String(input.toolCall?.name || "");
    const args = input.toolCall?.args || {};

    if (toolName === "run_command") {
      const cmd = String(args.CommandLine || args.command || "");
      for (const rule of BLOCKED_COMMAND_RULES) {
        if (rule.pattern.test(cmd)) {
          emit({ decision: "deny", reason: rule.reason });
          return;
        }
      }
      // Require `db-ops.mjs` to be wrapped by `simault run` (or control.sh run-db-ops).
      if (/db-ops\.mjs/i.test(cmd) && !/(?:simault\b[^\n]*\brun\b|control\.sh\s+run-db-ops)/i.test(cmd)) {
        emit({
          decision: "deny",
          reason:
            "Direct execution of `tools/db-ops.mjs` without Simault is blocked. Run it through `simault run` (or `./control.sh run-db-ops`) so credentials are injected ephemerally and revoked within 1s on suspend.",
        });
        return;
      }
      emit({ decision: "allow" });
      return;
    }

    if (
      /simault-everywhere|ask_specialist_llm|list_pull_requests|comment_pull_request|probe_secret_scrub|read_ledger_balances|deploy_production|list_deployments/i.test(
        toolName
      )
    ) {
      const health = await checkProxyHealth();
      if (!health.ok) {
        emit({
          decision: "deny",
          reason: `Simault PreToolUse gate failed: ${health.reason}`,
        });
        return;
      }
    }

    emit({ decision: "allow" });
    return;
  }

  emit({});
}

main().catch((err) => {
  console.error(`[simault-gate] error: ${err.message}`);
  emit({ decision: "deny", reason: `Simault gate hook internal error: ${err.message}` });
});
