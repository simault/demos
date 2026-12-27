#!/usr/bin/env node
/**
 * Zero-dependency stdio MCP server (`simault-everywhere`) for Google Antigravity.
 *
 * Holds ZERO upstream API keys, ZERO OAuth client secrets, and ZERO Simault keys.
 * Routes every tool through local `simault-proxy` (127.0.0.1:18180) covering:
 *   - /llm/*     (OpenAI-compatible specialist LLM with Bearer injection + echo scrub)
 *   - /github/*  (SCM API with Bearer injection + method allowlist + echo scrub)
 *   - /ledger/*  (Zero-secret microservice with Simault WAG Role B ES256 + RFC 9449 DPoP)
 *   - /prod/*    (Production Deploy API gated by Simault Access Grants)
 */

import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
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

async function callProxy(method, routePath, bodyObj = undefined) {
  const { proxyUrl, proxyToken } = loadGatewayConfig();
  const headers = { Accept: "application/json" };
  if (proxyToken) headers["X-Simault-Proxy-Token"] = proxyToken;
  let body;
  if (bodyObj !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(bodyObj);
  }

  let res;
  try {
    res = await fetch(`${proxyUrl}${routePath}`, {
      method,
      headers,
      body,
      signal: AbortSignal.timeout(15_000),
    });
  } catch (err) {
    return {
      ok: false,
      status: 0,
      text: `Cannot reach local simault-proxy at ${proxyUrl}: ${err.message}. Start the demo with ./start.sh`,
    };
  }

  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {}

  return {
    ok: res.ok,
    status: res.status,
    accessRequestId: res.headers.get("simault-access-request") || json?.requestId || null,
    traceId: res.headers.get("x-trace-id") || res.headers.get("traceparent") || null,
    json,
    text,
  };
}

const TOOLS = [
  {
    name: "simault_status",
    description:
      "Check health of local simault-proxy and list all Simault-governed routes (LLM, GitHub, WAG+DPoP Ledger, Approval-Gated Prod).",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "ask_specialist_llm",
    description:
      "Send a prompt to the protected specialist LLM gateway via Simault-authenticated route POST /llm/v1/chat/completions (Bearer key injected & scrubbed by simault-proxy).",
    inputSchema: {
      type: "object",
      properties: {
        prompt: { type: "string", description: "Prompt to send to the specialist LLM" },
      },
      required: ["prompt"],
      additionalProperties: false,
    },
  },
  {
    name: "list_pull_requests",
    description:
      "List open pull requests from the protected GitHub API via Simault-authenticated route GET /github/v1/pulls.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "comment_pull_request",
    description:
      "Post a review comment on a pull request via POST /github/v1/pulls/{pullNumber}/comments.",
    inputSchema: {
      type: "object",
      properties: {
        pullNumber: { type: "integer", description: "PR number (e.g. 42)" },
        body: { type: "string", description: "Review comment body" },
      },
      required: ["pullNumber", "body"],
      additionalProperties: false,
    },
  },
  {
    name: "probe_secret_scrub",
    description:
      "Call GET /github/v1/echo where the upstream deliberately reflects the injected Bearer token, proving simault-proxy scrubs credentials before Antigravity sees them.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "read_ledger_balances",
    description:
      "Read account balances from the zero-secret Ledger microservice via GET /ledger/v1/ledger/balances. Authenticated using Simault WAG Role B ES256 + RFC 9449 DPoP verified against Simault JWKS (zero static secrets).",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "list_deployments",
    description:
      "List production deployments via GET /prod/v1/deployments. Gated by a Simault Access Grant approval policy.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "deploy_production",
    description:
      "Trigger a production deployment via POST /prod/v1/deployments. Returns 403 approval_required with a Simault requestId until approved by the WAG DPoP approver-bot (`./control.sh approve`).",
    inputSchema: {
      type: "object",
      properties: {
        service: { type: "string", description: "Service name (e.g. checkout-service)" },
        version: { type: "string", description: "Release version (e.g. v0.1.0)" },
      },
      required: ["service", "version"],
      additionalProperties: false,
    },
  },
];

function formatResult(res, routeLabel) {
  if (res.ok) {
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              routedThrough: "simault-proxy",
              route: routeLabel,
              httpStatus: res.status,
              traceId: res.traceId,
              data: res.json ?? res.text,
            },
            null,
            2
          ),
        },
      ],
    };
  }

  let guidance = "Request refused by simault-proxy.";
  if (res.status === 403 && (res.json?.error === "approval_required" || res.accessRequestId)) {
    guidance =
      `Simault requires an Access Grant approval before releasing this credential (requestId=${res.accessRequestId || "pending"}). ` +
      `Ask an approver to grant it via \`./control.sh approve ${res.accessRequestId || "latest"}\`, then retry.`;
  } else if (res.status === 403) {
    guidance =
      "Authorization DENIED by local Simault (policy denied or agent suspended via 1-second kill switch). " +
      "An operator can restore access with `./control.sh resume`.";
  } else if (res.status === 405) {
    guidance = "Blocked by simault-proxy method/path allowlist.";
  }

  return {
    isError: true,
    content: [
      {
        type: "text",
        text: JSON.stringify(
          {
            routedThrough: "simault-proxy",
            route: routeLabel,
            httpStatus: res.status,
            authorized: false,
            approvalRequired: res.json?.error === "approval_required" || Boolean(res.accessRequestId),
            requestId: res.accessRequestId,
            guidance,
            response: res.json ?? res.text,
          },
          null,
          2
        ),
      },
    ],
  };
}

async function handleToolCall(name, args = {}) {
  switch (name) {
    case "simault_status": {
      const { proxyUrl } = loadGatewayConfig();
      const res = await callProxy("GET", "/healthz");
      return {
        isError: !res.ok,
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                proxyUrl,
                healthy: res.ok,
                httpStatus: res.status,
                planes: [
                  { route: "/llm/*", auth: "Simault CSFLE Bearer secret + echo scrub" },
                  { route: "/github/*", auth: "Simault CSFLE Bearer secret + method allowlist + echo scrub" },
                  { route: "/ledger/*", auth: "Simault WAG Role B ES256 + RFC 9449 DPoP (0 static secrets)" },
                  { route: "/prod/*", auth: "Simault Access Grant approval policy (403 until approver-bot grants)" },
                  { cli: "simault run -- tools/db-ops.mjs", auth: "Ephemeral env injection + 1s auto-kill on suspend" },
                ],
                rawHealth: res.json ?? res.text,
              },
              null,
              2
            ),
          },
        ],
      };
    }

    case "ask_specialist_llm": {
      const res = await callProxy("POST", "/llm/v1/chat/completions", {
        model: "simault-demo-specialist-1",
        messages: [{ role: "user", content: String(args.prompt || "") }],
      });
      return formatResult(res, "POST /llm/v1/chat/completions");
    }

    case "list_pull_requests": {
      const res = await callProxy("GET", "/github/v1/pulls");
      return formatResult(res, "GET /github/v1/pulls");
    }

    case "comment_pull_request": {
      const num = Number(args.pullNumber);
      if (!Number.isInteger(num) || num <= 0) {
        return { isError: true, content: [{ type: "text", text: "pullNumber must be a positive integer." }] };
      }
      const res = await callProxy("POST", `/github/v1/pulls/${num}/comments`, {
        body: String(args.body || ""),
      });
      return formatResult(res, `POST /github/v1/pulls/${num}/comments`);
    }

    case "probe_secret_scrub": {
      const res = await callProxy("GET", "/github/v1/echo");
      return formatResult(res, "GET /github/v1/echo");
    }

    case "read_ledger_balances": {
      const res = await callProxy("GET", "/ledger/v1/ledger/balances");
      return formatResult(res, "GET /ledger/v1/ledger/balances (WAG Role B + DPoP)");
    }

    case "list_deployments": {
      const res = await callProxy("GET", "/prod/v1/deployments");
      return formatResult(res, "GET /prod/v1/deployments (Access Grant gated)");
    }

    case "deploy_production": {
      const res = await callProxy("POST", "/prod/v1/deployments", {
        service: String(args.service || "checkout-service"),
        version: String(args.version || "v0.1.0"),
      });
      return formatResult(res, "POST /prod/v1/deployments (Access Grant gated)");
    }

    default:
      return { isError: true, content: [{ type: "text", text: `Unknown tool: ${name}` }] };
  }
}

function sendMessage(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

async function handleRequest(req) {
  if (!req || req.jsonrpc !== "2.0") return;
  const hasId = Object.prototype.hasOwnProperty.call(req, "id") && req.id !== undefined;

  if (req.method === "notifications/initialized") return;

  if (req.method === "initialize") {
    if (!hasId) return;
    return sendMessage({
      jsonrpc: "2.0",
      id: req.id,
      result: {
        protocolVersion: req.params?.protocolVersion || "2025-03-26",
        capabilities: { tools: {} },
        serverInfo: { name: "simault-everywhere", version: "1.0.0" },
      },
    });
  }

  if (req.method === "ping") {
    if (!hasId) return;
    return sendMessage({ jsonrpc: "2.0", id: req.id, result: {} });
  }

  if (req.method === "tools/list") {
    if (!hasId) return;
    return sendMessage({ jsonrpc: "2.0", id: req.id, result: { tools: TOOLS } });
  }

  if (req.method === "tools/call") {
    if (!hasId) return;
    try {
      const result = await handleToolCall(req.params?.name, req.params?.arguments || {});
      return sendMessage({ jsonrpc: "2.0", id: req.id, result });
    } catch (err) {
      return sendMessage({
        jsonrpc: "2.0",
        id: req.id,
        result: { isError: true, content: [{ type: "text", text: `Internal MCP error: ${err.message}` }] },
      });
    }
  }

  if (hasId) {
    sendMessage({
      jsonrpc: "2.0",
      id: req.id,
      error: { code: -32601, message: `Method not found: ${req.method}` },
    });
  }
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    console.error(`[simault-everywhere-mcp] invalid JSON-RPC: ${err.message}`);
    return;
  }
  handleRequest(parsed).catch((err) => {
    console.error(`[simault-everywhere-mcp] error: ${err.message}`);
  });
});
