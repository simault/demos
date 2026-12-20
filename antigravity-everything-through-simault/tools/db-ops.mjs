#!/usr/bin/env node
/**
 * Local CLI / Ops DB tool demonstrating zero-SDK secret injection via `simault run`.
 *
 * This script has NO `.env` file and NO hardcoded credentials.
 * It expects `OPS_DB_TOKEN` to be injected into process.env exclusively by `simault run`,
 * and verifies that Simault's own private/admin keys were stripped from its environment.
 *
 * Modes:
 *   node tools/db-ops.mjs          Single authenticated status check against Ops DB API (:19105)
 *   node tools/db-ops.mjs --watch  Long-running worker (exits on SIGTERM when `simault run`
 *                                  detects revocation/suspension within ~1s)
 */

const OPSDB_PORT = Number(process.env.DEMO_OPSDB_PORT || 19105);
const token = process.env.OPS_DB_TOKEN || "";
const watchMode = process.argv.includes("--watch");

// Confirm `simault run` stripped Simault's own credentials from child env.
const leakedSimaultEnv = ["SIMAULT_PRIVATE_KEY", "SIMAULT_ADMIN_KEY", "VAULT_ADMIN_API_KEY"].filter(
  (k) => Boolean(process.env[k])
);

if (!token) {
  console.error(
    "ERROR: OPS_DB_TOKEN is not set. Never store static secrets in .env — run this tool via `simault run`."
  );
  process.exit(2);
}

async function pingOpsDb() {
  const res = await fetch(`http://127.0.0.1:${OPSDB_PORT}/v1/status`, {
    headers: { "X-Ops-Token": token },
    signal: AbortSignal.timeout(5000),
  });
  const data = await res.json();
  if (!res.ok) {
    console.error(`Ops DB refused request (HTTP ${res.status}):`, JSON.stringify(data));
    process.exit(1);
  }
  console.log(
    JSON.stringify(
      {
        ok: true,
        simaultCredentialsStrippedFromChildEnv: leakedSimaultEnv.length === 0,
        opsDb: data,
      },
      null,
      2
    )
  );
}

await pingOpsDb();

if (watchMode) {
  process.on("SIGTERM", () => {
    console.error("[db-ops] Received SIGTERM from simault run (access revoked/suspended) — shutting down.");
    process.exit(0);
  });
  setInterval(() => {
    pingOpsDb().catch(() => {});
  }, 5000);
}
