#!/usr/bin/env bash
# Starts the "Everything Goes Through Simault" demo stack for Google Antigravity (`agy`):
#   1. Connects to an existing local Simault (SIMAULT_URL + VAULT_ADMIN_API_KEY)
#      OR boots local Simault Core + local mongod automatically.
#   2. Generates an ES256 keypair for the WAG DPoP `approver-bot` and starts all 6 local services:
#        :19101 LLM Gateway        (Bearer secret)
#        :19102 GitHub API         (Bearer secret + echo scrub)
#        :19103 Ledger Service     (ZERO static secrets — Simault WAG Role B ES256 + RFC 9449 DPoP)
#        :19104 Prod Deploy API    (X-API-Key gated by Simault Access Grants)
#        :19105 Ops DB API         (X-Ops-Token injected ONLY via `simault run`)
#        :19109 Approver JWKS IdP  (public JWK for `approver-bot`)
#   3. Registers `antigravity-everywhere` (Ed25519), stores 4 CSFLE secrets, registers the
#      `approvers` WAG issuer, starts `simault proxy` (:18180), and switches `/prod` to an
#      Access Grant approval policy.

set -euo pipefail

DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUNTIME_DIR="${DEMO_DIR}/.runtime"
SIMAULT_SIBLING="$(cd "${DEMO_DIR}/../.." && pwd)/simault"

SIMAULT_PORT="${SIMAULT_PORT:-18185}"
SIMAULT_MGMT_PORT="${SIMAULT_MGMT_PORT:-19190}"
MONGO_PORT="${DEMO_MONGO_PORT:-27217}"
PROXY_PORT="${DEMO_PROXY_PORT:-18180}"
LLM_PORT="${DEMO_LLM_PORT:-19101}"
GITHUB_PORT="${DEMO_GITHUB_PORT:-19102}"
LEDGER_PORT="${DEMO_LEDGER_PORT:-19103}"
PROD_PORT="${DEMO_PROD_PORT:-19104}"
OPSDB_PORT="${DEMO_OPSDB_PORT:-19105}"
JWKS_PORT="${DEMO_JWKS_PORT:-19109}"
APP_ID="${DEMO_APP_ID:-antigravity-everywhere}"

if [[ -d "${RUNTIME_DIR}" ]]; then
  "${DEMO_DIR}/stop.sh" --quiet || true
fi

umask 077
mkdir -p "${RUNTIME_DIR}/logs"

# ------------------------------------------------------------------ 1. Locate/build simault CLI
SIMAULT_CLI="${SIMAULT_CLI:-}"
if [[ -z "${SIMAULT_CLI}" ]]; then
  if [[ -x "${SIMAULT_SIBLING}/cli/simault" ]]; then
    SIMAULT_CLI="${SIMAULT_SIBLING}/cli/simault"
  elif command -v simault >/dev/null 2>&1; then
    SIMAULT_CLI="$(command -v simault)"
  elif [[ -d "${SIMAULT_SIBLING}/cli" ]]; then
    echo "[start] Building simault CLI (${SIMAULT_SIBLING}/cli/simault)..."
    (cd "${SIMAULT_SIBLING}/cli" && CGO_ENABLED=0 go build -trimpath -o simault .)
    SIMAULT_CLI="${SIMAULT_SIBLING}/cli/simault"
  else
    echo "error: simault CLI not found. Put 'simault' on PATH or set SIMAULT_CLI=/path/to/simault." >&2
    exit 1
  fi
fi

# ------------------------------------------------------------------ 2. Connect to or boot local Simault
EXTERNAL_SIMAULT="false"
if [[ -n "${SIMAULT_URL:-}" && -n "${VAULT_ADMIN_API_KEY:-}" ]]; then
  if curl -fsS "${SIMAULT_URL%/}/api/auth/time" >/dev/null 2>&1; then
    EXTERNAL_SIMAULT="true"
    SIMAULT_URL="${SIMAULT_URL%/}"
    echo "[start] Using already-running Simault at ${SIMAULT_URL}"
  fi
fi

if [[ "${EXTERNAL_SIMAULT}" == "false" ]]; then
  SIMAULT_URL="http://127.0.0.1:${SIMAULT_PORT}"

  MONGOD_BIN="${MONGOD_BIN:-}"
  if [[ -z "${MONGOD_BIN}" ]]; then
    if command -v mongod >/dev/null 2>&1; then
      MONGOD_BIN="$(command -v mongod)"
    elif [[ -d "${HOME}/.embedmongo" ]]; then
      MONGOD_BIN="$(find "${HOME}/.embedmongo" -name mongod -type f 2>/dev/null | head -n 1 || true)"
    fi
  fi
  if [[ -z "${MONGOD_BIN}" || ! -x "${MONGOD_BIN}" ]]; then
    echo "error: no local Simault configured and no mongod found. Set SIMAULT_URL + VAULT_ADMIN_API_KEY or MONGOD_BIN." >&2
    exit 1
  fi

  SIMAULT_JAR="${SIMAULT_JAR:-$(ls "${SIMAULT_SIBLING}"/target/simault-*.jar 2>/dev/null | head -n 1 || true)}"
  if [[ -z "${SIMAULT_JAR}" || ! -f "${SIMAULT_JAR}" ]]; then
    echo "error: Simault JAR not found. Set SIMAULT_JAR=/path/to/simault.jar or build ${SIMAULT_SIBLING}." >&2
    exit 1
  fi

  rm -rf "${RUNTIME_DIR}/mongo-data"
  mkdir -p "${RUNTIME_DIR}/mongo-data"
  echo "[start] Starting local mongod on 127.0.0.1:${MONGO_PORT}..."
  nohup "${MONGOD_BIN}" \
    --dbpath "${RUNTIME_DIR}/mongo-data" \
    --bind_ip 127.0.0.1 \
    --port "${MONGO_PORT}" \
    --logpath "${RUNTIME_DIR}/logs/mongod.log" \
    </dev/null >/dev/null 2>&1 &
  echo $! > "${RUNTIME_DIR}/mongod.pid"

  for _ in $(seq 1 40); do
    if nc -z 127.0.0.1 "${MONGO_PORT}" >/dev/null 2>&1; then break; fi
    sleep 0.25
  done

  MASTER_KEY_FILE="${RUNTIME_DIR}/master-key.txt"
  openssl rand -out "${MASTER_KEY_FILE}" 96
  chmod 600 "${MASTER_KEY_FILE}"
  VAULT_ADMIN_API_KEY="$(openssl rand -hex 32)"
  VAULT_AUDIT_SIGNING_KEY="$(openssl rand -hex 32)"
  VAULT_METRICS_SCRAPE_TOKEN="$(openssl rand -hex 32)"

  echo "[start] Starting local Simault Core on ${SIMAULT_URL} (WAG + Access Grants + Default-Deny ABAC)..."
  SERVER_PORT="${SIMAULT_PORT}" \
  MANAGEMENT_SERVER_PORT="${SIMAULT_MGMT_PORT}" \
  VAULT_EDITION="core" \
  VAULT_ENVIRONMENT="development" \
  VAULT_MONGODB_URI="mongodb://127.0.0.1:${MONGO_PORT}" \
  VAULT_MONGODB_DATABASE_PREFIX="agyall" \
  VAULT_SECURITY_MASTER_KEY_PATH="${MASTER_KEY_FILE}" \
  VAULT_ADMIN_API_KEY="${VAULT_ADMIN_API_KEY}" \
  VAULT_AUDIT_SIGNING_KEY="${VAULT_AUDIT_SIGNING_KEY}" \
  VAULT_METRICS_SCRAPE_TOKEN="${VAULT_METRICS_SCRAPE_TOKEN}" \
  VAULT_AUTH_AUDIENCE="${SIMAULT_URL}" \
  VAULT_AUTH_TOKEN_BINDING="required" \
  VAULT_POLICY_DEFAULT_ALLOW="false" \
  VAULT_WAG_ENABLED="true" \
  VAULT_WAG_ISSUER_ENABLED="true" \
  VAULT_WAG_PUBLIC_BASE_URL="${SIMAULT_URL}" \
  nohup java -jar "${SIMAULT_JAR}" </dev/null >"${RUNTIME_DIR}/logs/simault.log" 2>&1 &
  echo $! > "${RUNTIME_DIR}/simault.pid"

  READY="false"
  for _ in $(seq 1 80); do
    if curl -fsS "${SIMAULT_URL}/api/auth/time" >/dev/null 2>&1; then
      READY="true"
      break
    fi
    sleep 0.5
  done
  if [[ "${READY}" != "true" ]]; then
    echo "error: Simault failed to start; tail of log:" >&2
    tail -n 30 "${RUNTIME_DIR}/logs/simault.log" >&2 || true
    exit 1
  fi
fi

# ------------------------------------------------------------------ 3. Generate Approver Bot ES256 keypair & start 6 services
node - "${RUNTIME_DIR}" <<'EOF'
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const dir = process.argv[2];
const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
const privPem = privateKey.export({ type: "pkcs8", format: "pem" });
const pubJwk = publicKey.export({ format: "jwk" });
pubJwk.kid = "approver-bot-1";
pubJwk.use = "sig";
pubJwk.alg = "ES256";
fs.writeFileSync(path.join(dir, "approver-bot.pem"), privPem, { mode: 0o600 });
fs.writeFileSync(path.join(dir, "approver-bot.jwk.json"), JSON.stringify(pubJwk, null, 2), { mode: 0o600 });
EOF

DEMO_LLM_SECRET="sk-llm-simault-$(openssl rand -hex 12)"
DEMO_GITHUB_SECRET="ghp_simault_demo_$(openssl rand -hex 12)"
DEMO_PROD_SECRET="prod_deploy_simault_$(openssl rand -hex 12)"
DEMO_OPSDB_SECRET="opsdb_simault_demo_$(openssl rand -hex 12)"

echo "[start] Starting 6 protected local services (:19101 LLM, :19102 GitHub, :19103 WAG+DPoP Ledger, :19104 Prod, :19105 OpsDB, :19109 Approver JWKS)..."
SIMAULT_URL="${SIMAULT_URL}" \
DEMO_LLM_PORT="${LLM_PORT}" \
DEMO_GITHUB_PORT="${GITHUB_PORT}" \
DEMO_LEDGER_PORT="${LEDGER_PORT}" \
DEMO_PROD_PORT="${PROD_PORT}" \
DEMO_OPSDB_PORT="${OPSDB_PORT}" \
DEMO_JWKS_PORT="${JWKS_PORT}" \
DEMO_LLM_SECRET="${DEMO_LLM_SECRET}" \
DEMO_GITHUB_SECRET="${DEMO_GITHUB_SECRET}" \
DEMO_PROD_SECRET="${DEMO_PROD_SECRET}" \
DEMO_OPSDB_SECRET="${DEMO_OPSDB_SECRET}" \
DEMO_APPROVER_PUB_JWK_FILE="${RUNTIME_DIR}/approver-bot.jwk.json" \
nohup node "${DEMO_DIR}/services.mjs" </dev/null >"${RUNTIME_DIR}/logs/services.log" 2>&1 &
echo $! > "${RUNTIME_DIR}/services.pid"

for port in "${LLM_PORT}" "${GITHUB_PORT}" "${LEDGER_PORT}" "${PROD_PORT}" "${OPSDB_PORT}" "${JWKS_PORT}"; do
  for _ in $(seq 1 40); do
    if curl -fsS "http://127.0.0.1:${port}/healthz" >/dev/null 2>&1; then break; fi
    sleep 0.2
  done
done

# ------------------------------------------------------------------ 4. Provision Simault identity, WAG approver issuer, secrets & policies
export SIMAULT_URL
export SIMAULT_ADMIN_KEY="${VAULT_ADMIN_API_KEY}"

"${SIMAULT_CLI}" app delete "${APP_ID}" --yes >/dev/null 2>&1 || true
for pid in agy-llm-read agy-github-read agy-ledger-wag agy-opsdb-read agy-prod-warmup agy-prod-approval; do
  "${SIMAULT_CLI}" policy delete "${pid}" >/dev/null 2>&1 || true
done

echo "[start] Registering WAG issuer 'approvers' (http://127.0.0.1:${JWKS_PORT}) for DPoP approver-bot..."
curl -fsS -X PUT "${SIMAULT_URL}/api/admin/wag/issuers/approvers" \
  -H "X-ADMIN-KEY: ${SIMAULT_ADMIN_KEY}" \
  -H "Content-Type: application/json" \
  -d "{
    \"issuerUri\": \"http://127.0.0.1:${JWKS_PORT}\",
    \"jwksUri\": \"http://127.0.0.1:${JWKS_PORT}/jwks.json\",
    \"allowedSubjects\": [\"approver-bot\"],
    \"allowedScopes\": [\"access_requests:decide\"],
    \"requireDpop\": true,
    \"enabled\": true
  }" >/dev/null

echo "[start] Registering '${APP_ID}' identity in Simault (asymmetric Ed25519 key pair)..."
APP_CREATE_JSON="$("${SIMAULT_CLI}" --json app create "${APP_ID}" \
  --engine stored \
  --description "Google Antigravity — Everything Goes Through Simault")"
REG_TOKEN="$(node -e 'console.log(JSON.parse(process.argv[1]).registrationToken || "")' "${APP_CREATE_JSON}")"
KEY_FILE="${RUNTIME_DIR}/${APP_ID}.pem"
rm -f "${KEY_FILE}"
"${SIMAULT_CLI}" agent register \
  --url "${SIMAULT_URL}" \
  --app "${APP_ID}" \
  --token "${REG_TOKEN}" \
  --out "${KEY_FILE}" >/dev/null
chmod 600 "${KEY_FILE}"

echo "[start] Storing 4 CSFLE-encrypted secrets ('llm', 'github', 'prod', 'opsdb')..."
printf '%s' "${DEMO_LLM_SECRET}"    | "${SIMAULT_CLI}" secret set "${APP_ID}" --name llm >/dev/null
printf '%s' "${DEMO_GITHUB_SECRET}" | "${SIMAULT_CLI}" secret set "${APP_ID}" --name github >/dev/null
printf '%s' "${DEMO_PROD_SECRET}"   | "${SIMAULT_CLI}" secret set "${APP_ID}" --name prod >/dev/null
printf '%s' "${DEMO_OPSDB_SECRET}"  | "${SIMAULT_CLI}" secret set "${APP_ID}" --name opsdb >/dev/null

echo "[start] Configuring default-deny ABAC policies..."
"${SIMAULT_CLI}" policy set --id agy-llm-read    --app "${APP_ID}" --resources "secrets/${APP_ID}/llm"    --actions read --when client=antigravity-everywhere >/dev/null
"${SIMAULT_CLI}" policy set --id agy-github-read --app "${APP_ID}" --resources "secrets/${APP_ID}/github" --actions read --when client=antigravity-everywhere >/dev/null
"${SIMAULT_CLI}" policy set --id agy-ledger-wag  --app "${APP_ID}" --resources "wag/audience/http://127.0.0.1:${LEDGER_PORT}" --actions mint_assertion --when client=antigravity-everywhere >/dev/null
"${SIMAULT_CLI}" policy set --id agy-opsdb-read  --app "${APP_ID}" --resources "secrets/${APP_ID}/opsdb"  --actions read --when client=antigravity-cli >/dev/null
# Temporary warmup policy for /prod so simault-proxy completes startup Warmup; immediately replaced with Approval Policy below.
"${SIMAULT_CLI}" policy set --id agy-prod-warmup --app "${APP_ID}" --resources "secrets/${APP_ID}/prod"   --actions read --when client=antigravity-everywhere >/dev/null

# ------------------------------------------------------------------ 5. Start simault-proxy across all 4 HTTP planes
PROXY_TOKEN="$(openssl rand -hex 24)"
printf '%s' "${PROXY_TOKEN}" > "${RUNTIME_DIR}/proxy-token"
chmod 600 "${RUNTIME_DIR}/proxy-token"

cat > "${RUNTIME_DIR}/proxy.json" <<EOF
{
  "listen": "127.0.0.1:${PROXY_PORT}",
  "app": "${APP_ID}",
  "audience": "${SIMAULT_URL}",
  "key_file": "${KEY_FILE}",
  "revalidate": "1s",
  "revalidate_max_stale": "5s",
  "allow_insecure_http": true,
  "proxy_token": "${PROXY_TOKEN}",
  "access_log": true,
  "metrics": true,
  "context": {
    "client": "antigravity-everywhere"
  },
  "routes": [
    {
      "path": "/llm",
      "upstream": "http://127.0.0.1:${LLM_PORT}",
      "secret": "llm",
      "header": "Authorization",
      "prefix": "Bearer ",
      "methods": ["POST"],
      "allow_paths": ["/v1/chat/completions"]
    },
    {
      "path": "/github",
      "upstream": "http://127.0.0.1:${GITHUB_PORT}",
      "secret": "github",
      "header": "Authorization",
      "prefix": "Bearer ",
      "methods": ["GET", "POST"],
      "allow_paths": ["/v1/pulls", "/v1/pulls/", "/v1/echo"]
    },
    {
      "path": "/ledger",
      "upstream": "http://127.0.0.1:${LEDGER_PORT}",
      "wag_token_url": "http://127.0.0.1:${LEDGER_PORT}/oauth/token",
      "wag_aud": "http://127.0.0.1:${LEDGER_PORT}",
      "wag_scope": "ledger:read",
      "wag_resource": "http://127.0.0.1:${LEDGER_PORT}",
      "wag_dpop": true,
      "methods": ["GET"],
      "allow_paths": ["/v1/ledger/balances"]
    },
    {
      "path": "/prod",
      "upstream": "http://127.0.0.1:${PROD_PORT}",
      "secret": "prod",
      "header": "X-API-Key",
      "prefix": "",
      "methods": ["GET", "POST"],
      "allow_paths": ["/v1/deployments"]
    }
  ]
}
EOF
chmod 600 "${RUNTIME_DIR}/proxy.json"

cat > "${RUNTIME_DIR}/gateway.json" <<EOF
{
  "proxyUrl": "http://127.0.0.1:${PROXY_PORT}",
  "simaultUrl": "${SIMAULT_URL}",
  "appId": "${APP_ID}",
  "llmPort": ${LLM_PORT},
  "githubPort": ${GITHUB_PORT},
  "ledgerPort": ${LEDGER_PORT},
  "prodPort": ${PROD_PORT},
  "opsDbPort": ${OPSDB_PORT},
  "jwksPort": ${JWKS_PORT}
}
EOF

cat > "${RUNTIME_DIR}/admin.env" <<EOF
SIMAULT_URL=${SIMAULT_URL}
SIMAULT_ADMIN_KEY=${VAULT_ADMIN_API_KEY}
SIMAULT_CLI=${SIMAULT_CLI}
DEMO_APP_ID=${APP_ID}
DEMO_KEY_FILE=${KEY_FILE}
DEMO_PROXY_URL=http://127.0.0.1:${PROXY_PORT}
DEMO_LLM_PORT=${LLM_PORT}
DEMO_GITHUB_PORT=${GITHUB_PORT}
DEMO_LEDGER_PORT=${LEDGER_PORT}
DEMO_PROD_PORT=${PROD_PORT}
DEMO_OPSDB_PORT=${OPSDB_PORT}
DEMO_JWKS_PORT=${JWKS_PORT}
DEMO_LLM_SECRET=${DEMO_LLM_SECRET}
DEMO_GITHUB_SECRET=${DEMO_GITHUB_SECRET}
DEMO_PROD_SECRET=${DEMO_PROD_SECRET}
DEMO_OPSDB_SECRET=${DEMO_OPSDB_SECRET}
EOF
chmod 600 "${RUNTIME_DIR}/admin.env"

echo "[start] Starting simault proxy on http://127.0.0.1:${PROXY_PORT} (4 planes: LLM, GitHub, WAG+DPoP Ledger, Prod)..."
nohup "${SIMAULT_CLI}" proxy \
  --url "${SIMAULT_URL}" \
  --config "${RUNTIME_DIR}/proxy.json" </dev/null >"${RUNTIME_DIR}/logs/proxy.log" 2>&1 &
echo $! > "${RUNTIME_DIR}/proxy.pid"

PROXY_READY="false"
for _ in $(seq 1 50); do
  if curl -fsS -H "X-Simault-Proxy-Token: ${PROXY_TOKEN}" "http://127.0.0.1:${PROXY_PORT}/healthz" >/dev/null 2>&1; then
    PROXY_READY="true"
    break
  fi
  sleep 0.25
done
if [[ "${PROXY_READY}" != "true" ]]; then
  echo "error: simault proxy failed to start; tail of log:" >&2
  tail -n 30 "${RUNTIME_DIR}/logs/proxy.log" >&2 || true
  exit 1
fi

echo "[start] Switching '/prod' to Simault Access Grant Approval Policy (requires WAG DPoP approver-bot)..."
"${SIMAULT_CLI}" policy delete agy-prod-warmup >/dev/null
curl -fsS -X POST "${SIMAULT_URL}/api/admin/policies" \
  -H "X-ADMIN-KEY: ${SIMAULT_ADMIN_KEY}" \
  -H "Content-Type: application/json" \
  -d "{
    \"policyId\": \"agy-prod-approval\",
    \"appId\": \"${APP_ID}\",
    \"allowedResources\": [\"secrets/${APP_ID}/prod\"],
    \"allowedActions\": [\"read\"],
    \"conditions\": {\"client\": \"antigravity-everywhere\"},
    \"approval\": {
      \"maxDuration\": \"PT15M\",
      \"approvers\": [
        {
          \"principal\": \"wag:approvers:approver-bot\",
          \"kind\": \"agent\",
          \"maxDuration\": \"PT5M\",
          \"maxPerHour\": 20
        }
      ]
    }
  }" >/dev/null
sleep 1.5

cat <<EOF

===============================================================================
  "Everything Goes Through Simault" — Antigravity Demo is RUNNING
===============================================================================
  Local Simault : ${SIMAULT_URL} (CSFLE · Default-Deny ABAC · WAG Role B · Access Grants)
  Simault Proxy : http://127.0.0.1:${PROXY_PORT} (1s revalidation · secret scrubbing · DPoP signer)
  Agent App ID  : ${APP_ID} (Ed25519 key held ONLY by proxy & simault run)

  6 Simault-Governed Planes:
    1. /llm/*      -> LLM Gateway (:19101)         [Bearer injected + prompt-injection scrubbed]
    2. /github/*   -> GitHub/SCM API (:19102)      [Bearer injected + method allowlist + scrubbed]
    3. /ledger/*   -> Ledger Service (:19103)      [ZERO static secrets — WAG ES256 + RFC 9449 DPoP]
    4. /prod/*     -> Prod Deploy API (:19104)     [403 approval_required until approver-bot grants]
    5. simault run -> tools/db-ops.mjs (:19105)    [Ephemeral env injection + 1s auto-kill on suspend]
    6. PreToolUse  -> simault-gate.mjs             [Blocks direct bypasses, key reads & self-approval]

  Launch Antigravity inside the workspace:
    cd "${DEMO_DIR}/workspace" && agy

  Operator controls (Terminal 2):
    ${DEMO_DIR}/control.sh status
    ${DEMO_DIR}/control.sh pending
    ${DEMO_DIR}/control.sh approve [requestId|latest]
    ${DEMO_DIR}/control.sh run-db-ops
    ${DEMO_DIR}/control.sh suspend      # 1-second global kill switch!
    ${DEMO_DIR}/control.sh resume
    ${DEMO_DIR}/control.sh audit

  Automated 10-scenario E2E verification:
    ${DEMO_DIR}/verify.sh

  Stop everything:
    ${DEMO_DIR}/stop.sh --purge
===============================================================================
EOF
