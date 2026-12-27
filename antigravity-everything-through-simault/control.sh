#!/usr/bin/env bash
# Operator Mission Control for "Everything Goes Through Simault" (Antigravity Edition).
#
# Usage:
#   ./control.sh status                      Show Simault policies, WAG issuers & proxy health
#   ./control.sh pending                     List pending Simault Access Requests (via WAG DPoP approver-bot)
#   ./control.sh approve [id|latest] [why]   Approve an Access Request via WAG DPoP approver-bot
#   ./control.sh deny [id|latest] [why]      Deny an Access Request via WAG DPoP approver-bot
#   ./control.sh run-db-ops [--watch]        Run tools/db-ops.mjs wrapped in `simault run`
#   ./control.sh suspend                     1-second global kill switch (cuts ALL planes + kills workers)
#   ./control.sh resume                      Restore antigravity-everywhere access
#   ./control.sh audit                       Verify HMAC-SHA256 audit chain & show recent events

set -euo pipefail

DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUNTIME_DIR="${DEMO_DIR}/.runtime"
ENV_FILE="${RUNTIME_DIR}/admin.env"

if [[ ! -f "${ENV_FILE}" ]]; then
  echo "error: demo is not running. Start it with ${DEMO_DIR}/start.sh" >&2
  exit 1
fi

# shellcheck disable=SC1090
source "${ENV_FILE}"
export SIMAULT_URL SIMAULT_ADMIN_KEY

CMD="${1:-status}"
shift || true

case "${CMD}" in
  status)
    echo "=== Simault Access Policies (${DEMO_APP_ID}) ==="
    "${SIMAULT_CLI}" policy list --app "${DEMO_APP_ID}"
    echo
    echo "=== Proxy Health (${DEMO_PROXY_URL}) ==="
    PROXY_TOKEN="$(cat "${RUNTIME_DIR}/proxy-token")"
    curl -fsS -H "X-Simault-Proxy-Token: ${PROXY_TOKEN}" "${DEMO_PROXY_URL}/healthz"
    echo
    ;;

  pending)
    SIMAULT_DEMO_RUNTIME_DIR="${RUNTIME_DIR}" node "${DEMO_DIR}/tools/approver.mjs" list
    ;;

  approve)
    SIMAULT_DEMO_RUNTIME_DIR="${RUNTIME_DIR}" node "${DEMO_DIR}/tools/approver.mjs" approve "${1:-latest}" "${2:-Approved by operator via WAG DPoP approver-bot}"
    ;;

  deny)
    SIMAULT_DEMO_RUNTIME_DIR="${RUNTIME_DIR}" node "${DEMO_DIR}/tools/approver.mjs" deny "${1:-latest}" "${2:-Denied by operator via WAG DPoP approver-bot}"
    ;;

  run-db-ops)
    exec "${SIMAULT_CLI}" run \
      --url "${SIMAULT_URL}" \
      --app "${DEMO_APP_ID}" \
      --key-file "${DEMO_KEY_FILE}" \
      --secret OPS_DB_TOKEN=opsdb \
      --context client=antigravity-cli \
      --revalidate 1s \
      --kill-grace 2s \
      -- node "${DEMO_DIR}/tools/db-ops.mjs" "$@"
    ;;

  suspend)
    "${SIMAULT_CLI}" suspend "${DEMO_APP_ID}"
    ;;

  resume)
    "${SIMAULT_CLI}" resume "${DEMO_APP_ID}"
    ;;

  audit)
    echo "=== HMAC-SHA256 Audit Chain Verification ==="
    curl -fsS -H "X-ADMIN-KEY: ${SIMAULT_ADMIN_KEY}" \
      "${SIMAULT_URL}/api/admin/security-events/verify"
    echo
    echo
    echo "=== Recent Audit Events (last 20) ==="
    EVENTS_JSON="$(curl -fsS -H "X-ADMIN-KEY: ${SIMAULT_ADMIN_KEY}" \
      "${SIMAULT_URL}/api/admin/security-events?limit=20")"
    node -e '
      const data = JSON.parse(process.argv[1]);
      const items = Array.isArray(data) ? data : (data.events || data.content || []);
      for (const e of items.slice(0, 20)) {
        const ts = e.at || e.timestamp || "";
        const type = e.type || e.eventType || "";
        const app = e.appId || "-";
        const sev = e.severity || e.outcome || "";
        const ctx = e.context ? JSON.stringify(e.context) : "";
        console.log(`${ts}  ${type.padEnd(28)}  app=${app.padEnd(22)}  ${sev}  ${ctx}`);
      }
    ' "${EVENTS_JSON}"
    ;;

  *)
    echo "Usage: $0 {status|pending|approve|deny|run-db-ops|suspend|resume|audit}" >&2
    exit 2
    ;;
esac
