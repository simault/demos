#!/usr/bin/env bash
# End-to-end launcher for the Simault x LangGraph Indian MSME Digital Lending Demo.
#
# Modes:
#   1. Connect to an already-running Simault deployment (default when SIMAULT_URL & VAULT_ADMIN_API_KEY are set):
#        export SIMAULT_URL="http://127.0.0.1:8080"
#        export VAULT_ADMIN_API_KEY="..."
#        ./run_demo.sh
#
#   2. Self-contained ephemeral stack (`--self-contained`):
#      Automatically starts a temporary local MongoDB + Simault JVM instance (using $MONGOD_BIN and
#      $SIMAULT_JAR) with multi-tenancy, mandatory X25519 token binding, default-deny ABAC, WAG Role A/B
#      with mandatory DPoP nonces, and HMAC-SHA256 audit signing enabled, runs the demo + 6 CISO drills,
#      and tears everything down cleanly on exit.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

SELF_CONTAINED=0
EXTRA_ARGS=()
for arg in "$@"; do
  case "$arg" in
    --self-contained) SELF_CONTAINED=1 ;;
    *) EXTRA_ARGS+=("$arg") ;;
  esac
done

VENV_DIR="${VENV_DIR:-$SCRIPT_DIR/.venv}"
if [ ! -x "$VENV_DIR/bin/python" ]; then
  echo "[setup] Creating Python virtual environment in $VENV_DIR ..."
  python3 -m venv "$VENV_DIR"
  "$VENV_DIR/bin/pip" install --quiet --upgrade pip
  "$VENV_DIR/bin/pip" install --quiet -r "$SCRIPT_DIR/requirements.txt"
fi

TMP_STACK_DIR=""
MONGO_PID=""
SIMAULT_PID=""

cleanup() {
  if [ -n "$SIMAULT_PID" ] && kill -0 "$SIMAULT_PID" 2>/dev/null; then
    kill -TERM "$SIMAULT_PID" 2>/dev/null || true
    wait "$SIMAULT_PID" 2>/dev/null || true
  fi
  if [ -n "$MONGO_PID" ] && kill -0 "$MONGO_PID" 2>/dev/null; then
    kill -TERM "$MONGO_PID" 2>/dev/null || true
    wait "$MONGO_PID" 2>/dev/null || true
  fi
  if [ -n "$TMP_STACK_DIR" ] && [ -d "$TMP_STACK_DIR" ]; then
    rm -rf "$TMP_STACK_DIR"
  fi
}
trap cleanup EXIT

if [ "$SELF_CONTAINED" -eq 1 ]; then
  if [ -z "${SIMAULT_JAR:-}" ] || [ ! -f "$SIMAULT_JAR" ]; then
    echo "ERROR: --self-contained requires SIMAULT_JAR pointing to simault-*.jar" >&2
    exit 2
  fi
  if [ -z "${SIMAULT_CLI_BIN:-}" ]; then
    SIMAULT_CLI_BIN="$(command -v simault || true)"
  fi
  if [ -z "$SIMAULT_CLI_BIN" ] || [ ! -x "$SIMAULT_CLI_BIN" ]; then
    echo "ERROR: `simault` CLI binary not found. Set SIMAULT_CLI_BIN or add `simault` to PATH." >&2
    exit 2
  fi
  if [ -z "${MONGOD_BIN:-}" ]; then
    MONGOD_BIN="$(command -v mongod || ls -t "$HOME"/.embedmongo/fileSets/*/mongod 2>/dev/null | head -n 1 || true)"
  fi
  if [ -z "$MONGOD_BIN" ] || [ ! -x "$MONGOD_BIN" ]; then
    echo "ERROR: --self-contained requires mongod on PATH or MONGOD_BIN set." >&2
    exit 2
  fi

  TMP_STACK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/simault-lending-stack.XXXXXX")"
  mkdir -p "$TMP_STACK_DIR/mongo" "$TMP_STACK_DIR/logs"

  MONGO_PORT="$("$VENV_DIR/bin/python" -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  SIMAULT_PORT="$("$VENV_DIR/bin/python" -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"

  echo "[stack] Starting ephemeral MongoDB on 127.0.0.1:$MONGO_PORT ..."
  "$MONGOD_BIN" \
    --dbpath "$TMP_STACK_DIR/mongo" \
    --bind_ip 127.0.0.1 \
    --port "$MONGO_PORT" \
    --wiredTigerCacheSizeGB 0.25 \
    --logpath "$TMP_STACK_DIR/logs/mongod.log" &
  MONGO_PID=$!

  for _ in $(seq 1 40); do
    if nc -z 127.0.0.1 "$MONGO_PORT" >/dev/null 2>&1; then
      break
    fi
    sleep 0.25
  done

  "$SIMAULT_CLI_BIN" master-key generate --out "$TMP_STACK_DIR/master-key.bin" >/dev/null
  export VAULT_ADMIN_API_KEY="$(openssl rand -hex 32)"
  export VAULT_AUDIT_SIGNING_KEY="$(openssl rand -base64 32)"
  export SIMAULT_URL="http://127.0.0.1:$SIMAULT_PORT"
  export VAULT_AUTH_AUDIENCE="$SIMAULT_URL"

  echo "[stack] Starting ephemeral Simault Server on $SIMAULT_URL (token-binding=required, default-deny ABAC, WAG DPoP nonces=true) ..."
  SERVER_PORT="$SIMAULT_PORT" \
  SIMAULT_LOG_DIR="$TMP_STACK_DIR/logs" \
  VAULT_MONGODB_PORT="$MONGO_PORT" \
  VAULT_MONGODB_URI="mongodb://127.0.0.1:$MONGO_PORT" \
  VAULT_ENVIRONMENT="development" \
  VAULT_TENANTS_MULTI_TENANT="true" \
  VAULT_AUTH_TOKEN_BINDING="required" \
  VAULT_POLICY_DEFAULT_ALLOW="false" \
  VAULT_WAG_ENABLED="true" \
  VAULT_WAG_ISSUER_ENABLED="true" \
  VAULT_WAG_PUBLIC_BASE_URL="$SIMAULT_URL" \
  VAULT_WAG_DPOP_NONCE_REQUIRED="true" \
  VAULT_SECURITY_MASTER_KEY_PATH="$TMP_STACK_DIR/master-key.bin" \
  VAULT_RATELIMIT_AUTH_PER_MINUTE="300" \
  VAULT_RATELIMIT_ADMIN_PER_MINUTE="600" \
  VAULT_RATELIMIT_SECRETS_PER_MINUTE="1000" \
  java -Xms128m -Xmx384m -jar "$SIMAULT_JAR" >"$TMP_STACK_DIR/logs/simault.log" 2>&1 &
  SIMAULT_PID=$!

  for _ in $(seq 1 60); do
    if curl -fsS "$SIMAULT_URL/actuator/health" >/dev/null 2>&1; then
      break
    fi
    sleep 0.5
  done
  if ! curl -fsS "$SIMAULT_URL/actuator/health" >/dev/null 2>&1; then
    echo "ERROR: Simault failed to start. Tail of log:" >&2
    tail -n 40 "$TMP_STACK_DIR/logs/simault.log" >&2 || true
    exit 1
  fi
fi

"$VENV_DIR/bin/python" -m src.main ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}
