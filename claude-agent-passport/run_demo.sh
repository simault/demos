#!/usr/bin/env bash
# Claude Agent Passport: every Claude agent signs in to Simault before every session.
#
# Modes:
#   1. Use a running Simault (SIMAULT_URL + VAULT_ADMIN_API_KEY must be set; multi-tenant mode on):
#        export SIMAULT_URL="http://127.0.0.1:8080" VAULT_ADMIN_API_KEY="..."
#        ./run_demo.sh
#
#   2. Self-contained (--self-contained): starts a throwaway MongoDB (mongod on PATH, MONGOD_BIN,
#      or a podman/docker container) and a Simault server from SIMAULT_JAR, runs the demo, and
#      removes everything on exit.
#
# Add --live to use real Claude (claude-opus-5-5): ANTHROPIC_API_KEY is read once, stored in
# Simault, and removed from the demo process. Without --live a scripted stand-in plays Claude.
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

if [ -z "${SIMAULT_CLI_BIN:-}" ]; then
  SIMAULT_CLI_BIN="$(command -v simault || true)"
fi
if [ -z "$SIMAULT_CLI_BIN" ] || [ ! -x "$SIMAULT_CLI_BIN" ]; then
  echo "ERROR: simault CLI not found. Download it from https://github.com/simault/releases and put it on PATH, or set SIMAULT_CLI_BIN." >&2
  exit 2
fi
export SIMAULT_CLI_BIN

STACK_DIR=""
MONGO_PID=""
MONGO_CONTAINER=""
CONTAINER_CLI=""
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
  if [ -n "$MONGO_CONTAINER" ]; then
    "$CONTAINER_CLI" rm -f "$MONGO_CONTAINER" >/dev/null 2>&1 || true
  fi
  if [ -n "$STACK_DIR" ] && [ -d "$STACK_DIR" ]; then
    rm -rf "$STACK_DIR"
  fi
}
trap cleanup EXIT

free_port() {
  "$VENV_DIR/bin/python" -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

if [ "$SELF_CONTAINED" -eq 1 ]; then
  if [ -z "${SIMAULT_JAR:-}" ] || [ ! -f "$SIMAULT_JAR" ]; then
    echo "ERROR: --self-contained needs SIMAULT_JAR pointing to simault.jar (in the release archive)." >&2
    exit 2
  fi
  STACK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/claude-passport-stack.XXXXXX")"
  mkdir -p "$STACK_DIR/mongo" "$STACK_DIR/logs"
  MONGO_PORT="$(free_port)"
  SIMAULT_PORT="$(free_port)"

  MONGOD_BIN="${MONGOD_BIN:-$(command -v mongod || true)}"
  if [ -n "$MONGOD_BIN" ]; then
    echo "[stack] Starting MongoDB on 127.0.0.1:$MONGO_PORT ..."
    "$MONGOD_BIN" --dbpath "$STACK_DIR/mongo" --bind_ip 127.0.0.1 --port "$MONGO_PORT" \
      --wiredTigerCacheSizeGB 0.25 --logpath "$STACK_DIR/logs/mongod.log" &
    MONGO_PID=$!
  else
    CONTAINER_CLI="$(command -v podman || command -v docker || true)"
    if [ -z "$CONTAINER_CLI" ]; then
      echo "ERROR: no mongod on PATH and no podman/docker to run one. Set MONGOD_BIN." >&2
      exit 2
    fi
    MONGO_CONTAINER="claude-passport-mongo-$MONGO_PORT"
    echo "[stack] Starting MongoDB in a container on 127.0.0.1:$MONGO_PORT ..."
    "$CONTAINER_CLI" run -d --rm --name "$MONGO_CONTAINER" -p "127.0.0.1:$MONGO_PORT:27017" docker.io/library/mongo:9.0.9 >/dev/null
  fi
  for _ in $(seq 1 60); do
    nc -z 127.0.0.1 "$MONGO_PORT" >/dev/null 2>&1 && break
    sleep 0.5
  done

  "$SIMAULT_CLI_BIN" master-key generate --out "$STACK_DIR/master-key.bin" >/dev/null
  VAULT_ADMIN_API_KEY="$(openssl rand -hex 32)"
  SIMAULT_URL="http://127.0.0.1:$SIMAULT_PORT"
  export VAULT_ADMIN_API_KEY SIMAULT_URL

  echo "[stack] Starting Simault on $SIMAULT_URL (token binding required, default-deny policies, signed audit) ..."
  SERVER_PORT="$SIMAULT_PORT" \
  SIMAULT_LOG_DIR="$STACK_DIR/logs" \
  VAULT_MONGODB_URI="mongodb://127.0.0.1:$MONGO_PORT" \
  VAULT_ENVIRONMENT="development" \
  VAULT_TENANTS_MULTI_TENANT="true" \
  VAULT_AUTH_TOKEN_BINDING="required" \
  VAULT_AUTH_AUDIENCE="$SIMAULT_URL" \
  VAULT_POLICY_DEFAULT_ALLOW="false" \
  VAULT_SECURITY_MASTER_KEY_PATH="$STACK_DIR/master-key.bin" \
  VAULT_AUDIT_SIGNING_KEY="$(openssl rand -base64 32)" \
  VAULT_RATELIMIT_AUTH_PER_MINUTE="300" \
  VAULT_RATELIMIT_ADMIN_PER_MINUTE="600" \
  VAULT_RATELIMIT_SECRETS_PER_MINUTE="2000" \
  java -Xms128m -Xmx512m -jar "$SIMAULT_JAR" >"$STACK_DIR/logs/simault.log" 2>&1 &
  SIMAULT_PID=$!

  for _ in $(seq 1 90); do
    curl -fsS "$SIMAULT_URL/actuator/health" >/dev/null 2>&1 && break
    sleep 0.5
  done
  if ! curl -fsS "$SIMAULT_URL/actuator/health" >/dev/null 2>&1; then
    echo "ERROR: Simault failed to start. Tail of its log:" >&2
    tail -n 40 "$STACK_DIR/logs/simault.log" >&2 || true
    exit 1
  fi
fi

if [ -z "${SIMAULT_URL:-}" ] || [ -z "${VAULT_ADMIN_API_KEY:-}" ]; then
  echo "ERROR: set SIMAULT_URL and VAULT_ADMIN_API_KEY, or run with --self-contained." >&2
  exit 2
fi

"$VENV_DIR/bin/python" -m src.main ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}
