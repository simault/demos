#!/usr/bin/env bash
# Stops all processes started by start.sh. Use --purge to delete .runtime/.

set -euo pipefail

DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUNTIME_DIR="${DEMO_DIR}/.runtime"
QUIET="false"
PURGE="false"

for arg in "$@"; do
  case "${arg}" in
    --quiet) QUIET="true" ;;
    --purge) PURGE="true" ;;
    *) echo "usage: $0 [--purge] [--quiet]" >&2; exit 2 ;;
  esac
done

stop_pid() {
  local name="$1"
  local file="${RUNTIME_DIR}/${name}.pid"
  if [[ -f "${file}" ]]; then
    local pid
    pid="$(cat "${file}" 2>/dev/null || true)"
    if [[ -n "${pid}" ]] && kill -0 "${pid}" >/dev/null 2>&1; then
      kill "${pid}" >/dev/null 2>&1 || true
      for _ in $(seq 1 20); do
        kill -0 "${pid}" >/dev/null 2>&1 || break
        sleep 0.15
      done
      kill -0 "${pid}" >/dev/null 2>&1 && kill -9 "${pid}" >/dev/null 2>&1 || true
      [[ "${QUIET}" == "false" ]] && echo "[stop] Stopped ${name} (pid ${pid})"
    fi
    rm -f "${file}"
  fi
}

stop_pid "proxy"
stop_pid "services"
stop_pid "simault"
stop_pid "mongod"

if [[ "${PURGE}" == "true" && -d "${RUNTIME_DIR}" ]]; then
  rm -rf "${RUNTIME_DIR}"
  [[ "${QUIET}" == "false" ]] && echo "[stop] Purged ${RUNTIME_DIR}"
elif [[ "${QUIET}" == "false" ]]; then
  echo "[stop] Stopped all demo processes (use --purge to remove ${RUNTIME_DIR})."
fi
