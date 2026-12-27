# "Everything Goes Through Simault" — Antigravity Workspace

Launch `agy` from this directory (`cd antigravity-everything-through-simault/workspace && agy`).

Antigravity automatically discovers `.agents/plugins/simault-everywhere/`, routing **every** external plane through local **Simault Core**:
1. **LLM Gateway** (`/llm/*`) — secretless Bearer injection + prompt-injection scrubbing
2. **GitHub / SCM API** (`/github/*`) — secretless Bearer injection + method/path allowlist + echo scrubbing
3. **Zero-Secret Ledger Microservice** (`/ledger/*`) — Simault WAG Role B ES256 assertion + RFC 9449 DPoP verified via Simault JWKS (zero static secrets)
4. **Production Deployments** (`/prod/*`) — gated by Simault Access Grants (`403 approval_required` until `approver-bot` approves)
5. **Ops DB CLI Tool** (`tools/db-ops.mjs`) — must run via `simault run` (ephemeral env injection + 1s auto-kill on suspend)
6. **PreToolUse Anti-Bypass Hook** — blocks direct upstream calls, key exfiltration, Admin API access, and unproxied CLI execution
