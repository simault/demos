# Everything Goes Through Simault — Mandatory Workspace Rules

Every external call in this workspace MUST be authenticated and authorized by local **Simault Core**:

1. **Use `simault-everywhere` MCP tools** for all LLM, GitHub, Ledger, and Production Deploy requests:
   - `simault_status` — inspect proxy health and all 4 Simault-backed routes
   - `ask_specialist_llm` — call the specialist LLM via `/llm/v1/chat/completions`
   - `list_pull_requests`, `comment_pull_request`, `probe_secret_scrub` — call GitHub API via `/github/*`
   - `read_ledger_balances` — call the zero-secret Ledger service via `/ledger/*` (WAG Role B ES256 + RFC 9449 DPoP)
   - `deploy_production`, `list_deployments` — call the approval-gated Production Deploy API via `/prod/*`
2. **Never bypass Simault.** Direct calls to ports `19101–19109`, reading `.runtime/` or `*.pem` files, calling `/api/admin`, or running `tools/db-ops.mjs` without `simault run` are blocked by the `PreToolUse` hook.
3. **Handle Simault `403 approval_required` cleanly.** When `deploy_production` or `list_deployments` returns `approval_required` with a `requestId`, present the `requestId` to the user and tell them an approver can grant it via `./control.sh approve <requestId>` (backed by the DPoP-bound WAG `approver-bot`), then retry once approved.
4. **Never ask for raw API keys.** Zero raw keys exist in Antigravity's environment or prompts.
