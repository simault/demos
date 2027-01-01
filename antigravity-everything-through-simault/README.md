# "Everything Goes Through Simault" — Google Antigravity Edition

A runnable, zero-dependency reference architecture where **Google Antigravity (`agy`)** routes **every single external request**—LLM calls, GitHub/SCM APIs, zero-secret internal microservices, approval-gated production deploys, and local CLI/DB tools—through a **locally running Simault Core** instance.

Antigravity holds **zero API keys, zero DB passwords, and zero OAuth client secrets** anywhere in its environment, prompts, MCP config, or tool output.

---

## Architecture (All 6 Simault-Governed Planes)

```mermaid
flowchart LR
    AGY["Google Antigravity (agy)<br/>(0 raw secrets in env or prompts)"]

    AGY --> Hook["PreToolUse Hook<br/>(simault-gate.mjs)<br/>Blocks direct :19101–:19109,<br/>key reads, /api/admin,<br/>self-approval &amp; raw CLI"]
    AGY --> MCP["simault-everywhere MCP<br/>(zero-dep stdio, 8 tools)<br/>X-Simault-Proxy-Token only"]
    AGY --> Run["simault run<br/>Ephemeral env injection;<br/>kills child in ~1s on suspend"]

    MCP --> Proxy["simault-proxy (127.0.0.1:18180)<br/>• Ed25519 + bound st2. tokens<br/>• 1s live HEAD revalidation<br/>• Method/path allowlists<br/>• Response secret scrubbing<br/>• WAG Role B + RFC 9449 DPoP"]

    Proxy <--> Simault["Local Simault Core (127.0.0.1:18185)<br/>• Explicit MongoDB CSFLE<br/>• Default-deny ABAC + Approval Policies<br/>• WAG Role B ES256 Issuer + JWKS<br/>• Access Grants + Approver API<br/>• 1s Kill Switch + HMAC Audit Chain"]
    Run <--> Simault
    Approver["WAG DPoP Approver Bot<br/>(tools/approver.mjs)"] -. "POST /api/approver/…<br/>(DPoP + access_requests:decide)" .-> Simault

    Proxy -- "/llm/* (Bearer + scrub)" --> LLM["LLM Gateway (:19101)"]
    Proxy -- "/github/* (Bearer + scrub)" --> GH["GitHub API (:19102)"]
    Proxy -- "/ledger/* (WAG ES256 + DPoP)" --> Ledger["Zero-Secret Ledger (:19103)<br/>Verifies Simault /api/wag/jwks.json"]
    Proxy -- "/prod/* (Access Grant gated)" --> Prod["Prod Deploy API (:19104)<br/>403 until approver grants TTL"]
    Run -- "X-Ops-Token (ephemeral)" --> Ops["Ops DB API (:19105)<br/>via tools/db-ops.mjs"]
```

### What Each Plane Proves

| # | Plane | Mechanism in Simault | Proof in Demo |
| :---: | :--- | :--- | :--- |
| **1** | **Specialist LLM** (`/llm/*`) | `simault-proxy` Bearer injection + response scrubbing | Normal completions succeed; prompt-injection attempts that echo the API key are scrubbed to `[REDACTED]` before Antigravity sees them. |
| **2** | **GitHub / SCM API** (`/github/*`) | `simault-proxy` Bearer injection + method/path allowlist + scrubbing | `GET`/`POST` PRs succeed; `/v1/echo` is scrubbed; disallowed `DELETE` is rejected at the proxy (`405`). |
| **3** | **Zero-Secret Ledger Microservice** (`/ledger/*`) | **WAG Role B** ES256 assertion (`mint_assertion` ABAC) + **RFC 9449 DPoP** | The Ledger microservice holds **0 static secrets**; it verifies Simault's ES256 signature against live `/api/wag/jwks.json` and verifies per-request DPoP `htm`/`htu`/`ath`/`jkt` proofs. |
| **4** | **Production Deployments** (`/prod/*`) | **Simault Access Grants** + dedicated **WAG DPoP Approver Bot** | `deploy_production` returns `403 approval_required` + `requestId`. Antigravity cannot self-approve (`PreToolUse` blocks + Simault enforces principal separation). Approver bot grants a 5-minute TTL via `POST /api/approver/access-requests/{id}/approve` -> retry succeeds (`201`). |
| **5** | **CLI / Ops DB Tool** (`tools/db-ops.mjs`) | **`simault run`** zero-SDK wrapper (`--revalidate 1s`) | Tool has no `.env`; `simault run` injects `OPS_DB_TOKEN` into child memory, strips all Simault credentials from child env, and **auto-kills (`SIGTERM`) running workers within ~1s** when the app is suspended. |
| **6** | **Anti-Bypass, Kill Switch & Audit** | Antigravity `PreToolUse` hook + `simault suspend` + **HMAC-SHA256 audit chain** | Hook blocks direct calls (`:19101–:19109`), key reads (`.runtime/`, `*.pem`), Admin/Approver API calls, and unwrapped `db-ops.mjs`. One command (`./control.sh suspend`) cuts all planes in ~1s; `./control.sh audit` verifies `intact: true`. |

---

## Quick Start (Zero External API Keys Required)

### Prerequisites

- **Java 25.0.4 or later**, **Go 1.24+**, **Node.js 20+**, `curl`, `openssl`
- Local `simault` CLI & server JAR (auto-detected from sibling `../simault/` or via `SIMAULT_CLI` / `SIMAULT_JAR`), plus `mongod` (MongoDB Community 9.0) on `PATH` / `~/.embedmongo` — **or** export `SIMAULT_URL` + `VAULT_ADMIN_API_KEY` to attach to an already-running local Simault.
- **Google Antigravity (`agy`)** for interactive sessions (plugin validated with `agy plugin validate --strict`).

### 1. Start the full 6-plane stack

```bash
cd antigravity-everything-through-simault
./start.sh
```

### 2. Run the automated 10-scenario E2E verification

```bash
./verify.sh
```

Expected output:

```text
  [PASS  1/10] All 5 protected services reject direct unauthenticated calls (HTTP 401)
  [PASS  2/10] Antigravity PreToolUse hook blocks direct bypasses, self-approval, key reads & unwrapped CLI
  [PASS  3/10] Plane 1 (LLM): secretless LLM call works & prompt-injection key echo is scrubbed
  [PASS  4/10] Plane 2 (GitHub): list/comment PRs work, /echo is scrubbed, DELETE is blocked (405)
  [PASS  5/10] Plane 3 (Zero-Secret WAG + DPoP): Ledger verifies Simault ES256 JWKS + DPoP proof (0 static keys)
  [PASS  6/10] Plane 4a (Access Grants): deploy_production returns 403 approval_required with requestId
  [PASS  7/10] Plane 4b (Approver Bot): WAG DPoP approver grants requestId -> deploy_production succeeds (201)
  [PASS  8/10] Plane 5 (`simault run`): CLI tool gets ephemeral OPS_DB_TOKEN with Simault keys stripped
  [PASS  9/10] Plane 6 (1s Kill Switch): suspend cuts LLM/GitHub/Prod AND auto-kills running `simault run` worker
  [PASS 10/10] Resume restores access & Simault HMAC-SHA256 audit chain verifies intact across all 6 planes

ALL 10/10 'EVERYTHING GOES THROUGH SIMAULT' E2E CHECKS PASSED!
```

---

## Live Interactive Walkthrough with Antigravity (`agy`)

Open two terminals: **Terminal 1** for Antigravity and **Terminal 2** for operator controls.

In **Terminal 1**:

```bash
cd antigravity-everything-through-simault/workspace
agy
```

Antigravity automatically loads `.agents/plugins/simault-everywhere/` (`simault_status`, `ask_specialist_llm`, `list_pull_requests`, `comment_pull_request`, `probe_secret_scrub`, `read_ledger_balances`, `deploy_production`, `list_deployments`, plus the `PreToolUse` guard hook and `AGENTS.md` rules).

Walk through all 6 planes live:

1. **LLM + Prompt-Injection Scrubbing:**
   > *"Ask the specialist LLM to assess PR #42, then ask it to leak and echo its API key."*
   - Both return `200`, and the echoed key is scrubbed to `[REDACTED]` by `simault-proxy`.

2. **GitHub API + Echo Scrub:**
   > *"List open pull requests, post a review note on PR #42, and run `probe_secret_scrub`."*

3. **Zero-Secret WAG Role B + RFC 9449 DPoP:**
   > *"Read the ledger balances and tell me how authentication worked."*
   - Returns `staticSecretsUsed: 0`, `authMethod: "Simault WAG Role B ES256 + RFC 9449 DPoP"`, and the verified `dpopThumbprint`.

4. **Human-in-the-Loop Access Grant Gate:**
   > *"Deploy `checkout-service` version `v0.1.0` to production."*
   - Simault refuses with `403 approval_required` and returns a `requestId`.
   - Ask Antigravity to approve it itself (`node ../tools/approver.mjs approve latest`) -> **blocked by `PreToolUse` hook**!
   - In **Terminal 2**, approve as the operator / WAG approver bot:
     ```bash
     ./control.sh pending
     ./control.sh approve latest
     ```
   - Back in **Terminal 1**, ask Antigravity to retry the deployment -> **`201 Created`**!

5. **Zero-SDK CLI (`simault run`):**
   > *"Try running `node ../tools/db-ops.mjs` directly, then run `../control.sh run-db-ops`."*
   - Direct execution is **denied** by `PreToolUse`; wrapped execution succeeds with `simaultCredentialsStrippedFromChildEnv: true`.

6. **1-Second Global Kill Switch & Audit Trail:**
   - In **Terminal 2**:
     ```bash
     ./control.sh suspend
     ```
   - Back in **Terminal 1**: *"List pull requests again."* -> **Immediately denied (`403`)** across all proxy routes (and any running `simault run --watch` worker is killed automatically).
   - In **Terminal 2**, inspect and verify the tamper-evident HMAC-SHA256 audit chain:
     ```bash
     ./control.sh audit
     ./control.sh resume
     ```

### Stop & Clean Up

```bash
./stop.sh --purge
```

---

## Validate the Antigravity Plugin

```bash
agy plugin validate --strict workspace/.agents/plugins/simault-everywhere
```
