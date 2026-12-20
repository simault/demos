# 🔐 Simault® — Reference Architectures & Runnable AI Agent Demos

> **Your IdP validates who started the process. Simault cryptographically validates every agent across the entire session — delivering secretless credentials, Workload Authorization Grant (WAG) delegation, a 1-second kill switch, and a tamper-evident audit chain.**

This repository contains end-to-end, runnable reference workflows demonstrating how **[Simault](https://github.com/simault/releases)** secures multi-agent AI pipelines in regulated industries without replacing your Identity Provider (Okta, Entra ID, Keycloak, OpenShift OAuth) or API Gateway.

---

## 📂 Demo Catalog

| Demo | Framework | Scenario & Regulations | Simault Capabilities Highlighted |
| :--- | :--- | :--- | :--- |
| **[`antigravity-everything-through-simault/`](./antigravity-everything-through-simault)** | **Google Antigravity (`agy`)** + Native Plugin (MCP + `PreToolUse` Hook + Rules) | **"Everything Goes Through Simault"** — routes LLM calls, GitHub API, Zero-Secret WAG+DPoP Ledger microservice, Approval-Gated Production Deploys, and CLI/DB tools (`simault run`) through local Simault with zero static secrets in the agent | • **Native Antigravity plugin** (`agy plugin validate --strict` clean): stdio MCP server, anti-bypass `PreToolUse` hook, `AGENTS.md`<br>• **`simault proxy`** for LLM & GitHub (Bearer injection, method allowlist, prompt-injection & echo scrubbing)<br>• **WAG Role B ES256 + RFC 9449 DPoP** verified against live Simault JWKS (0 static secrets)<br>• **Access Grants (`403 approval_required`)** + dedicated **WAG DPoP Approver Bot**<br>• **`simault run`** ephemeral CLI injection + **1s auto-kill on `suspend`** + **HMAC-SHA256 audit verification** |
| **[`indian-lending-langgraph/`](./indian-lending-langgraph)** | **LangChain + LangGraph** (Python 3.10+) | **Indian MSME Cash-Flow Digital Lending** (Account Aggregator FIU, GSTN GSTR-3B, Karza KYC/Udyam, CIBIL Commercial CMR, Human Sanction `interrupt()`, NPCI e-NACH & Finacle CBS Direct Disbursal) — aligned to **RBI Digital Lending Guidelines (DLG)** & **DPDP Act 2023** | • **`simault proxy`** secretless loopback LLM & DPI routing (prompt-injection containment)<br>• **WAG Role B** zero-secret outbound ES256 assertion + **RFC 9449 DPoP** to Sahamati AA FIU<br>• **WAG Role A (`RFC 8693` `act`)** Credit Manager $\rightarrow$ Disbursal Agent delegated token exchange<br>• **Sender-constrained `st2.` tokens** (`X25519` + `X-AGENT-PROOF` + **E2E `AES-256-GCM` sealed secrets**)<br>• **Co-Lending Multi-Tenancy** (DB-per-RE + Explicit MongoDB CSFLE)<br>• **Signed `context` ABAC**, **< 1s Kill Switch**, and **HMAC-SHA256 Hash-Chained Audit Verification** |

---

## 🚀 Quickstart (60 Seconds, Zero External API Keys Required)

1. **Start Simault** (via the [2-minute Quickstart](https://github.com/simault/releases) or an existing local deployment) and ensure the `simault` CLI binary is on your `PATH`:
   ```bash
   git clone https://github.com/simault/demos.git
   cd demos/indian-lending-langgraph

   # Connects to a running Simault instance ($SIMAULT_URL + $VAULT_ADMIN_API_KEY)
   # or boots a self-contained local stack when SIMAULT_JAR & MONGOD_BIN are set:
   ./run_demo.sh
   ```

2. **Optional — Run with a Live OpenAI / Azure OpenAI Model:**
   By default, the demo includes a deterministic local OpenAI-compatible underwriting server alongside mock India Stack DPI endpoints so it runs offline anywhere. Pass `OPENAI_API_KEY=sk-... ./run_demo.sh` to route LangChain's `ChatOpenAI` through `simault proxy` to live OpenAI (`gpt-4o-mini` / `gpt-4o`) — still with **zero raw keys inside Python memory**.

---

## 📜 License

Apache License 2.0 — see [LICENSE](./LICENSE).
