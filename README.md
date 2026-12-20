# 🔐 Simault® — Reference Architectures & Runnable AI Agent Demos

> **Your IdP validates who started the process. Simault cryptographically validates every agent across the entire session — delivering secretless credentials, Workload Authorization Grant (WAG) delegation, a 1-second kill switch, and a tamper-evident audit chain.**

This repository contains end-to-end, runnable reference workflows demonstrating how **[Simault](https://github.com/simault/releases)** secures multi-agent AI pipelines in regulated industries without replacing your Identity Provider (Okta, Entra ID, Keycloak, OpenShift OAuth) or API Gateway.

---

## 📂 Demo Catalog

| Demo | Framework | Scenario & Regulations | Simault Capabilities Highlighted |
| :--- | :--- | :--- | :--- |
| **[`claude-agent-passport/`](./claude-agent-passport)** | **Anthropic Python SDK** (Messages API, `claude-opus-5-5`, Python 3.10+) | **Claude support desk**: a triage agent and a refund agent each sign in to Simault before every session; a poisoned ticket, an out-of-task sign-in and a mid-session kill switch | • Per-agent Ed25519 identity and **sign-in per session** with signed `session`/`task` context<br>• **`simault proxy`** per agent per session: Claude, CRM and payments keys never enter the agent<br>• Default-deny grants checked **at sign-in** (`task=refund` for payments)<br>• **`simault suspend`** cuts an agent off mid-session in about a second<br>• Signed, hash-chained audit trail grouped by session |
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
