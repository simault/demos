# 🔐 Simault® — Reference Architectures & Runnable AI Agent Demos

> **Your IdP validates who started the process. Simault cryptographically validates every agent across the entire session — delivering secretless credentials, Workload Authorization Grant (WAG) delegation, a 1-second kill switch, and a tamper-evident audit chain.**

This repository contains end-to-end, runnable reference workflows demonstrating how **[Simault](https://github.com/simault/releases)** secures multi-agent AI pipelines in regulated industries without replacing your Identity Provider (Okta, Entra ID, Keycloak, OpenShift OAuth) or API Gateway.

---

## 📂 Demo Catalog

| Demo | Framework | Scenario & Regulations | Simault Capabilities Highlighted |
| :--- | :--- | :--- | :--- |
| **[`claude-agent-passport/`](./claude-agent-passport)** | **Anthropic Python SDK** (Messages API, `claude-opus-5-5`, Python 3.10+) | **Claude support desk**: a triage agent and a refund agent each sign in to Simault before every session; a poisoned ticket, an out-of-task sign-in and a mid-session kill switch | • Per-agent Ed25519 identity and **sign-in per session** with signed `session`/`task` context<br>• **`simault proxy`** per agent per session: Claude, CRM and payments keys never enter the agent<br>• Default-deny grants checked **at sign-in** (`task=refund` for payments)<br>• **`simault suspend`** cuts an agent off mid-session in about a second<br>• Signed, hash-chained audit trail grouped by session |
| **[`indian-lending-langgraph/`](./indian-lending-langgraph)** | **LangChain + LangGraph** (Python 3.10+) | **Indian MSME Cash-Flow Digital Lending** (Account Aggregator FIU, GSTN GSTR-3B, Karza KYC/Udyam, CIBIL Commercial CMR, Human Sanction `interrupt()`, NPCI e-NACH & Finacle CBS Direct Disbursal) — aligned to **RBI Digital Lending Guidelines (DLG)** & **DPDP Act 2023** | • **`simault proxy`** secretless loopback LLM & DPI routing (prompt-injection containment)<br>• **WAG Role B** zero-secret outbound ES256 assertion + **RFC 9449 DPoP** to Sahamati AA FIU<br>• **WAG Role A (`RFC 8693` `act`)** Credit Manager $\rightarrow$ Disbursal Agent delegated token exchange<br>• **Sender-constrained `st2.` tokens** (`X25519` + `X-AGENT-PROOF` + **E2E `AES-256-GCM` sealed secrets**)<br>• **Co-Lending Multi-Tenancy** (DB-per-RE + Explicit MongoDB CSFLE)<br>• **Signed `context` ABAC**, **< 1s Kill Switch**, and **HMAC-SHA256 Hash-Chained Audit Verification** |
| **[`antigravity-everything-through-simault/`](./antigravity-everything-through-simault)** | **Google Antigravity (`agy`)** (Node.js 20+) | **Coding agent at work**: LLM calls, GitHub, an internal ledger, a production deploy and a database tool all go through a local Simault, and the agent holds no keys | • Secretless proxy with response scrubbing<br>• Workload tokens bound with DPoP, so the ledger stores no secret<br>• Access grants: a separate approver has to allow the production deploy<br>• `simault run`, 1-second kill switch and audit chain |

---

## 🚀 Quickstart (Zero External API Keys Required)

1. **Download Simault `v1.1.0`** for your platform from [simault/releases](https://github.com/simault/releases/releases) (`simault-1.1.0-<os>-<arch>.tar.gz`) and extract it. You also need Java 25.0.4 or later, Python 3.10+ and `mongod` (MongoDB Community 9.0). All three demos were run on this version.

2. **Run the demo.** It starts its own temporary MongoDB and Simault, and stops both at the end:
   ```bash
   git clone https://github.com/simault/demos.git
   cd demos/indian-lending-langgraph

   SIMAULT_JAR=/path/to/simault-1.1.0-<os>-<arch>/simault.jar \
   SIMAULT_CLI_BIN=/path/to/simault-1.1.0-<os>-<arch>/bin/simault \
   ./run_demo.sh --self-contained
   ```
   Expect `Security & RBI Drills Passed   : 6/6` at the end. If `mongod` isn't on your `PATH`, set `MONGOD_BIN`.

   > The [Docker quickstart](https://github.com/simault/releases) can't run this demo: it uses production mode, which refuses the demo's local (loopback) identity provider.

3. **Optional — Run with a Live OpenAI / Azure OpenAI Model:**
   By default, the demo includes a deterministic local OpenAI-compatible underwriting server alongside mock India Stack DPI endpoints so it runs offline anywhere. Set `OPENAI_API_KEY` on the same command to route LangChain's `ChatOpenAI` through `simault proxy` to live OpenAI (`gpt-4o-mini` / `gpt-4o`) — still with **zero raw keys inside Python memory**.

---

## About Simault

Simault gives every AI agent its own identity, adds credentials on the way so the agent never holds them, asks a person to approve risky actions, and ends an agent's access when you say so. It runs on your own servers, next to the identity provider you already have.

| | |
| :--- | :--- |
| **Get it** | [Latest release](https://github.com/simault/releases/releases/latest) · [Quickstart](https://github.com/simault/releases#quickstart) · [Demos](https://github.com/simault/demos) · [Website](https://www.simault.com) |
| **Needs** | MongoDB 9.0. Without containers, also Java 25.0.4 or later |
| **Licence** | Simault Core is source-available under the Business Source License 1.1 (`BUSL-1.1`). The client SDKs are `MIT` |
| **Security** | No independent security review yet. Known gaps and how to report a problem: [security policy](https://github.com/simault/releases/blob/main/SECURITY.MD) |
| **Contact** | [hello@simault.com](mailto:hello@simault.com) |

---

## 📜 License

The demos, and the copy of the Simault Python SDK in [`vendor/`](./vendor/simault-sdk), are under the Apache License 2.0; see [LICENSE](./LICENSE). Simault Core itself is source-available under [BUSL-1.1](https://github.com/simault/releases/blob/main/LICENSE).
