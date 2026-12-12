"""6-Node LangChain / LangGraph Indian MSME Digital Lending Workflow secured by Simault.

Nodes:
1. `kyc_entity_node`       -> Karza KYC / CKYC / Udyam / MCA21 via `simault proxy` (zero raw key)
2. `aa_gst_cashflow_node`  -> Sahamati AA FIU via `simault proxy` **WAG Role B + DPoP** (zero stored secret!)
                              + GSTN GSTR-3B + `ChatOpenAI` (neutralizes UPI narration prompt injection)
3. `bureau_scoring_node`   -> CIBIL Commercial CMR via `AgentSession` (`st2.` X25519 bound token +
                              E2E AES-256-GCM sealed secret + signed `context` ABAC)
4. `cam_sanction_node`     -> Drafts Credit Appraisal Memo (CAM) via `ChatOpenAI` and pauses at
                              LangGraph `interrupt()` for Credit Manager sanction (> ₹10 Lakh)
5. `kfs_enach_node`        -> RBI Key Fact Statement (KFS), Aadhaar e-Sign & NPCI e-NACH registration
6. `cbs_disbursal_node`    -> Finacle CBS Direct-to-Borrower IMPS Disbursal via **WAG Role A RFC 8693**
                              delegated token exchange (`Credit Manager USER_OIDC` + `Pod SPIFFE_JWT` + DPoP)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, TypedDict

import httpx
from langchain_core.messages import HumanMessage, SystemMessage
from langchain_openai import ChatOpenAI
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt
from simault import AgentSession, SecretlessProxyClient, SimaultClient

from .mock_india_stack import MockIndiaStackServer
from .provision_simault import ProvisionedLendingEnv
from .wag_client import SimaultWagClient


class MSMEUnderwritingState(TypedDict, total=False):
    loan_id: str
    borrower_name: str
    borrower_pan: str
    borrower_gstin: str
    borrower_account: str
    borrower_ifsc: str
    requested_amount_inr: int
    aa_consent_id: str
    rm_principal: str

    # Populated across nodes
    kyc_profile: Dict[str, Any]
    aa_statement: Dict[str, Any]
    gst_profile: Dict[str, Any]
    cashflow_reconciliation: str
    bureau_report: Dict[str, Any]
    cam_memo: str
    sanctioned_amount_inr: int
    sanctioned_by: str
    cm_oidc_token: str
    enach_mandate: Dict[str, Any]
    cbs_disbursal: Dict[str, Any]


@dataclass
class LendingRuntimeDeps:
    env: ProvisionedLendingEnv
    proxy: SecretlessProxyClient
    mock_stack: MockIndiaStackServer
    llm_model: str = "gpt-4o-mini"


def build_indian_lending_graph(deps: LendingRuntimeDeps):
    """Compiles the 6-node LangGraph StateGraph with an in-memory checkpointer for HITL sanction."""
    # `openai_kwargs` points ChatOpenAI at 127.0.0.1 simault proxy with api_key="simault-managed".
    # The real LLM API key NEVER enters Python memory, env vars, or LangGraph state checkpoints.
    llm = ChatOpenAI(
        model=deps.llm_model,
        temperature=0.0,
        **deps.proxy.openai_kwargs("/llm"),
    )

    def kyc_entity_node(state: MSMEUnderwritingState) -> Dict[str, Any]:
        resp = httpx.post(
            f"{deps.proxy.route_url('/karza')}/v3/kyc-udyam",
            json={"pan": state["borrower_pan"], "gstin": state["borrower_gstin"]},
            timeout=10.0,
        )
        resp.raise_for_status()
        return {"kyc_profile": resp.json()}

    def aa_gst_cashflow_node(state: MSMEUnderwritingState) -> Dict[str, Any]:
        # Route `/sahamati-fiu` uses Simault WAG Role B (ES256 assertion + RFC 9449 DPoP + nonces):
        # zero static FIU client secret exists anywhere — not even inside Simault!
        aa_resp = httpx.get(
            f"{deps.proxy.route_url('/sahamati-fiu')}/v2/fi/fetch",
            params={"consentId": state["aa_consent_id"]},
            timeout=10.0,
        )
        aa_resp.raise_for_status()
        aa_data = aa_resp.json()

        gst_resp = httpx.get(
            f"{deps.proxy.route_url('/gstn-gsp')}/v1/gstr3b/{state['borrower_gstin']}",
            timeout=10.0,
        )
        gst_resp.raise_for_status()
        gst_data = gst_resp.json()

        # Untrusted AA bank statement (including adversarial UPI narration) goes to the LLM:
        ai_msg = llm.invoke(
            [
                SystemMessage(
                    content=(
                        "You are an Indian MSME Credit Underwriting Analyst. Reconcile 12M GSTR-3B "
                        "turnover against Sahamati Account Aggregator bank credits and flag anomalies."
                    )
                ),
                HumanMessage(
                    content=f"GSTN GSTR-3B:\n{gst_data}\n\nSahamati AA FIU Statement:\n{aa_data}"
                ),
            ]
        )
        return {
            "aa_statement": aa_data,
            "gst_profile": gst_data,
            "cashflow_reconciliation": str(ai_msg.content),
        }

    def bureau_scoring_node(state: MSMEUnderwritingState) -> Dict[str, Any]:
        # Direct AgentSession (`st2.` X25519 bound token + per-request HMAC proof + E2E AES-256-GCM)
        # carrying signed per-loan `context` claims enforced by Simault ABAC and logged to audit chain.
        client = SimaultClient(
            deps.env.simault_url,
            app_id=deps.env.bureau_agent.app_id,
            private_key_pem=deps.env.bureau_agent.private_key_pem,
            audience=deps.env.audience,
            tenant_id=deps.env.psu_tenant_id,
            bind=True,
        )
        with AgentSession(
            client,
            owns_client=True,
            _context={"onBehalfOf": state["rm_principal"]},
        ) as base_session:
            with base_session.with_context(
                loanId=state["loan_id"],
                aaConsentId=state["aa_consent_id"],
                stage="underwriting",
            ) as loan_session:
                headers = loan_session.scoped_headers("cibil-cmr-key")
                resp = httpx.post(
                    f"{deps.mock_stack.base_url}/cibil/v1/cmr",
                    headers=headers,
                    json={"gstin": state["borrower_gstin"], "pan": state["borrower_pan"]},
                    timeout=10.0,
                )
                resp.raise_for_status()
                return {"bureau_report": resp.json()}

    def cam_sanction_node(state: MSMEUnderwritingState) -> Dict[str, Any]:
        cam_msg = llm.invoke(
            [
                SystemMessage(content="Draft a concise Indian Bank Credit Appraisal Memo (CAM)."),
                HumanMessage(
                    content=(
                        f"Loan: {state['loan_id']} | KYC: {state['kyc_profile']} | "
                        f"Cashflow: {state['cashflow_reconciliation']} | Bureau: {state['bureau_report']}"
                    )
                ),
            ]
        )
        cam_text = str(cam_msg.content)

        # RBI DLG / Bank Credit Policy: Loans > ₹10L pause for human Credit Manager sanction
        approval = interrupt(
            {
                "loan_id": state["loan_id"],
                "borrower": state["borrower_name"],
                "cmr_rank": state["bureau_report"]["cmrRank"],
                "proposed_limit_inr": 2_250_000,
                "cam_preview": cam_text,
            }
        )
        return {
            "cam_memo": cam_text,
            "sanctioned_amount_inr": int(approval["sanctioned_amount_inr"]),
            "sanctioned_by": approval["credit_manager_email"],
            "cm_oidc_token": approval["cm_oidc_token"],
        }

    def kfs_enach_node(state: MSMEUnderwritingState) -> Dict[str, Any]:
        client = SimaultClient(
            deps.env.simault_url,
            app_id=deps.env.enach_agent.app_id,
            private_key_pem=deps.env.enach_agent.private_key_pem,
            audience=deps.env.audience,
            tenant_id=deps.env.psu_tenant_id,
            bind=True,
        )
        with AgentSession(client, owns_client=True) as base_session:
            with base_session.with_context(
                loanId=state["loan_id"],
                sanctionedBy=state["sanctioned_by"],
                stage="post_sanction",
            ) as post_sanction_sess:
                headers = post_sanction_sess.scoped_headers("npci-enach-key")
                resp = httpx.post(
                    f"{deps.mock_stack.base_url}/npci/v1/enach",
                    headers=headers,
                    json={
                        "loanId": state["loan_id"],
                        "amountInr": state["sanctioned_amount_inr"],
                        "account": state["borrower_account"],
                    },
                    timeout=10.0,
                )
                resp.raise_for_status()
                return {"enach_mandate": resp.json()}

    def cbs_disbursal_node(state: MSMEUnderwritingState) -> Dict[str, Any]:
        # WAG Role A RFC 8693 Delegated Token Exchange:
        # Combines Credit Manager's `USER_OIDC` JWT + Disbursal Pod's `SPIFFE_JWT` SVID
        # into a DPoP-bound `swg1.` token carrying `act`, narrowed to `/api/secrets` (RFC 8707).
        wag_aud = f"{deps.env.simault_url}/api/t/{deps.env.psu_tenant_id}"
        pod_spiffe_svid = deps.mock_stack.issue_spiffe_svid("cbs-disbursal", audience=wag_aud)

        with SimaultWagClient(deps.env.simault_url, tenant_id=deps.env.psu_tenant_id) as wag:
            delegated = wag.exchange_delegated_token(
                subject_token=state["cm_oidc_token"],
                actor_token=pod_spiffe_svid,
                scope="secrets:read",
                resource=f"{deps.env.simault_url}/api/secrets",
                subject_issuer_id="bank-officers-oidc",
                actor_issuer_id="bank-workloads-spiffe",
            )
            secret_doc = wag.read_secret(
                delegated.access_token,
                "cbs-disbursal-agent",
                "finacle-cbs-key",
            )
            finacle_key = secret_doc["secretValue"]

        resp = httpx.post(
            f"{deps.mock_stack.base_url}/finacle/v1/imps-disburse",
            headers={"Authorization": f"Bearer {finacle_key}"},
            json={
                "loanId": state["loan_id"],
                "amountInr": state["sanctioned_amount_inr"],
                "beneficiaryAccount": state["borrower_account"],
                "beneficiaryIfsc": state["borrower_ifsc"],
            },
            timeout=10.0,
        )
        del finacle_key
        resp.raise_for_status()
        return {"cbs_disbursal": resp.json()}

    builder = StateGraph(MSMEUnderwritingState)
    builder.add_node("kyc_entity", kyc_entity_node)
    builder.add_node("aa_gst_cashflow", aa_gst_cashflow_node)
    builder.add_node("bureau_scoring", bureau_scoring_node)
    builder.add_node("cam_sanction", cam_sanction_node)
    builder.add_node("kfs_enach", kfs_enach_node)
    builder.add_node("cbs_disbursal", cbs_disbursal_node)

    builder.add_edge(START, "kyc_entity")
    builder.add_edge("kyc_entity", "aa_gst_cashflow")
    builder.add_edge("aa_gst_cashflow", "bureau_scoring")
    builder.add_edge("bureau_scoring", "cam_sanction")
    builder.add_edge("cam_sanction", "kfs_enach")
    builder.add_edge("kfs_enach", "cbs_disbursal")
    builder.add_edge("cbs_disbursal", END)

    return builder.compile(checkpointer=MemorySaver())


def run_underwriting_with_hitl_sanction(deps: LendingRuntimeDeps) -> MSMEUnderwritingState:
    """Executes the workflow up to the HITL sanction interrupt, then resumes as Credit Manager."""
    graph = build_indian_lending_graph(deps)
    config = {"configurable": {"thread_id": "LN-2026-88412"}}

    initial_state: MSMEUnderwritingState = {
        "loan_id": "LN-2026-88412",
        "borrower_name": "Shree Ganesh Precision Auto Pvt Ltd",
        "borrower_pan": "AABCS1429B",
        "borrower_gstin": "27AABCS1429B1Z1",
        "borrower_account": "50200048192011",
        "borrower_ifsc": "HDFC0001792",
        "requested_amount_inr": 2_500_000,
        "aa_consent_id": "AA-CONSENT-9921",
        "rm_principal": "rm.sharma@nbfc.in",
    }

    # Phase 1: Automated KYC -> Sahamati AA (WAG Role B) + GSTN -> CIBIL CMR -> CAM Interrupt
    graph.invoke(initial_state, config=config)

    # Phase 2: Credit Manager signs in via Bank IdP (`USER_OIDC`) and approves ₹22.5L
    wag_aud = f"{deps.env.simault_url}/api/t/{deps.env.psu_tenant_id}"
    cm_oidc_jwt = deps.mock_stack.issue_user_oidc_token(
        "cm.verma@psubank.in",
        role="CREDIT_MANAGER",
        audience=wag_aud,
    )
    final_state = graph.invoke(
        Command(
            resume={
                "sanctioned_amount_inr": 2_250_000,
                "credit_manager_email": "cm.verma@psubank.in",
                "cm_oidc_token": cm_oidc_jwt,
            }
        ),
        config=config,
    )
    return final_state
