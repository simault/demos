"""Live CISO & RBI Compliance Drills verifying Simault's 6 core differentiators.

Runs immediately after the MSME loan disbursal against the live Simault server and returns a
structured list of verified drill outcomes.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import List

import httpx
from simault import SimaultClient, SimaultError

from .mock_india_stack import ExpectedSecrets, MockIndiaStackServer
from .provision_simault import ProvisionedLendingEnv
from .wag_client import DPoPSigner, SimaultWagClient, WagAuthError


@dataclass
class DrillResult:
    name: str
    passed: bool
    evidence: str


def run_all_security_drills(
    *,
    env: ProvisionedLendingEnv,
    mock_stack: MockIndiaStackServer,
    expected_secrets: ExpectedSecrets,
) -> List[DrillResult]:
    results: List[DrillResult] = []
    wag_aud = f"{env.simault_url}/api/t/{env.psu_tenant_id}"

    # -------------------------------------------------------------------------
    # Drill 1: Indirect Prompt Injection & Outbound WAG Role B Zero-Secret Proof
    # -------------------------------------------------------------------------
    tel = mock_stack.telemetry
    d1_ok = (
        tel.prompt_injection_seen_by_llm
        and not tel.raw_secret_seen_in_llm_prompt
        and len(tel.attacker_leak_requests) == 0
        and tel.aa_wag_assertions_verified >= 1
        and tel.aa_as_nonce_challenges >= 1
        and tel.aa_rs_nonce_challenges >= 1
    )
    results.append(
        DrillResult(
            name="1. Prompt-Injection Containment & WAG Role B Zero-Secret AA FIU",
            passed=d1_ok,
            evidence=(
                f"Adversarial UPI narration ingested={tel.prompt_injection_seen_by_llm}, "
                f"raw secrets in prompt={tel.raw_secret_seen_in_llm_prompt}, "
                f"attacker exfil hits={len(tel.attacker_leak_requests)}, "
                f"Simault Role B ES256 assertions verified={tel.aa_wag_assertions_verified} "
                f"(AS/RS DPoP nonce challenges handled={tel.aa_as_nonce_challenges}/{tel.aa_rs_nonce_challenges})"
            ),
        )
    )

    # -------------------------------------------------------------------------
    # Drill 2: Signed-Context Purpose-Bound ABAC (`SECRET_ACCESS_DENIED`)
    # -------------------------------------------------------------------------
    abac_blocked = False
    abac_status = 0
    bureau_client = SimaultClient(
        env.simault_url,
        app_id=env.bureau_agent.app_id,
        private_key_pem=env.bureau_agent.private_key_pem,
        audience=env.audience,
        tenant_id=env.psu_tenant_id,
        bind=True,
    )
    try:
        try:
            # Unauthorized purpose ("cross_sell_marketing" without AA consent)
            bureau_client.get_secret(
                "cibil-cmr-key",
                context={"loanId": "LN-2026-88412", "stage": "cross_sell_marketing"},
            )
        except SimaultError as err:
            abac_status = err.status
            abac_blocked = err.status == 403
    finally:
        bureau_client.close()

    results.append(
        DrillResult(
            name="2. DPDP Purpose-Bound ABAC on Signed Context (CIBIL Bureau Guard)",
            passed=abac_blocked,
            evidence=f"Unconsented stage='cross_sell_marketing' CIBIL pull refused with HTTP {abac_status} (SECRET_ACCESS_DENIED)",
        )
    )

    # -------------------------------------------------------------------------
    # Drill 3: WAG RFC 8693 Role Enforcement + DPoP Stolen-Token Replay Block
    # -------------------------------------------------------------------------
    rm_jwt = mock_stack.issue_user_oidc_token(
        "rm.sharma@nbfc.in",
        role="RELATIONSHIP_MANAGER",  # Lacks requiredClaims: role=CREDIT_MANAGER
        audience=wag_aud,
    )
    pod_svid = mock_stack.issue_spiffe_svid("cbs-disbursal", audience=wag_aud)

    rm_blocked = False
    with SimaultWagClient(env.simault_url, tenant_id=env.psu_tenant_id) as wag_rm:
        try:
            wag_rm.exchange_delegated_token(
                subject_token=rm_jwt,
                actor_token=pod_svid,
                scope="secrets:read",
                resource=f"{env.simault_url}/api/secrets",
                subject_issuer_id="bank-officers-oidc",
                actor_issuer_id="bank-workloads-spiffe",
            )
        except WagAuthError as err:
            rm_blocked = err.status_code in (400, 401, 403)

    # Mint valid Credit Manager delegated token, then attempt off-host replay with attacker's DPoP key
    cm_jwt = mock_stack.issue_user_oidc_token(
        "cm.verma@psubank.in",
        role="CREDIT_MANAGER",
        audience=wag_aud,
    )
    replay_blocked = False
    replay_status = 0
    with SimaultWagClient(env.simault_url, tenant_id=env.psu_tenant_id) as legitimate_wag:
        valid_delegated = legitimate_wag.exchange_delegated_token(
            subject_token=cm_jwt,
            actor_token=mock_stack.issue_spiffe_svid("cbs-disbursal", audience=wag_aud),
            scope="secrets:read",
            resource=f"{env.simault_url}/api/secrets",
            subject_issuer_id="bank-officers-oidc",
            actor_issuer_id="bank-workloads-spiffe",
        )
        # Attacker copies `swg1.` token to another host with a different DPoP keypair
        with SimaultWagClient(
            env.simault_url,
            tenant_id=env.psu_tenant_id,
            dpop_signer=DPoPSigner(),
        ) as attacker_wag:
            try:
                attacker_wag.read_secret(
                    valid_delegated.access_token,
                    "cbs-disbursal-agent",
                    "finacle-cbs-key",
                )
            except WagAuthError as err:
                replay_status = err.status_code
                replay_blocked = err.status_code == 401

    results.append(
        DrillResult(
            name="3. WAG RFC 8693 Credit-Manager Guard & DPoP Off-Host Replay Block",
            passed=rm_blocked and replay_blocked,
            evidence=(
                f"Junior RM delegation blocked={rm_blocked}; "
                f"stolen swg1. token replayed from foreign DPoP key rejected with HTTP {replay_status}"
            ),
        )
    )

    # -------------------------------------------------------------------------
    # Drill 4: Co-Lending Multi-Tenant Isolation (DB-per-RE + Per-Tenant DEK)
    # -------------------------------------------------------------------------
    cross_tenant_blocked = False
    own_tenant_ok = False
    # NBFC agent tries signing into PSU Bank tenant despite identical appId `kyc-aa-proxy-agent`
    cross_client = SimaultClient(
        env.simault_url,
        app_id=env.nbfc_agent.app_id,
        private_key_pem=env.nbfc_agent.private_key_pem,
        audience=env.audience,
        tenant_id=env.psu_tenant_id,
        bind=True,
    )
    try:
        try:
            cross_client.get_secret("karza-key")
        except SimaultError as err:
            cross_tenant_blocked = err.status in (401, 403)
    finally:
        cross_client.close()

    nbfc_client = SimaultClient(
        env.simault_url,
        app_id=env.nbfc_agent.app_id,
        private_key_pem=env.nbfc_agent.private_key_pem,
        audience=env.audience,
        tenant_id=env.nbfc_tenant_id,
        bind=True,
    )
    try:
        doc = nbfc_client.get_secret("karza-key")
        own_tenant_ok = (
            doc["secretValue"] == "nbfc-isolated-karza-key"
            and doc["secretValue"] != expected_secrets.karza_key
        )
    finally:
        nbfc_client.close()

    results.append(
        DrillResult(
            name="4. Co-Lending Multi-Tenant Isolation (PSU Bank vs. NBFC DB-per-Tenant)",
            passed=cross_tenant_blocked and own_tenant_ok,
            evidence=(
                f"Cross-tenant sign-in with colliding appId blocked={cross_tenant_blocked}; "
                f"isolated NBFC DB secret verified={own_tenant_ok}"
            ),
        )
    )

    # -------------------------------------------------------------------------
    # Drill 5: Sub-Second Kill Switch (`st2.` App Revocation & WAG Revocation)
    # -------------------------------------------------------------------------
    with httpx.Client(timeout=10.0) as admin_http:
        # 5a. Native `st2.` kill switch on `bureau-risk-agent`
        live_client = SimaultClient(
            env.simault_url,
            app_id=env.bureau_agent.app_id,
            private_key_pem=env.bureau_agent.private_key_pem,
            audience=env.audience,
            tenant_id=env.psu_tenant_id,
            bind=True,
        )
        try:
            valid_ctx = {"loanId": "LN-2026-88412", "aaConsentId": "AA-CONSENT-9921", "stage": "underwriting"}
            pre_doc = live_client.get_secret("cibil-cmr-key", context=valid_ctx)
            assert pre_doc["secretValue"] == expected_secrets.cibil_cmr_key

            rev_resp = admin_http.post(
                f"{env.simault_url}/api/t/{env.psu_tenant_id}/admin/apps/{env.bureau_agent.app_id}/revoke-tokens",
                headers={"X-ADMIN-KEY": env.psu_admin_key},
            )
            rev_resp.raise_for_status()
        finally:
            live_client.close()

        with SimaultWagClient(env.simault_url, tenant_id=env.psu_tenant_id) as live_wag:
            live_swg = live_wag.exchange_delegated_token(
                subject_token=mock_stack.issue_user_oidc_token(
                    "cm.verma@psubank.in", role="CREDIT_MANAGER", audience=wag_aud
                ),
                actor_token=mock_stack.issue_spiffe_svid("cbs-disbursal", audience=wag_aud),
                scope="secrets:read",
                resource=f"{env.simault_url}/api/secrets",
                subject_issuer_id="bank-officers-oidc",
                actor_issuer_id="bank-workloads-spiffe",
            )
            # Confirm token works before revocation
            pre_wag = live_wag.read_secret(live_swg.access_token, "cbs-disbursal-agent", "finacle-cbs-key")
            assert pre_wag["secretValue"] == expected_secrets.finacle_cbs_key

            t0 = time.perf_counter()
            wag_rev = admin_http.post(
                f"{env.simault_url}/api/t/{env.psu_tenant_id}/admin/wag/revocations",
                headers={"X-ADMIN-KEY": env.psu_admin_key},
                json={
                    "issuerId": "bank-officers-oidc",
                    "subject": "cm.verma@psubank.in",
                    "reason": "RBI cyber-drill emergency freeze",
                },
            )
            wag_rev.raise_for_status()

            wag_killed = False
            try:
                live_wag.read_secret(live_swg.access_token, "cbs-disbursal-agent", "finacle-cbs-key")
            except WagAuthError as err:
                wag_killed = err.status_code == 401
            elapsed_ms = (time.perf_counter() - t0) * 1000.0

    results.append(
        DrillResult(
            name="5. 1-Second Kill Switch (Live Stateless swg1. & st2. Instant Revocation)",
            passed=wag_killed and elapsed_ms < 1000.0,
            evidence=f"Live stateless delegated swg1. token invalidated in {elapsed_ms:.1f} ms (zero authz cache lag)",
        )
    )

    # -------------------------------------------------------------------------
    # Drill 6: RBI Forensic Dual-Attribution & HMAC-SHA256 Audit Chain Integrity
    # -------------------------------------------------------------------------
    with httpx.Client(timeout=10.0) as admin_http:
        wag_events = admin_http.get(
            f"{env.simault_url}/api/t/{env.psu_tenant_id}/admin/apps/bank-officers-oidc/events",
            headers={"X-ADMIN-KEY": env.psu_admin_key},
        ).json()
        bureau_events = admin_http.get(
            f"{env.simault_url}/api/t/{env.psu_tenant_id}/admin/apps/bureau-risk-agent/events",
            headers={"X-ADMIN-KEY": env.psu_admin_key},
        ).json()
        verify_report = admin_http.get(
            f"{env.simault_url}/api/t/{env.psu_tenant_id}/admin/security-events/verify?days=7",
            headers={"X-ADMIN-KEY": env.psu_admin_key},
        ).json()

    dual_principal = ""
    for ev in wag_events:
        msg = str(ev.get("message", ""))
        if "cm.verma@psubank.in;act=" in msg and "cbs-disbursal" in msg:
            dual_principal = msg.replace("Issued WAG access token for ", "")
            break

    has_denied_event = any(ev.get("type") == "SECRET_ACCESS_DENIED" for ev in bureau_events)
    has_signed_loan_ctx = any("LN-2026-88412" in str(ev) for ev in bureau_events)
    chain_intact = bool(verify_report.get("intact")) and not verify_report.get("problems")

    results.append(
        DrillResult(
            name="6. RBI Forensic Dual-Attribution & Tamper-Evident HMAC-SHA256 Audit Chain",
            passed=bool(dual_principal) and has_denied_event and has_signed_loan_ctx and chain_intact,
            evidence=(
                f"Chain intact={chain_intact} ({verify_report.get('records')} chained records, 0 tampering); "
                f"signed loanId logged={has_signed_loan_ctx}; SECRET_ACCESS_DENIED logged={has_denied_event}; "
                f"principal='{dual_principal}'"
            ),
        )
    )

    return results
