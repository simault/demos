"""Multi-tenant Co-Lending control-plane provisioning on Simault.

Creates:
1. Two isolated Regulated Entity (RE) tenants (`psu-bank-colend-*` & `nbfc-ownbook-*`) with
   database-per-tenant isolation and per-tenant Explicit MongoDB CSFLE data keys.
2. Four least-privilege agent apps with Ed25519 keys (`SimaultClient.complete_registration`):
   - `kyc-aa-proxy-agent` (used by `simault proxy` for secretless LLM, Karza, GSTN & WAG Role B AA FIU)
   - `bureau-risk-agent` (sender-constrained `st2.` + E2E AES-256-GCM + signed-context ABAC)
   - `kfs-enach-agent` (post-sanction RBI KFS & NPCI e-NACH registration)
   - `cbs-disbursal-agent` (accessed strictly via WAG RFC 8693 human-to-agent delegation)
3. Default-deny ABAC policies (`POST /api/t/{tenant}/admin/policies`) enforcing signed context
   claims (`stage`, `aaConsentId`) and outbound WAG audience scoping (`wag/audience/...`).
4. Trusted WAG issuers (`SPIFFE_JWT` for lending pods + `USER_OIDC` for Credit Managers).
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

import httpx
from simault import SimaultClient, generate_key_pair

from .mock_india_stack import ExpectedSecrets, MockIndiaStackServer


@dataclass
class AgentCredentials:
    app_id: str
    private_key_pem: str
    private_key_path: Path


@dataclass
class ProvisionedLendingEnv:
    simault_url: str
    audience: str
    psu_tenant_id: str
    psu_admin_key: str
    nbfc_tenant_id: str
    nbfc_admin_key: str
    proxy_agent: AgentCredentials
    bureau_agent: AgentCredentials
    enach_agent: AgentCredentials
    nbfc_agent: AgentCredentials


def _check(resp: httpx.Response, action: str) -> Any:
    if resp.status_code >= 300:
        raise RuntimeError(f"{action} failed (HTTP {resp.status_code}): {resp.text}")
    return resp.json() if resp.content else {}


def _create_tenant(http: httpx.Client, simault_url: str, operator_key: str, prefix: str, display_name: str) -> tuple[str, str]:
    suffix = secrets.token_hex(3)
    tenant_id = f"{prefix}-{suffix}"
    resp = http.post(
        f"{simault_url}/api/tenants",
        headers={"X-ADMIN-KEY": operator_key},
        json={"tenantId": tenant_id, "name": display_name},
    )
    body = _check(resp, f"Create tenant {tenant_id}")
    return body["tenantId"], body["adminKey"]


def _register_agent_with_key(
    http: httpx.Client,
    *,
    simault_url: str,
    audience: str,
    tenant_id: str,
    tenant_admin_key: str,
    app_id: str,
    description: str,
    key_dir: Path,
) -> AgentCredentials:
    reg = _check(
        http.post(
            f"{simault_url}/api/t/{tenant_id}/admin/apps",
            headers={"X-ADMIN-KEY": tenant_admin_key},
            json={
                "appId": app_id,
                "description": description,
                "secretEngine": "stored",
            },
        ),
        f"Create app {app_id} in {tenant_id}",
    )
    client = SimaultClient(
        simault_url,
        app_id=app_id,
        audience=audience,
        tenant_id=tenant_id,
    )
    try:
        _, _, priv_pem = client.complete_registration(reg["registrationToken"], algorithm="auto")
    finally:
        client.close()

    key_path = key_dir / f"{tenant_id}-{app_id}.pem"
    key_path.write_text(priv_pem, encoding="utf-8")
    key_path.chmod(0o600)

    return AgentCredentials(app_id=app_id, private_key_pem=priv_pem, private_key_path=key_path)


def provision_lending_environment(
    *,
    simault_url: str,
    operator_admin_key: str,
    audience: str,
    mock_stack: MockIndiaStackServer,
    expected_secrets: ExpectedSecrets,
    runtime_dir: Path,
    live_openai_key: Optional[str] = None,
) -> ProvisionedLendingEnv:
    simault_url = simault_url.rstrip("/")
    runtime_dir.mkdir(parents=True, exist_ok=True)

    with httpx.Client(timeout=15.0) as http:
        # 1. Two Co-Lending Regulated Entity (RE) tenants — separate MongoDB DBs & CSFLE DEKs
        psu_tid, psu_key = _create_tenant(
            http, simault_url, operator_admin_key, "psu-bank-colend", "PSU Bank Co-Lending (80% Share)"
        )
        nbfc_tid, nbfc_key = _create_tenant(
            http, simault_url, operator_admin_key, "nbfc-ownbook", "Originating NBFC Co-Lending (20% Share)"
        )

        # Configure mock Sahamati AA FIU to verify Simault Role B's live ES256 JWKS for PSU tenant
        mock_stack.simault_jwks_url = f"{simault_url}/api/t/{psu_tid}/wag/jwks.json"

        # 2. Register Apps & Per-Agent Asymmetric Identities
        proxy_agent = _register_agent_with_key(
            http,
            simault_url=simault_url,
            audience=audience,
            tenant_id=psu_tid,
            tenant_admin_key=psu_key,
            app_id="kyc-aa-proxy-agent",
            description="Secretless Proxy sidecar for LLM, Karza KYC, GSTN GSP & WAG Role B AA FIU",
            key_dir=runtime_dir,
        )
        bureau_agent = _register_agent_with_key(
            http,
            simault_url=simault_url,
            audience=audience,
            tenant_id=psu_tid,
            tenant_admin_key=psu_key,
            app_id="bureau-risk-agent",
            description="LangGraph CIBIL Commercial Bureau Scoring Node",
            key_dir=runtime_dir,
        )
        enach_agent = _register_agent_with_key(
            http,
            simault_url=simault_url,
            audience=audience,
            tenant_id=psu_tid,
            tenant_admin_key=psu_key,
            app_id="kfs-enach-agent",
            description="LangGraph RBI Key Fact Statement & NPCI e-NACH Node",
            key_dir=runtime_dir,
        )
        # cbs-disbursal-agent completes activation, then its key file is shredded immediately so
        # no worker ever holds a native key — access is strictly via WAG RFC 8693 Credit Manager delegation!
        cbs_bootstrap = _register_agent_with_key(
            http,
            simault_url=simault_url,
            audience=audience,
            tenant_id=psu_tid,
            tenant_admin_key=psu_key,
            app_id="cbs-disbursal-agent",
            description="Finacle CBS Direct Disbursal (WAG RFC 8693 Credit Manager Delegation Only)",
            key_dir=runtime_dir,
        )
        cbs_bootstrap.private_key_path.unlink(missing_ok=True)

        # Sibling NBFC tenant app (used in CISO Drill 1 to prove zero cross-tenant leakage)
        nbfc_agent = _register_agent_with_key(
            http,
            simault_url=simault_url,
            audience=audience,
            tenant_id=nbfc_tid,
            tenant_admin_key=nbfc_key,
            app_id="kyc-aa-proxy-agent",
            description="Sibling NBFC tenant agent with identical appId",
            key_dir=runtime_dir,
        )
        _check(
            http.put(
                f"{simault_url}/api/t/{nbfc_tid}/admin/apps/kyc-aa-proxy-agent/secrets/karza-key",
                headers={"X-ADMIN-KEY": nbfc_key},
                json={"value": "nbfc-isolated-karza-key"},
            ),
            "Store NBFC tenant secret",
        )
        _check(
            http.post(
                f"{simault_url}/api/t/{nbfc_tid}/admin/policies",
                headers={"X-ADMIN-KEY": nbfc_key},
                json={
                    "policyId": "allow-nbfc-karza",
                    "appId": "kyc-aa-proxy-agent",
                    "allowedResources": ["secrets/kyc-aa-proxy-agent/karza-key"],
                    "allowedActions": ["read"],
                },
            ),
            "Save NBFC policy",
        )

        # 3. Store Named India Stack / DPI / CBS Secrets (Explicit CSFLE encrypted before reaching MongoDB)
        secrets_to_store: Dict[tuple[str, str], str] = {
            ("kyc-aa-proxy-agent", "llm-key"): live_openai_key or expected_secrets.llm_key,
            ("kyc-aa-proxy-agent", "karza-key"): expected_secrets.karza_key,
            ("kyc-aa-proxy-agent", "gstn-gsp-key"): expected_secrets.gstn_gsp_key,
            ("bureau-risk-agent", "cibil-cmr-key"): expected_secrets.cibil_cmr_key,
            ("kfs-enach-agent", "npci-enach-key"): expected_secrets.npci_enach_key,
            ("cbs-disbursal-agent", "finacle-cbs-key"): expected_secrets.finacle_cbs_key,
        }
        for (app_id, secret_name), secret_val in secrets_to_store.items():
            _check(
                http.put(
                    f"{simault_url}/api/t/{psu_tid}/admin/apps/{app_id}/secrets/{secret_name}",
                    headers={"X-ADMIN-KEY": psu_key},
                    json={"value": secret_val},
                ),
                f"Store secret {app_id}/{secret_name}",
            )

        # 4. Default-Deny ABAC Policies (Signed Context + Outbound WAG Audience Scoping)
        aa_fiu_aud = f"{mock_stack.base_url}/aa-fiu"
        policies = [
            {
                "policyId": "proxy-agent-dpi-secrets",
                "appId": "kyc-aa-proxy-agent",
                "allowedResources": [
                    "secrets/kyc-aa-proxy-agent/llm-key",
                    "secrets/kyc-aa-proxy-agent/karza-key",
                    "secrets/kyc-aa-proxy-agent/gstn-gsp-key",
                ],
                "allowedActions": ["read"],
            },
            {
                "policyId": "proxy-agent-wag-sahamati-fiu",
                "appId": "kyc-aa-proxy-agent",
                "allowedResources": [f"wag/audience/{aa_fiu_aud}"],
                "allowedActions": ["mint_assertion"],
            },
            {
                "policyId": "bureau-requires-underwriting-consent",
                "appId": "bureau-risk-agent",
                "allowedResources": ["secrets/bureau-risk-agent/cibil-cmr-key"],
                "allowedActions": ["read"],
                "conditions": {
                    "stage": "underwriting",
                    "aaConsentId": "AA-CONSENT-9921",
                },
            },
            {
                "policyId": "enach-requires-post-sanction",
                "appId": "kfs-enach-agent",
                "allowedResources": ["secrets/kfs-enach-agent/npci-enach-key"],
                "allowedActions": ["read"],
                "conditions": {"stage": "post_sanction"},
            },
            {
                "policyId": "cbs-disbursal-read",
                "appId": "cbs-disbursal-agent",
                "allowedResources": ["secrets/cbs-disbursal-agent/finacle-cbs-key"],
                "allowedActions": ["read"],
            },
        ]
        for pol in policies:
            _check(
                http.post(
                    f"{simault_url}/api/t/{psu_tid}/admin/policies",
                    headers={"X-ADMIN-KEY": psu_key},
                    json=pol,
                ),
                f"Create policy {pol['policyId']}",
            )

        # 5. Trusted WAG Issuers (Role A: SPIFFE_JWT for Pods + USER_OIDC for Credit Managers)
        wag_audience = f"{simault_url}/api/t/{psu_tid}"
        _check(
            http.put(
                f"{simault_url}/api/t/{psu_tid}/admin/wag/issuers/bank-workloads-spiffe",
                headers={"X-ADMIN-KEY": psu_key},
                json={
                    "issuerType": "SPIFFE_JWT",
                    "issuerUri": mock_stack.spiffe_issuer_uri,
                    "trustDomain": mock_stack.SPIFFE_TRUST_DOMAIN,
                    "jwksUri": mock_stack.spiffe_jwks_uri,
                    "audience": wag_audience,
                    "allowedSubjects": [
                        f"spiffe://{mock_stack.SPIFFE_TRUST_DOMAIN}/ns/lending/sa/cbs-disbursal",
                        f"spiffe://{mock_stack.SPIFFE_TRUST_DOMAIN}/ns/lending/sa/bureau-worker",
                    ],
                    "allowedApps": ["cbs-disbursal-agent", "bureau-risk-agent"],
                    "allowedScopes": ["secrets:read"],
                    "requireDpop": True,
                    "tokenTtlSeconds": 300,
                    "description": "OpenShift / SPIRE Lending Workload Identity",
                },
            ),
            "Configure SPIFFE_JWT WAG issuer",
        )
        _check(
            http.put(
                f"{simault_url}/api/t/{psu_tid}/admin/wag/issuers/bank-officers-oidc",
                headers={"X-ADMIN-KEY": psu_key},
                json={
                    "issuerType": "USER_OIDC",
                    "issuerUri": mock_stack.idp_issuer_uri,
                    "jwksUri": mock_stack.idp_jwks_uri,
                    "audience": wag_audience,
                    "allowedSubjects": [
                        "cm.verma@psubank.in",
                        "rm.sharma@nbfc.in",
                    ],
                    "requiredClaims": {"role": "CREDIT_MANAGER"},
                    "allowedApps": ["cbs-disbursal-agent"],
                    "allowedScopes": ["secrets:read"],
                    "requireDpop": True,
                    "tokenTtlSeconds": 300,
                    "description": "PSU Bank Human Credit Managers (Entra ID / Keycloak OIDC)",
                },
            ),
            "Configure USER_OIDC WAG issuer",
        )

    return ProvisionedLendingEnv(
        simault_url=simault_url,
        audience=audience,
        psu_tenant_id=psu_tid,
        psu_admin_key=psu_key,
        nbfc_tenant_id=nbfc_tid,
        nbfc_admin_key=nbfc_key,
        proxy_agent=proxy_agent,
        bureau_agent=bureau_agent,
        enach_agent=enach_agent,
        nbfc_agent=nbfc_agent,
    )
