"""End-to-end orchestrator for the Indian MSME Digital Lending Demo (LangGraph + Simault + WAG).

Usage:
    python -m src.main --simault-url http://127.0.0.1:8080 --admin-key <VAULT_ADMIN_API_KEY>
"""

from __future__ import annotations

import argparse
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Optional

from simault import SecretlessProxyClient

from .lending_workflow import LendingRuntimeDeps, run_underwriting_with_hitl_sanction
from .mock_india_stack import ExpectedSecrets, MockIndiaStackServer
from .provision_simault import provision_lending_environment
from .verify_differentiators import run_all_security_drills


def _pick_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _banner(title: str) -> None:
    print(f"\n{'=' * 88}\n  {title}\n{'=' * 88}")


def run_complete_demo(
    *,
    simault_url: str,
    admin_key: str,
    audience: str,
    simault_cli_bin: str,
    live_openai_key: Optional[str] = None,
    llm_model: str = "gpt-4o-mini",
) -> int:
    _banner("SIMAULT x LANGGRAPH — INDIAN MSME DIGITAL LENDING & CO-LENDING DEMO")
    print(f"  Simault Control & Data Plane : {simault_url}")
    print(f"  Simault CLI Sidecar Binary   : {simault_cli_bin}")
    print(
        f"  LLM Upstream Mode            : "
        f"{'Live OpenAI via simault proxy' if live_openai_key else 'Offline Mock OpenAI via simault proxy'}"
    )

    expected_secrets = ExpectedSecrets()
    runtime_dir = Path(tempfile.mkdtemp(prefix="simault-india-lending-"))
    proxy_proc: Optional[subprocess.Popen[str]] = None

    try:
        with MockIndiaStackServer(expected_secrets=expected_secrets) as mock_stack:
            print(f"  Mock India Stack Ecosystem   : {mock_stack.base_url} (IdP, SPIFFE, Sahamati AA FIU, GSTN, Karza, CIBIL, NPCI, Finacle CBS)")

            # 1. Provision Co-Lending Tenants, Agents, CSFLE Secrets, ABAC Policies & WAG Issuers
            _banner("PHASE 1 — PROVISION CO-LENDING TENANTS, SECRETS, ABAC & WAG ISSUERS")
            env = provision_lending_environment(
                simault_url=simault_url,
                operator_admin_key=admin_key,
                audience=audience,
                mock_stack=mock_stack,
                expected_secrets=expected_secrets,
                runtime_dir=runtime_dir,
                live_openai_key=live_openai_key,
            )
            print(f"  [+] PSU Bank RE Tenant (80%) : {env.psu_tenant_id} (isolated MongoDB DB + CSFLE DEK)")
            print(f"  [+] NBFC RE Tenant (20%)     : {env.nbfc_tenant_id} (isolated MongoDB DB + CSFLE DEK)")
            print("  [+] Registered Agents        : kyc-aa-proxy-agent, bureau-risk-agent, kfs-enach-agent, cbs-disbursal-agent")
            print("  [+] Configured WAG Issuers   : bank-workloads-spiffe (SPIFFE_JWT) + bank-officers-oidc (USER_OIDC)")

            # 2. Start `simault proxy` sidecar (Secret routes + WAG Role B DPoP route for Sahamati AA FIU!)
            _banner("PHASE 2 — LAUNCH `simault proxy` SECRETLESS LOOPBACK SIDECAR")
            proxy_port = _pick_free_loopback_port()
            proxy_listen = f"127.0.0.1:{proxy_port}"
            llm_upstream = "https://api.openai.com/v1" if live_openai_key else f"{mock_stack.base_url}/llm/v1"

            aa_wag_route = (
                f"/sahamati-fiu={mock_stack.base_url}/aa-fiu,"
                f"wag_token_url={mock_stack.base_url}/aa-auth/oauth/token,"
                f"wag_aud={mock_stack.base_url}/aa-fiu,"
                f"wag_scope=fi:fetch,"
                f"wag_dpop=true"
            )
            proxy_cmd = [
                simault_cli_bin,
                "--url",
                simault_url,
                "--tenant",
                env.psu_tenant_id,
                "proxy",
                "--app",
                env.proxy_agent.app_id,
                "--key-file",
                str(env.proxy_agent.private_key_path),
                "--audience",
                audience,
                "--listen",
                proxy_listen,
                "--allow-insecure-http",
                "--context",
                "workflow=msme-working-capital",
                "--route",
                f"/llm={llm_upstream},secret=llm-key",
                "--route",
                f"/karza={mock_stack.base_url}/karza,secret=karza-key,header=x-karza-key,prefix=",
                "--route",
                f"/gstn-gsp={mock_stack.base_url}/gstn,secret=gstn-gsp-key",
                "--route",
                aa_wag_route,
            ]
            proxy_proc = subprocess.Popen(
                proxy_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )

            proxy_client = SecretlessProxyClient(f"http://{proxy_listen}")
            try:
                health = proxy_client.wait_ready(timeout=15.0)
            except Exception as exc:
                out = ""
                if proxy_proc.poll() is not None and proxy_proc.stdout is not None:
                    out = proxy_proc.stdout.read()
                raise RuntimeError(
                    f"simault proxy failed to become ready (exit={proxy_proc.poll()}):\n{out}"
                ) from exc
            print(f"  [+] simault proxy ready on   : http://{proxy_listen} (status={health.get('status')})")
            print("      • /llm          -> OpenAI-compatible LLM (secret=llm-key, zero key in Python)")
            print("      • /karza        -> Karza KYC/CKYC/Udyam  (secret=karza-key, x-karza-key)")
            print("      • /gstn-gsp     -> GSTN GSP GSTR-3B      (secret=gstn-gsp-key)")
            print("      • /sahamati-fiu -> Sahamati AA FIU       (WAG Role B ES256 + RFC 9449 DPoP — ZERO stored secret!)")

            # 3. Execute 6-Node LangGraph Workflow with Human-in-the-Loop Credit Manager Sanction
            _banner("PHASE 3 — EXECUTE 6-NODE LANGGRAPH MSME UNDERWRITING & DISBURSAL")
            deps = LendingRuntimeDeps(
                env=env,
                proxy=proxy_client,
                mock_stack=mock_stack,
                llm_model=llm_model,
            )
            final_state = run_underwriting_with_hitl_sanction(deps)

            print(f"  [Node 1] KYC & Udyam         : {final_state['kyc_profile']['udyamRegistration']} ({final_state['kyc_profile']['panStatus']})")
            print(f"  [Node 2] AA (WAG) + GSTN LLM : {final_state['cashflow_reconciliation'][:115]}...")
            print(
                f"  [Node 3] CIBIL Bureau (st2.) : CMR-{final_state['bureau_report']['cmrRank']} | "
                f"Promoter Score {final_state['bureau_report']['promoterConsumerScore']} (E2E AES-256-GCM sealed)"
            )
            print(
                f"  [Node 4] HITL CAM Sanction   : ₹{final_state['sanctioned_amount_inr']:,} approved by "
                f"{final_state['sanctioned_by']} (LangGraph interrupt/resume)"
            )
            print(
                f"  [Node 5] RBI KFS & e-NACH    : UMRN {final_state['enach_mandate']['umrn']} "
                f"(APR {final_state['enach_mandate']['aprPct']}%, {final_state['enach_mandate']['coolingOffDays']}d cooling-off)"
            )
            print(
                f"  [Node 6] CBS Disbursal (WAG) : {final_state['cbs_disbursal']['status']} | "
                f"UTR {final_state['cbs_disbursal']['utr']} via RFC 8693 `act` Delegation"
            )

            # 4. Run 6 Live CISO & RBI Compliance Drills
            _banner("PHASE 4 — LIVE CISO & RBI COMPLIANCE DIFFERENTIATOR DRILLS")
            drills = run_all_security_drills(
                env=env,
                mock_stack=mock_stack,
                expected_secrets=expected_secrets,
            )
            all_passed = True
            for d in drills:
                badge = "PASS" if d.passed else "FAIL"
                if not d.passed:
                    all_passed = False
                print(f"  [{badge}] {d.name}")
                print(f"         └─ {d.evidence}")

            _banner("FINAL SCORECARD")
            passed_count = sum(1 for d in drills if d.passed)
            print(f"  Loan Application LN-2026-88412 : DISBURSED (UTR {final_state['cbs_disbursal']['utr']})")
            print(f"  Security & RBI Drills Passed   : {passed_count}/{len(drills)}")
            return 0 if all_passed else 1

    finally:
        if proxy_proc is not None and proxy_proc.poll() is None:
            proxy_proc.terminate()
            try:
                proxy_proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proxy_proc.kill()
        shutil.rmtree(runtime_dir, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Simault x LangGraph Indian MSME Digital Lending Demo")
    parser.add_argument(
        "--simault-url",
        default=os.environ.get("SIMAULT_URL", "http://127.0.0.1:8080"),
        help="Base URL of running Simault server",
    )
    parser.add_argument(
        "--admin-key",
        default=os.environ.get("VAULT_ADMIN_API_KEY", ""),
        help="Simault operator X-ADMIN-KEY",
    )
    parser.add_argument(
        "--audience",
        default=os.environ.get("VAULT_AUTH_AUDIENCE", ""),
        help="Simault vault.auth.audience (defaults to --simault-url)",
    )
    parser.add_argument(
        "--simault-cli",
        default=os.environ.get("SIMAULT_CLI_BIN") or shutil.which("simault") or "",
        help="Path to the `simault` Go CLI binary",
    )
    parser.add_argument(
        "--openai-api-key",
        default=os.environ.get("OPENAI_API_KEY", ""),
        help="Optional live OpenAI API key (stored in Simault and injected by simault proxy)",
    )
    parser.add_argument(
        "--llm-model",
        default=os.environ.get("LLM_MODEL", "gpt-4o-mini"),
        help="Model name for LangChain ChatOpenAI",
    )
    args = parser.parse_args()

    if not args.admin_key:
        print("ERROR: --admin-key (or VAULT_ADMIN_API_KEY) is required.", file=sys.stderr)
        return 2
    if not args.simault_cli or not Path(args.simault_cli).exists():
        print("ERROR: `simault` CLI binary not found. Put `simault` on PATH or set SIMAULT_CLI_BIN.", file=sys.stderr)
        return 2

    audience = args.audience or args.simault_url
    return run_complete_demo(
        simault_url=args.simault_url,
        admin_key=args.admin_key,
        audience=audience,
        simault_cli_bin=args.simault_cli,
        live_openai_key=args.openai_api_key or None,
        llm_model=args.llm_model,
    )


if __name__ == "__main__":
    raise SystemExit(main())
