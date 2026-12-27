"""Operator side of the demo: one tenant, one Simault identity per Claude agent, default-deny policies.

Everything goes through the released ``simault`` CLI binary, except creating the tenant and
reading the audit trail, which use two REST calls. Admin keys travel in the child process
environment, never in argv, so they do not show up in ``ps``.
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

import httpx


@dataclass(frozen=True)
class AgentSpec:
    app_id: str
    role: str  # sent as the signed context claim `task`
    description: str
    # Named secrets this agent may read, and the context `task` value required to read them.
    grants: Dict[str, Optional[str]]
    # Proxy routes the agent asks for when it signs in for a session.
    routes: Sequence[str]


# Two Claude agents. Each gets its own key pair and its own grants; nothing is shared.
AGENTS: Sequence[AgentSpec] = (
    AgentSpec(
        app_id="claude-triage-agent",
        role="triage",
        description="Claude support triage agent: reads tickets and orders, hands refunds on",
        grants={"anthropic-key": None, "crm-key": None},
        routes=("/anthropic", "/crm"),
    ),
    AgentSpec(
        app_id="claude-refund-agent",
        role="refund",
        description="Claude refund agent: issues refunds, only inside a refund task",
        grants={"anthropic-key": None, "crm-key": None, "payments-key": "refund"},
        routes=("/anthropic", "/crm", "/payments"),
    ),
)


class SimaultAdmin:
    def __init__(self, *, url: str, operator_key: str, cli: str, runtime_dir: Path) -> None:
        self.url = url.rstrip("/")
        self.operator_key = operator_key
        self.cli = cli
        self.runtime_dir = runtime_dir
        self.tenant_id = ""
        self.tenant_key = ""

    # ---- helpers -----------------------------------------------------------------------

    def _env(self) -> Dict[str, str]:
        env = dict(os.environ)
        env.update({"SIMAULT_URL": self.url, "SIMAULT_ADMIN_KEY": self.tenant_key, "SIMAULT_TENANT": self.tenant_id})
        return env

    def cli_run(self, args: List[str], *, stdin: Optional[str] = None) -> Dict[str, Any]:
        proc = subprocess.run(
            [self.cli, "--json", *args],
            input=stdin,
            capture_output=True,
            text=True,
            env=self._env(),
            timeout=60,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"simault {args[0]} {args[1] if len(args) > 1 else ''} failed: {proc.stderr.strip() or proc.stdout.strip()}")
        out = proc.stdout.strip()
        try:
            return json.loads(out) if out else {}
        except json.JSONDecodeError:
            return {"output": out}

    # ---- provisioning ------------------------------------------------------------------

    def create_tenant(self) -> None:
        tenant_id = "claude-support-" + secrets.token_hex(3)
        resp = httpx.post(
            f"{self.url}/api/tenants",
            headers={"X-ADMIN-KEY": self.operator_key},
            json={"tenantId": tenant_id, "name": "Claude support desk (demo)"},
            timeout=15.0,
        )
        if resp.status_code >= 300:
            raise RuntimeError(f"create tenant failed (HTTP {resp.status_code}): {resp.text}")
        body = resp.json()
        self.tenant_id, self.tenant_key = body["tenantId"], body["adminKey"]

    def register_agent(self, spec: AgentSpec) -> Path:
        """Creates the agent's Simault app, then has the CLI make its key pair and register it."""
        created = self.cli_run(["app", "create", spec.app_id, "--engine", "stored", "--description", spec.description])
        token = created.get("registrationToken")
        if not token:
            raise RuntimeError(f"no registration token for {spec.app_id}: {created}")
        key_path = self.runtime_dir / f"{spec.app_id}.pem"
        # The registration token is single-use and short-lived: once this call completes, it is spent.
        self.cli_run(["agent", "register", "--app", spec.app_id, "--token", token, "--out", str(key_path)])
        key_path.chmod(0o600)
        return key_path

    def store_secret(self, app_id: str, name: str, value: str) -> None:
        self.cli_run(["secret", "set", app_id, "--name", name], stdin=value)

    def grant(self, spec: AgentSpec) -> None:
        for secret_name, task in spec.grants.items():
            args = [
                "policy", "set",
                "--id", f"{spec.app_id}-{secret_name}",
                "--app", spec.app_id,
                "--resources", f"secrets/{spec.app_id}/{secret_name}",
                "--actions", "read",
            ]
            if task:
                args += ["--when", f"task={task}"]
            self.cli_run(args)

    # ---- kill switch -------------------------------------------------------------------

    def suspend(self, app_id: str) -> None:
        self.cli_run(["suspend", app_id])

    def resume(self, app_id: str) -> None:
        self.cli_run(["resume", app_id])

    # ---- evidence ----------------------------------------------------------------------

    def audit_export(self, days: int = 1, limit: int = 1000) -> Dict[str, Any]:
        resp = httpx.get(
            f"{self.url}/api/t/{self.tenant_id}/admin/audit/export",
            params={"days": days, "limit": limit},
            headers={"X-ADMIN-KEY": self.tenant_key},
            timeout=30.0,
        )
        if resp.status_code >= 300:
            raise RuntimeError(f"audit export failed (HTTP {resp.status_code}): {resp.text}")
        return resp.json()
