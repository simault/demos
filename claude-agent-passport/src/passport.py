"""Agent passport: a Claude agent signs in to Simault at the start of every session.

``AgentPassport`` starts a private ``simault proxy`` for one agent and one session. The proxy
signs in with the agent's own key and signed context claims (``session``, ``task``), keeps a
sender-constrained token, and injects real credentials only into the routes Simault allows.
When the session ends the proxy stops, so the next session has to sign in again.

The Claude client the agent gets holds no key: only the placeholder ``simault-managed`` and a
random per-session token that lets this process, and no other, use its proxy.
"""

from __future__ import annotations

import os
import secrets
import socket
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence

import anthropic
import httpx

PLACEHOLDER_KEY = "simault-managed"
PROXY_TOKEN_HEADER = "X-Simault-Proxy-Token"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@dataclass
class Upstreams:
    anthropic: str  # https://api.anthropic.com, or the offline stand-in
    crm: str
    payments: str


class PassportRefused(RuntimeError):
    """Simault refused the sign-in: the agent asked for a credential it holds no grant for."""


class AgentPassport:
    def __init__(
        self,
        *,
        cli: str,
        simault_url: str,
        tenant_id: str,
        app_id: str,
        key_file: Path,
        session_id: str,
        task: str,
        upstreams: Upstreams,
        log_dir: Path,
        allow_insecure_http: bool,
        routes: Sequence[str] = ("/anthropic", "/crm"),
    ) -> None:
        self.cli = cli
        self.simault_url = simault_url
        self.tenant_id = tenant_id
        self.app_id = app_id
        self.key_file = key_file
        self.session_id = session_id
        self.task = task
        self.upstreams = upstreams
        self.log_path = log_dir / f"{session_id}-{app_id}.log"
        self.allow_insecure_http = allow_insecure_http
        self.routes = tuple(routes)
        self.port = _free_port()
        self.proxy_url = f"http://127.0.0.1:{self.port}"
        self._proxy_token = secrets.token_urlsafe(24)
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._log = None

    # ---- lifecycle ---------------------------------------------------------------------

    def _routes(self) -> List[str]:
        specs = {
            # The Anthropic SDK (2.x) sends its key as "Authorization: Bearer ..."; the proxy replaces the
            # placeholder there with the real key, so the default header and prefix are the right ones.
            "/anthropic": f"/anthropic={self.upstreams.anthropic},secret=anthropic-key,methods=POST,allow_paths=/v1/messages",
            "/crm": f"/crm={self.upstreams.crm},secret=crm-key,methods=GET",
            "/payments": f"/payments={self.upstreams.payments},secret=payments-key,methods=POST",
        }
        return [specs[r] for r in self.routes]

    def __enter__(self) -> "AgentPassport":
        cmd = [
            self.cli,
            "--url", self.simault_url,
            "--tenant", self.tenant_id,
            "proxy",
            "--app", self.app_id,
            "--key-file", str(self.key_file),
            "--audience", self.simault_url,
            "--listen", f"127.0.0.1:{self.port}",
            "--context", f"session={self.session_id}",
            "--context", f"task={self.task}",
            "--revalidate", "1s",
            "--access-log",
        ]
        if self.allow_insecure_http:
            cmd.append("--allow-insecure-http")
        for route in self._routes():
            cmd += ["--route", route]
        env = dict(os.environ)
        env["SIMAULT_PROXY_TOKEN"] = self._proxy_token  # via env, not argv
        env.pop("ANTHROPIC_API_KEY", None)  # the proxy never needs it; Simault holds the key
        self._log = open(self.log_path, "wb")
        self._proc = subprocess.Popen(cmd, stdout=self._log, stderr=subprocess.STDOUT, env=env)
        self._wait_ready()
        return self

    def _wait_ready(self, timeout: float = 20.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._proc is not None and self._proc.poll() is not None:
                log = self.log_path.read_text(errors="replace").strip()
                if "HTTP 403" in log or "HTTP 401" in log:
                    raise PassportRefused(log.splitlines()[-1])
                raise RuntimeError(f"simault proxy for {self.app_id} exited early:\n{log}")
            try:
                if httpx.get(f"{self.proxy_url}/healthz", headers=self.headers(), timeout=1.0).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        raise TimeoutError(f"simault proxy for {self.app_id} not ready:\n{self.log_path.read_text(errors='replace')}")

    def __exit__(self, *exc: object) -> None:
        if self._proc is not None and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        if self._log is not None:
            self._log.close()

    # ---- what the agent gets -----------------------------------------------------------

    def headers(self) -> dict:
        return {PROXY_TOKEN_HEADER: self._proxy_token}

    def claude(self) -> anthropic.Anthropic:
        """A Claude client that reaches the API only through this agent's proxy."""
        return anthropic.Anthropic(
            base_url=f"{self.proxy_url}/anthropic",
            api_key=PLACEHOLDER_KEY,
            default_headers=self.headers(),
            max_retries=0,  # a Simault refusal is an answer, not a transient error
        )

    def http(self) -> httpx.Client:
        """An HTTP client for the agent's tools (CRM, payments), also through the proxy."""
        return httpx.Client(base_url=self.proxy_url, headers=self.headers(), timeout=30.0)
