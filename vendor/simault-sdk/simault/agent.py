"""Agent Data Plane helpers for LangGraph, CrewAI, Kubernetes Jobs, and MCP agent runners.

Keeps Simault's /mcp strictly on the Admin Control Plane while giving Python AI agent
frameworks zero-dependency, secretless and session-scoped runtime integration:

- ``SecretlessProxyClient``: connects LangGraph / CrewAI / OpenAI / Anthropic clients to a
  local ``simault proxy`` sidecar so raw API keys never enter the LLM runtime.
- ``AgentSession``: thread-safe, context-scoped credential cache wrapping ``SimaultClient``
  with automatic refresh, signed per-run ``context`` claims, and explicit scrubbing on exit.
- ``mcp_server_command``: builds ``simault run`` argv lists for launching third-party stdio
  MCP servers (GitHub, Stripe, Postgres, etc.) without storing plaintext secrets in config.
"""

from __future__ import annotations

import ipaddress
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from . import SimaultClient, SimaultError, _NoRedirectHandler, _parse_iso_timestamp, _validate_context

DEFAULT_K8S_SA_TOKEN_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/token"
DEFAULT_PROXY_URL = "http://127.0.0.1:18080"
DUMMY_PROXY_API_KEY = "simault-managed"

__all__ = [
    "AgentSession",
    "SecretlessProxyClient",
    "mcp_server_command",
]


def _is_loopback_host(host: Optional[str]) -> bool:
    if not host:
        return False
    h = host.strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


@dataclass
class _CachedSecret:
    value: str
    fetched_at: float
    expires_at: Optional[float]


class AgentSession:
    """Thread-safe, session-scoped credential handle for AI agent runs (LangGraph, CrewAI, Jobs).

    Wraps :class:`SimaultClient` with in-memory secret caching, automatic refresh before
    expiry, per-run signed ``context`` claim derivation, and deterministic cleanup via
    ``with AgentSession(...) as session:``.
    """

    def __init__(
        self,
        client: SimaultClient,
        *,
        refresh_seconds: float = 300.0,
        owns_client: bool = False,
        _context: Optional[Dict[str, str]] = None,
        _context_scope_key: Optional[str] = None,
    ) -> None:
        if refresh_seconds <= 0:
            raise ValueError("refresh_seconds must be positive")
        self._client = client
        self._refresh_seconds = float(refresh_seconds)
        self._owns_client = owns_client
        self._context: Optional[Dict[str, str]] = dict(_context) if _context is not None else None
        self._context_scope_key: Optional[str] = _context_scope_key
        self._lock = threading.Lock()
        self._cache: Dict[str, _CachedSecret] = {}
        self._closed = False

    @classmethod
    def from_env(
        cls,
        *,
        context: Optional[Mapping[str, str]] = None,
        refresh_seconds: float = 300.0,
        env: Optional[Mapping[str, str]] = None,
        transport: Optional[Callable[[str, str, Optional[bytes], Dict[str, str]], Tuple[int, bytes]]] = None,
    ) -> "AgentSession":
        """Constructs an AgentSession from standard ``SIMAULT_*`` environment variables.

        Supports either Kubernetes pod attestation (``SIMAULT_K8S_SA_TOKEN_FILE``; pass
        ``auto`` for the default projected ServiceAccount token path) or a static agent key
        (``SIMAULT_PRIVATE_KEY_FILE`` / ``SIMAULT_PRIVATE_KEY``).
        """
        src = os.environ if env is None else env
        base_url = (src.get("SIMAULT_URL") or "http://localhost:8080").strip()
        app_id = (src.get("SIMAULT_APP_ID") or "").strip()
        if not app_id:
            raise ValueError("SIMAULT_APP_ID is required")
        audience = (src.get("SIMAULT_AUDIENCE") or "").strip() or None
        tenant_id = (src.get("SIMAULT_TENANT") or "").strip() or None
        ca_file = (src.get("SIMAULT_CA_CERT_FILE") or "").strip() or None
        bind = (src.get("SIMAULT_UNBOUND") or "").strip().lower() != "true"

        k8s_path = (src.get("SIMAULT_K8S_SA_TOKEN_FILE") or "").strip() or None
        if k8s_path and k8s_path.lower() == "auto":
            k8s_path = DEFAULT_K8S_SA_TOKEN_PATH

        priv_pem: Optional[UnionStrBytes] = None
        key_file = (src.get("SIMAULT_PRIVATE_KEY_FILE") or "").strip()
        if key_file:
            with open(key_file, "rb") as fh:
                priv_pem = fh.read()
        elif src.get("SIMAULT_PRIVATE_KEY"):
            priv_pem = src["SIMAULT_PRIVATE_KEY"]

        if priv_pem is None and k8s_path is None:
            raise ValueError(
                "Set SIMAULT_K8S_SA_TOKEN_FILE (or 'auto') for Kubernetes pod attestation, "
                "or SIMAULT_PRIVATE_KEY_FILE / SIMAULT_PRIVATE_KEY for key-file auth."
            )

        client = SimaultClient(
            base_url,
            app_id,
            audience=audience,
            tenant_id=tenant_id,
            private_key_pem=priv_pem,
            kubernetes_token_path=k8s_path,
            bind=bind,
            context=dict(context) if context else None,
            ca_file=ca_file,
            transport=transport,
        )
        return cls(client, refresh_seconds=refresh_seconds, owns_client=True)

    @property
    def client(self) -> SimaultClient:
        return self._client

    @property
    def context(self) -> Dict[str, str]:
        if self._context is not None:
            return dict(self._context)
        return dict(self._client.context or {})

    def with_context(self, **extra: str) -> "AgentSession":
        """Creates a child session with merged signed context claims (e.g. per LangGraph node or CrewAI task).

        Shares the parent's underlying :class:`SimaultClient` so Kubernetes pod-key registration,
        key rotation state, clock offset, and monotonic timestamps stay unified across concurrent
        branches while context-scoped tokens are isolated and scrubbed when the child closes.
        """
        with self._lock:
            if self._closed:
                raise RuntimeError("AgentSession is closed")
        merged = self.context
        for k, v in extra.items():
            merged[k] = str(v)
        validated = _validate_context(merged) or {}
        scope_key = self._client._acquire_context_scope(validated)
        return AgentSession(
            self._client,
            refresh_seconds=self._refresh_seconds,
            owns_client=False,
            _context=validated,
            _context_scope_key=scope_key,
        )

    def secret(self, name: str = "default", *, force_refresh: bool = False) -> str:
        """Returns a decrypted named secret value, refreshing automatically before expiry."""
        key = (name or "default").strip() or "default"
        now = time.monotonic()
        with self._lock:
            if self._closed:
                raise RuntimeError("AgentSession is closed")
            cached = self._cache.get(key)
            if not force_refresh and cached is not None and not self._needs_refresh(cached, now):
                return cached.value

        res = self._client.get_secret(None if key == "default" else key, context=self._context)
        val = res.get("secretValue")
        if not isinstance(val, str):
            raise ValueError(f"Simault returned no secretValue for {key!r}")

        exp_mono: Optional[float] = None
        if isinstance(res.get("expiresAt"), str) and res["expiresAt"].strip():
            try:
                remaining = _parse_iso_timestamp(res["expiresAt"]) - time.time()
                exp_mono = time.monotonic() + max(0.0, remaining)
            except ValueError:
                exp_mono = None

        fetched_at = time.monotonic()
        with self._lock:
            if self._closed:
                raise RuntimeError("AgentSession is closed")
            self._cache[key] = _CachedSecret(value=val, fetched_at=fetched_at, expires_at=exp_mono)
        return val

    def scoped_headers(
        self,
        secret_name: str = "default",
        *,
        header: str = "Authorization",
        prefix: str = "Bearer ",
    ) -> Dict[str, str]:
        """Builds outbound HTTP headers carrying a freshly validated Simault secret."""
        if not header or any(ch in header for ch in "\r\n:"):
            raise ValueError(f"Invalid header name: {header!r}")
        return {header: f"{prefix}{self.secret(secret_name)}"}

    def clear_cache(self) -> None:
        with self._lock:
            self._cache.clear()

    def close(self) -> None:
        with self._lock:
            already_closed = self._closed
            self._cache.clear()
            self._closed = True
            scope_key = self._context_scope_key
            self._context_scope_key = None
        if not already_closed and scope_key is not None:
            self._client._release_context_scope(scope_key)
        if self._owns_client:
            self._client.close()

    def _needs_refresh(self, entry: _CachedSecret, now: float) -> bool:
        if entry.expires_at is not None:
            ttl = max(0.0, entry.expires_at - entry.fetched_at)
            if now >= entry.fetched_at + (ttl * 0.8) or now + 15.0 >= entry.expires_at:
                return True
        return (now - entry.fetched_at) >= self._refresh_seconds

    def __enter__(self) -> "AgentSession":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


UnionStrBytes = Any


class SecretlessProxyClient:
    """Zero-secret loopback client helper for a running ``simault proxy`` sidecar.

    Keeps raw API keys completely out of LangGraph, CrewAI, OpenAI, and Anthropic Python
    processes by pointing SDKs at the local loopback proxy with a non-secret placeholder key.
    """

    def __init__(
        self,
        proxy_url: str = DEFAULT_PROXY_URL,
        *,
        allow_non_loopback: bool = False,
        timeout: float = 5.0,
        opener: Optional[Callable[[str, float], Tuple[int, bytes]]] = None,
    ) -> None:
        parsed = urllib.parse.urlparse(proxy_url.strip())
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"Invalid proxy_url: {proxy_url!r}")
        if not allow_non_loopback and not _is_loopback_host(parsed.hostname):
            raise ValueError(
                f"Refusing non-loopback proxy URL {proxy_url!r} "
                "(use 127.0.0.1/localhost or pass allow_non_loopback=True)"
            )
        self.proxy_url = proxy_url.strip().rstrip("/")
        self.timeout = float(timeout)
        self._opener = opener

    @classmethod
    def from_env(
        cls,
        *,
        env: Optional[Mapping[str, str]] = None,
        allow_non_loopback: bool = False,
    ) -> "SecretlessProxyClient":
        src = os.environ if env is None else env
        url = (src.get("SIMAULT_PROXY_URL") or DEFAULT_PROXY_URL).strip()
        return cls(url, allow_non_loopback=allow_non_loopback)

    def route_url(self, route: str) -> str:
        clean = "/" + route.strip().strip("/")
        if clean == "/":
            raise ValueError("route must be a non-empty path prefix such as '/openai'")
        return f"{self.proxy_url}{clean}"

    def openai_kwargs(self, route: str = "/openai", *, api_key: str = DUMMY_PROXY_API_KEY) -> Dict[str, str]:
        """Drop-in kwargs for ``OpenAI(...)``, LangChain/LangGraph ``ChatOpenAI(...)``, or CrewAI ``LLM(...)``."""
        return {"base_url": self.route_url(route), "api_key": api_key}

    def anthropic_kwargs(self, route: str = "/anthropic", *, api_key: str = DUMMY_PROXY_API_KEY) -> Dict[str, str]:
        """Drop-in kwargs for ``Anthropic(...)`` or LangChain/LangGraph ``ChatAnthropic(...)``."""
        return {"base_url": self.route_url(route), "api_key": api_key}

    def health(self) -> Dict[str, Any]:
        """Queries ``GET /healthz`` on the local ``simault proxy`` sidecar."""
        target = f"{self.proxy_url}/healthz"
        if self._opener is not None:
            status, raw = self._opener(target, self.timeout)
        else:
            opener = urllib.request.build_opener(_NoRedirectHandler())
            req = urllib.request.Request(target, method="GET", headers={"Accept": "application/json"})
            try:
                with opener.open(req, timeout=self.timeout) as resp:
                    status, raw = resp.status, resp.read(65536)
            except urllib.error.HTTPError as e:
                try:
                    status, raw = e.code, e.read(65536)
                finally:
                    e.close()
        if status != 200:
            raise SimaultError(status, f"simault proxy /healthz returned HTTP {status}")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) or data.get("status") != "ok":
            raise SimaultError(status, "simault proxy reported unhealthy status")
        return data

    def wait_ready(self, *, timeout: float = 10.0, interval: float = 0.2) -> Dict[str, Any]:
        """Waits until the local ``simault proxy`` sidecar answers ``/healthz`` cleanly."""
        deadline = time.monotonic() + max(0.0, timeout)
        last_err: Optional[Exception] = None
        while True:
            try:
                return self.health()
            except Exception as err:
                last_err = err
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"simault proxy at {self.proxy_url} not ready: {last_err}") from err
                time.sleep(max(0.01, min(interval, deadline - time.monotonic())))


def mcp_server_command(
    *,
    vault_url: str,
    app_id: str,
    secrets: Mapping[str, str],
    command: Sequence[str],
    key_file: Optional[str] = None,
    k8s_sa_token: Optional[str] = None,
    context: Optional[Mapping[str, str]] = None,
    tenant_id: Optional[str] = None,
    audience: Optional[str] = None,
    ca_file: Optional[str] = None,
    simault_bin: str = "simault",
) -> List[str]:
    """Builds a ``simault run`` command line to wrap a third-party stdio MCP server.

    Ensures plaintext API keys (e.g. ``GITHUB_TOKEN``, ``STRIPE_API_KEY``, ``DATABASE_URL``)
    are fetched via bound Simault tokens at launch instead of stored in MCP JSON configs.
    """
    if not vault_url or not vault_url.strip():
        raise ValueError("vault_url is required")
    if not app_id or not app_id.strip():
        raise ValueError("app_id is required")
    if not secrets:
        raise ValueError("at least one ENV_VAR -> secret_name mapping is required")
    if not command:
        raise ValueError("command is required")
    if not key_file and not k8s_sa_token:
        raise ValueError("provide either key_file or k8s_sa_token")

    argv: List[str] = [simault_bin, "--url", vault_url.strip()]
    if tenant_id:
        argv.extend(["--tenant", tenant_id.strip()])
    if ca_file:
        argv.extend(["--ca", ca_file.strip()])
    argv.extend(["run", "--app", app_id.strip()])
    if audience:
        argv.extend(["--audience", audience.strip()])
    if key_file:
        argv.extend(["--key-file", key_file.strip()])
    if k8s_sa_token:
        argv.extend(["--k8s-sa-token", k8s_sa_token.strip()])
    for env_var, secret_name in sorted(secrets.items()):
        argv.extend(["--secret", f"{env_var}={secret_name}"])
    if context:
        for k, v in sorted(context.items()):
            argv.extend(["--context", f"{k}={v}"])
    argv.append("--")
    argv.extend(str(part) for part in command)
    return argv
