"""Simault agent SDK for Python.

Supports Ed25519, ECDSA (P-256, P-384) and RSA sign-in, X25519 or ECDH-P256 token binding (X-AGENT-PROOF),
automatic AES-256-GCM end-to-end secret decryption, one-call sign-in + read,
self-service key rotation, clock-skew recovery, and Kubernetes pod registration.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Dict, Optional, Tuple, Union

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InternalError, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

__all__ = [
    "AgentSession",
    "SecretlessProxyClient",
    "SimaultClient",
    "SimaultError",
    "derive_session_key",
    "generate_key_pair",
    "load_private_key",
    "mcp_server_command",
    "open_sealed_secret",
    "proof_header",
    "seal_secret",
    "secret_aad",
    "sign_payload",
]

TOKEN_BINDING_INFO = b"simault token binding v1"
# ECDH on P-256, the key agreement FIPS 140-3 mode accepts (sessionKeyAlg "ECDH-P256")
TOKEN_BINDING_INFO_ECDH_P256 = b"simault token binding v2 ECDH-P256"
KEY_AGREEMENT_X25519 = "X25519"
KEY_AGREEMENT_ECDH_P256 = "ECDH-P256"
SECRET_ENCRYPTION_INFO = b"simault secret encryption v1"
SEALED_SECRET_PREFIX = "v1."
_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9_-]+$")
_FRAC_SECONDS_RE = re.compile(r"(\.\d{6})\d+")
_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_MAX_TRANSIENT_RETRIES = 2
_RETRY_BASE_DELAY_S = 0.1
_MAX_RETRY_AFTER_S = 5.0
_MAX_CONTEXT_ENTRIES = 8
_MAX_CONTEXT_KEY_LEN = 32
_MAX_CONTEXT_VAL_LEN = 128
_DEFAULT_MAX_CLOCK_SKEW_MS = 60_000
_RETRYABLE_HTTP_STATUSES = frozenset((429, 502, 503, 504))


def _is_transient_transport_error(err: BaseException) -> bool:
    if isinstance(err, (SimaultError, urllib.error.HTTPError, ssl.SSLError)):
        return False
    if isinstance(err, urllib.error.URLError):
        return not isinstance(err.reason, ssl.SSLError)
    return isinstance(
        err,
        (
            http.client.RemoteDisconnected,
            http.client.IncompleteRead,
            http.client.BadStatusLine,
            ConnectionError,
            TimeoutError,
            socket.timeout,
        ),
    )


def _retry_delay_s(
    attempt: int,
    retry_after_s: Optional[float],
    base_delay_s: float = _RETRY_BASE_DELAY_S,
) -> float:
    if retry_after_s is not None:
        return max(0.0, min(_MAX_RETRY_AFTER_S, retry_after_s))
    shift = min(6, max(0, attempt - 1))
    exp = min(_MAX_RETRY_AFTER_S, base_delay_s * (2 ** shift))
    return exp * (0.5 + (secrets.randbelow(1001) / 2000.0))


def _parse_iso_timestamp(value: str) -> float:
    """Parses Java ISO-8601 instants (including 9-digit nanoseconds on Python 3.9-3.10)."""
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    normalized = _FRAC_SECONDS_RE.sub(r"\1", normalized)
    return datetime.fromisoformat(normalized).timestamp()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses HTTP 3xx redirects so agent tokens and proofs are never forwarded elsewhere."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if fp is not None:
            try:
                fp.close()
            except Exception:
                pass
        raise SimaultError(code, "Unexpected HTTP redirect refused")


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    pad = "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode(value + pad)


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def generate_key_pair(algorithm: str = "ed25519") -> Tuple[str, str]:
    """Generates a key pair, returning (public_pem, private_pem).

    algorithm: "ed25519" (default), "ecdsa-p256", "ecdsa-p384" or "rsa" (3072 bits). Simault in FIPS 140-3
    mode accepts ECDSA and RSA keys only.
    """
    if algorithm == "ed25519":
        priv = ed25519.Ed25519PrivateKey.generate()
    elif algorithm in ("ecdsa-p256", "p256"):
        # Caller explicitly requested NIST P-256 (FIPS 140-3 / SP 800-186); P-384 is also offered via "ecdsa-p384".
        priv = ec.generate_private_key(ec.SECP256R1())  # nosemgrep: python.cryptography.security.insufficient-ec-key-size.insufficient-ec-key-size
    elif algorithm in ("ecdsa-p384", "p384"):
        priv = ec.generate_private_key(ec.SECP384R1())
    elif algorithm == "rsa":
        priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    else:
        raise ValueError(f"Unsupported key algorithm: {algorithm}")

    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return pub_pem, priv_pem


def load_private_key(pem: Union[str, bytes]):
    raw = pem.encode("utf-8") if isinstance(pem, str) else pem
    return serialization.load_pem_private_key(raw, password=None)


def sign_payload(private_key: Any, payload: str) -> str:
    """Signs a UTF-8 string with an Ed25519, ECDSA (P-256 with SHA-256, P-384 with SHA-384, DER) or RSA
    (PKCS#1 v1.5, SHA-256) private key and returns standard Base64."""
    key = load_private_key(private_key) if isinstance(private_key, (str, bytes)) else private_key
    data = payload.encode("utf-8")
    if isinstance(key, ed25519.Ed25519PrivateKey):
        sig = key.sign(data)
    elif isinstance(key, ec.EllipticCurvePrivateKey):
        if isinstance(key.curve, ec.SECP256R1):
            sig = key.sign(data, ec.ECDSA(hashes.SHA256()))
        elif isinstance(key.curve, ec.SECP384R1):
            sig = key.sign(data, ec.ECDSA(hashes.SHA384()))
        else:
            raise ValueError("ECDSA keys must be on P-256 or P-384")
    elif isinstance(key, rsa.RSAPrivateKey):
        sig = key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    else:
        raise ValueError(f"Unsupported private key type: {type(key).__name__}")
    return base64.b64encode(sig).decode("ascii")


def derive_session_key(
    agent_private: Union[x25519.X25519PrivateKey, ec.EllipticCurvePrivateKey],
    simault_public_b64: Union[str, bytes],
) -> bytes:
    """Computes the 32-byte bound-token session key: X25519 or ECDH-P256, then HKDF-SHA256.

    The key agreement follows the agent's ephemeral key: an X25519 key (binding v1), or a P-256 key
    (binding v2, sessionKeyAlg "ECDH-P256"), whose public keys are 65-byte uncompressed points.
    """
    simault_raw = (
        base64.b64decode(simault_public_b64)
        if isinstance(simault_public_b64, str)
        else bytes(simault_public_b64)
    )
    if isinstance(agent_private, ec.EllipticCurvePrivateKey):
        if not isinstance(agent_private.curve, ec.SECP256R1):
            raise ValueError("ECDH token binding uses P-256")
        if len(simault_raw) != 65 or simault_raw[0] != 4:
            raise ValueError("Simault P-256 public key must be a 65-byte uncompressed point")
        peer_ec = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), simault_raw)
        shared = agent_private.exchange(ec.ECDH(), peer_ec)
        agent_raw = agent_private.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )
        salt = hashlib.sha256(agent_raw + simault_raw).digest()
        return _hkdf_sha256(shared, salt, TOKEN_BINDING_INFO_ECDH_P256, 32)
    if len(simault_raw) != 32:
        raise ValueError("Simault X25519 public key must be 32 bytes")
    peer = x25519.X25519PublicKey.from_public_bytes(simault_raw)
    shared = agent_private.exchange(peer)
    if hmac.compare_digest(shared, b"\x00" * 32):
        raise ValueError("X25519 produced an all-zero shared secret")
    agent_raw = agent_private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    salt = hashlib.sha256(agent_raw + simault_raw).digest()
    return _hkdf_sha256(shared, salt, TOKEN_BINDING_INFO, 32)


def proof_header(
    session_key: bytes,
    method: str,
    path_and_query: str,
    timestamp_ms: int,
    body: Union[bytes, str, None],
    token: str,
) -> str:
    """Builds the X-AGENT-PROOF header for a bound token request."""
    body_bytes = b"" if body is None else (body.encode("utf-8") if isinstance(body, str) else body)
    canonical = "\n".join([
        "simault-proof-v1",
        method.upper(),
        path_and_query,
        str(timestamp_ms),
        hashlib.sha256(body_bytes).hexdigest(),
        hashlib.sha256(token.encode("utf-8")).hexdigest(),
    ])
    sig = hmac.new(session_key, canonical.encode("utf-8"), hashlib.sha256).digest()
    return f"t={timestamp_ms},sig={_b64url_encode(sig)}"


def secret_aad(method: str, path_and_query: str, proof_timestamp_ms: int, app_id: str) -> bytes:
    """Builds the AES-256-GCM AAD for a sealed secret response."""
    return "\n".join([
        "simault-secret-v1",
        method.upper(),
        path_and_query,
        str(proof_timestamp_ms),
        app_id,
    ]).encode("utf-8")


def open_sealed_secret(session_key: bytes, aad: bytes, sealed: str) -> str:
    """Decrypts a Simault sealed secret ('v1.<base64url>')."""
    if not session_key:
        raise ValueError("session_key is required to open a sealed secret")
    if not isinstance(sealed, str) or not sealed.startswith(SEALED_SECRET_PREFIX):
        raise ValueError("Not a sealed secret")
    raw = _b64url_decode(sealed[len(SEALED_SECRET_PREFIX):])
    if len(raw) < 12 + 16:
        raise ValueError("Sealed secret is truncated")
    key = _hkdf_sha256(session_key, b"\x00" * 32, SECRET_ENCRYPTION_INFO, 32)
    return AESGCM(key).decrypt(raw[:12], raw[12:], aad).decode("utf-8")


def seal_secret(session_key: bytes, aad: bytes, value: str) -> str:
    """Seals a secret value in the exact Simault format (useful for tests)."""
    key = _hkdf_sha256(session_key, b"\x00" * 32, SECRET_ENCRYPTION_INFO, 32)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, value.encode("utf-8"), aad)
    return SEALED_SECRET_PREFIX + _b64url_encode(nonce + ct)


@dataclass
class SimaultError(Exception):
    status: int
    message: str
    body: Any = None
    retry_after: Optional[int] = None

    def __str__(self) -> str:
        return f"HTTP {self.status}: {self.message}"


def _validate_context(context: Optional[Dict[str, str]]) -> Optional[Dict[str, str]]:
    if context is None:
        return None
    if not isinstance(context, dict):
        raise ValueError("context must be a dict of string key-value pairs")
    if not context:
        return None
    if len(context) > _MAX_CONTEXT_ENTRIES:
        raise ValueError(f"context may contain at most {_MAX_CONTEXT_ENTRIES} entries")
    out: Dict[str, str] = {}
    for k, v in context.items():
        if not isinstance(k, str) or not k or len(k) > _MAX_CONTEXT_KEY_LEN or not _SAFE_ID_RE.match(k):
            raise ValueError(f"Invalid context key: {k!r}")
        if k == "ip_range":
            raise ValueError('context key "ip_range" is reserved')
        if not isinstance(v, str):
            raise ValueError(f"Invalid context value for {k!r}: must be a string")
        if not v.strip() or len(v) > _MAX_CONTEXT_VAL_LEN:
            raise ValueError(
                f"Invalid context value for {k!r}: must be non-blank and <= {_MAX_CONTEXT_VAL_LEN} chars"
            )
        for ch in v:
            code = ord(ch)
            if code < 0x20 or code == 0x7F:
                raise ValueError(f"Context value for {k!r} must not contain control characters")
            if 0xD800 <= code <= 0xDFFF:
                raise ValueError(f"Context value for {k!r} must not contain surrogate code points")
        out[k] = v
    return out


def canonical_context_suffix(context: Optional[Dict[str, str]]) -> str:
    if not context:
        return ""
    parts = [f"{k}={urllib.parse.quote(str(context[k]), safe='-._~')}" for k in sorted(context.keys())]
    return ":ctx=" + "&".join(parts)


class SimaultClient:
    """Agent client for Simault."""

    def __init__(
        self,
        base_url: str,
        app_id: str,
        *,
        audience: Optional[str] = None,
        tenant_id: Optional[str] = None,
        private_key_pem: Optional[Union[str, bytes]] = None,
        key_id: Optional[str] = None,
        kubernetes_token_path: Optional[str] = None,
        bind: bool = True,
        key_agreement: str = "auto",
        context: Optional[Dict[str, str]] = None,
        timeout: float = 10.0,
        ca_file: Optional[str] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
        max_retries: int = _MAX_TRANSIENT_RETRIES,
        transport: Optional[Callable[[str, str, Optional[bytes], Dict[str, str]], Tuple[int, bytes]]] = None,
    ) -> None:
        parsed = urllib.parse.urlparse(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("base_url must be a valid http:// or https:// URL")
        if not app_id or not _SAFE_ID_RE.match(app_id):
            raise ValueError("app_id must contain only letters, digits, underscores, and hyphens")
        if tenant_id is not None and not _SAFE_ID_RE.match(tenant_id):
            raise ValueError("tenant_id must contain only letters, digits, underscores, and hyphens")
        self.base_url = base_url.rstrip("/")
        self._base_path = parsed.path.rstrip("/")
        self.app_id = app_id
        self.audience = (audience or base_url).rstrip("/")
        self.tenant_id = tenant_id
        self.private_key = load_private_key(private_key_pem) if private_key_pem else None
        self.key_id = key_id
        self.bind = bind
        if key_agreement not in ("auto", KEY_AGREEMENT_X25519, KEY_AGREEMENT_ECDH_P256):
            raise ValueError('key_agreement must be "auto", "X25519" or "ECDH-P256"')
        # auto: what Simault says it accepts (GET /api/auth/time), ECDH-P256 in FIPS 140-3 mode
        self.key_agreement = key_agreement
        self.context: Optional[Dict[str, str]] = _validate_context(context)
        self._default_context_key = canonical_context_suffix(self.context)
        # What Simault accepts (GET /api/auth/time): None until asked, empty if it could not be
        self._server_key_agreements: Optional[list] = None
        self._server_key_types: list = []
        self.timeout = timeout
        self._max_retries = max(0, max_retries)
        self._retry_base_delay_s = _RETRY_BASE_DELAY_S
        self._transport = transport
        handlers: list = [_NoRedirectHandler()]
        if ssl_context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=ssl_context))
        elif ca_file is not None:
            ctx = ssl.create_default_context(cafile=ca_file)
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        self._opener = urllib.request.build_opener(*handlers)

        self._lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._clock_lock = threading.Lock()
        self._k8s_lock = threading.Lock()
        self._clock_offset_ms = 0
        self._max_clock_skew_ms = _DEFAULT_MAX_CLOCK_SKEW_MS
        self._last_ts = 0
        self._token: Optional[str] = None
        self._token_expires_at = 0.0
        self._key_expires_at = 0.0
        self._session_key: Optional[bytes] = None
        self._context_tokens: Dict[str, Tuple[str, float, Optional[bytes]]] = {}
        self._context_locks: Dict[str, threading.Lock] = {}
        self._context_refs: Dict[str, int] = {}
        self._k8s_token_path: Optional[str] = kubernetes_token_path
        self._k8s_algorithm = "auto"

    def close(self) -> None:
        """Clears cached token, session key, and private key references."""
        with self._state_lock:
            self._token = None
            self._token_expires_at = 0.0
            self._session_key = None
            self._context_tokens.clear()
            self._context_locks.clear()
            self._context_refs.clear()
            self.private_key = None
            self.key_id = None
            self._key_expires_at = 0.0
            self._k8s_token_path = None

    def _request_path(self, path: str) -> str:
        if not self._base_path:
            return path
        return f"{self._base_path}{path}" if path.startswith("/") else f"{self._base_path}/{path}"

    def _acquire_context_scope(self, context: Optional[Dict[str, str]]) -> Optional[str]:
        ctx_key = canonical_context_suffix(context)
        if ctx_key == self._default_context_key:
            return None
        with self._state_lock:
            self._context_refs[ctx_key] = self._context_refs.get(ctx_key, 0) + 1
        return ctx_key

    def _release_context_scope(self, ctx_key: Optional[str]) -> None:
        if not ctx_key:
            return
        with self._state_lock:
            remaining = self._context_refs.get(ctx_key, 0) - 1
            if remaining > 0:
                self._context_refs[ctx_key] = remaining
            else:
                self._context_refs.pop(ctx_key, None)
                self._context_tokens.pop(ctx_key, None)
                self._context_locks.pop(ctx_key, None)

    def _get_cached_token_locked(self, ctx_key: str) -> Tuple[Optional[str], float, Optional[bytes]]:
        if ctx_key == self._default_context_key:
            return self._token, self._token_expires_at, self._session_key
        entry = self._context_tokens.get(ctx_key)
        if entry is None:
            return None, 0.0, None
        return entry

    def _set_cached_token_locked(
        self,
        ctx_key: str,
        token: str,
        expires_at: float,
        session_key: Optional[bytes],
    ) -> None:
        if ctx_key == self._default_context_key:
            self._token = token
            self._token_expires_at = expires_at
            self._session_key = session_key
        else:
            self._context_tokens[ctx_key] = (token, expires_at, session_key)

    def _invalidate_cached_token_locked(self, ctx_key: str, token: str) -> None:
        if ctx_key == self._default_context_key:
            if self._token == token:
                self._token = None
                self._token_expires_at = 0.0
                self._session_key = None
        else:
            entry = self._context_tokens.get(ctx_key)
            if entry is not None and entry[0] == token:
                self._context_tokens.pop(ctx_key, None)

    def _lock_for_context(self, ctx_key: str) -> threading.Lock:
        if ctx_key == self._default_context_key:
            return self._lock
        with self._state_lock:
            lk = self._context_locks.get(ctx_key)
            if lk is None:
                lk = threading.Lock()
                self._context_locks[ctx_key] = lk
            return lk

    def _server_now_s(self) -> float:
        with self._clock_lock:
            return time.time() + self._clock_offset_ms / 1000.0

    def _adjust_clock(self, server_time_ms: int) -> None:
        with self._clock_lock:
            self._clock_offset_ms = server_time_ms - int(time.time() * 1000)
            skew = self._max_clock_skew_ms if self._max_clock_skew_ms > 0 else _DEFAULT_MAX_CLOCK_SKEW_MS
            clamp_margin = max(1000, skew // 2)
            # Only rewind _last_ts when it lies far ahead of server_time_ms (a fast local clock),
            # never rewinding timestamps already emitted within the valid skew window.
            if self._last_ts > server_time_ms + clamp_margin:
                self._last_ts = server_time_ms - 1

    def _now_ms(self) -> int:
        with self._clock_lock:
            ts = int(time.time() * 1000) + self._clock_offset_ms
            if ts <= self._last_ts:
                ts = self._last_ts + 1
            self._last_ts = ts
            return ts

    def _request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        *,
        retryable: bool = False,
        build_request: Optional[Callable[[], Tuple[Optional[Dict[str, Any]], Optional[Dict[str, str]]]]] = None,
    ) -> Any:
        url = f"{self.base_url}{path}"
        max_attempts = self._max_retries + 1 if retryable else 1
        for attempt in range(1, max_attempts + 1):
            if build_request is not None:
                req_payload, req_headers = build_request()
            else:
                req_payload, req_headers = payload, headers
            hdrs = dict(req_headers or {})
            body_bytes = None
            if req_payload is not None:
                hdrs["Content-Type"] = "application/json"
                body_bytes = json.dumps(req_payload).encode("utf-8")

            retry_after_s: Optional[float] = None
            try:
                if self._transport is not None:
                    status, raw = self._transport(method, url, body_bytes, hdrs)
                else:
                    req = urllib.request.Request(url, data=body_bytes, headers=hdrs, method=method)
                    with self._opener.open(req, timeout=self.timeout) as resp:
                        status, raw = resp.status, resp.read(_MAX_RESPONSE_BYTES + 1)
            except urllib.error.HTTPError as e:
                try:
                    status, raw = e.code, e.read(_MAX_RESPONSE_BYTES + 1)
                    ra_hdr = e.headers.get("Retry-After") if e.headers else None
                finally:
                    e.close()
                if ra_hdr:
                    try:
                        retry_after_s = max(0.0, min(_MAX_RETRY_AFTER_S, float(ra_hdr)))
                    except ValueError:
                        retry_after_s = None
            except Exception as err:
                if retryable and attempt < max_attempts and _is_transient_transport_error(err):
                    time.sleep(_retry_delay_s(attempt, None, self._retry_base_delay_s))
                    continue
                raise

            if len(raw) > _MAX_RESPONSE_BYTES:
                raise SimaultError(status, f"Simault response exceeded {_MAX_RESPONSE_BYTES} bytes")
            if 300 <= status < 400:
                raise SimaultError(status, "Unexpected HTTP redirect refused")

            parsed = None
            if raw:
                try:
                    parsed = json.loads(raw.decode("utf-8"))
                except ValueError:
                    parsed = None
            if status >= 400:
                if retryable and status in _RETRYABLE_HTTP_STATUSES and attempt < max_attempts:
                    time.sleep(_retry_delay_s(attempt, retry_after_s, self._retry_base_delay_s))
                    continue
                if isinstance(parsed, dict):
                    msg = parsed.get("error") or parsed.get("message") or f"Simault returned HTTP {status}"
                else:
                    msg = f"Simault returned HTTP {status}"
                raise SimaultError(
                    status,
                    msg,
                    parsed,
                    int(retry_after_s) if retry_after_s is not None else None,
                )
            return parsed

    def sync_clock(self) -> Dict[str, Any]:
        data = self._request("GET", "/api/auth/time", retryable=True)
        if isinstance(data, dict):
            skew = data.get("maxClockSkewMillis")
            if isinstance(skew, (int, float)) and skew > 0:
                with self._clock_lock:
                    self._max_clock_skew_ms = int(skew)
            if isinstance(data.get("now"), (int, float)):
                self._adjust_clock(int(data["now"]))
            agreements, key_types = data.get("keyAgreements"), data.get("keyTypes")
            self._server_key_agreements = [str(a) for a in agreements] if isinstance(agreements, list) else []
            self._server_key_types = [str(t) for t in key_types] if isinstance(key_types, list) else []
        return data

    def _learn_server_policy(self) -> None:
        """Asks Simault once what it accepts. If it cannot be asked, the choices below fall back to
        ECDH-P256 and ECDSA P-256, which every Simault accepts, in FIPS mode too."""
        if self._server_key_agreements is not None:
            return
        try:
            self.sync_clock()
        except SimaultError:
            pass
        if self._server_key_agreements is None:
            self._server_key_agreements = []

    def _key_agreement(self) -> str:
        if self.key_agreement != "auto":
            return self.key_agreement
        self._learn_server_policy()
        if KEY_AGREEMENT_X25519 not in (self._server_key_agreements or []):
            return KEY_AGREEMENT_ECDH_P256
        try:
            x25519.X25519PrivateKey.generate()  # refused by an OpenSSL in FIPS mode
            return KEY_AGREEMENT_X25519
        except (UnsupportedAlgorithm, InternalError):
            return KEY_AGREEMENT_ECDH_P256

    def _pod_key_algorithm(self, algorithm: str) -> str:
        """The key type to generate: an explicit one, or for "auto" one this Simault and this runtime accept."""
        if algorithm != "auto":
            return algorithm
        self._learn_server_policy()
        # The first of these that Simault lists in keyTypes (FIPS mode, its Java runtime and
        # vault.crypto.agent-key-types decide). Ed25519 only when this runtime can make one.
        if "Ed25519" in self._server_key_types and self._can_ed25519():
            return "ed25519"
        for wire, local in (("ECDSA-P256", "ecdsa-p256"), ("ECDSA-P384", "ecdsa-p384"), ("RSA", "rsa")):
            if wire in self._server_key_types:
                return local
        return "ecdsa-p256"

    @staticmethod
    def _can_ed25519() -> bool:
        """Whether this Python runtime makes Ed25519 keys (not in FIPS mode)."""
        try:
            ed25519.Ed25519PrivateKey.generate()
            return True
        except (UnsupportedAlgorithm, InternalError):
            return False

    def complete_registration(
        self,
        registration_token: str,
        *,
        algorithm: str = "auto",
        key_pair: Optional[Tuple[str, str]] = None,
    ) -> Tuple[Dict[str, Any], str, str]:
        """Completes two-step registration via POST /api/auth/register.

        algorithm "auto" makes the first of Ed25519, ECDSA P-256, ECDSA P-384 and RSA that Simault accepts
        (its keyTypes); never Ed25519 in FIPS 140-3 mode or when this runtime has none.
        """
        if not registration_token:
            raise ValueError("registration_token is required")
        pub_pem, priv_pem = key_pair if key_pair is not None else generate_key_pair(self._pod_key_algorithm(algorithm))
        payload: Dict[str, Any] = {
            "appId": self.app_id,
            "registrationToken": registration_token,
            "publicKey": pub_pem,
        }
        if self.tenant_id:
            payload["tenantId"] = self.tenant_id
        res = self._request("POST", "/api/auth/register", payload)
        priv = load_private_key(priv_pem)
        with self._state_lock:
            self.private_key = priv
        return res, pub_pem, priv_pem

    @staticmethod
    def _parse_server_time(body: Any) -> Optional[int]:
        if not isinstance(body, dict) or "serverTime" not in body:
            return None
        val = body.get("serverTime")
        if isinstance(val, (int, float)):
            return int(val)
        if isinstance(val, str) and val.strip().isdigit():
            return int(val.strip())
        return None

    def register_kubernetes_pod(
        self,
        *,
        service_account_token: Optional[str] = None,
        token_path: str = "/var/run/secrets/simault/token",
        algorithm: str = "auto",
        _expected_stale_key_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._k8s_lock:
            with self._state_lock:
                already_fresh = (
                    _expected_stale_key_id is not None
                    and self.private_key is not None
                    and self.key_id != _expected_stale_key_id
                    and (self._key_expires_at == 0.0 or self._server_now_s() + 300 < self._key_expires_at)
                )
                current_key_id = self.key_id
            if already_fresh:
                return {"appId": self.app_id, "keyId": current_key_id}
            return self._register_kubernetes_pod_locked(
                service_account_token=service_account_token,
                token_path=token_path,
                algorithm=algorithm,
            )

    def _register_kubernetes_pod_locked(
        self,
        *,
        service_account_token: Optional[str],
        token_path: str,
        algorithm: str,
        _retried_clock: bool = False,
    ) -> Dict[str, Any]:
        if service_account_token is None:
            with open(token_path, "r", encoding="utf-8") as fh:
                sa_token = fh.read().strip()
        else:
            sa_token = service_account_token.strip()

        pub_pem, priv_pem = generate_key_pair(self._pod_key_algorithm(algorithm))
        priv = load_private_key(priv_pem)
        prefix = f"{self.tenant_id}:{self.app_id}" if self.tenant_id else self.app_id
        token_hash = hashlib.sha256(sa_token.encode("utf-8")).hexdigest()

        def _build_k8s_payload() -> Tuple[Dict[str, Any], Optional[Dict[str, str]]]:
            ts = self._now_ms()
            to_sign = f"kubernetes-register/v1:{prefix}:{ts}:{self.audience}:{token_hash}"
            payload: Dict[str, Any] = {
                "appId": self.app_id,
                "publicKey": pub_pem,
                "serviceAccountToken": sa_token,
                "timestamp": str(ts),
                "audience": self.audience,
                "signature": sign_payload(priv, to_sign),
            }
            if self.tenant_id:
                payload["tenantId"] = self.tenant_id
            return payload, None

        try:
            res = self._request(
                "POST",
                "/api/auth/kubernetes/register",
                retryable=True,
                build_request=_build_k8s_payload,
            )
        except SimaultError as err:
            server_time = self._parse_server_time(err.body)
            if not _retried_clock and err.status == 401 and server_time is not None:
                self._adjust_clock(server_time)
                return self._register_kubernetes_pod_locked(
                    service_account_token=service_account_token,
                    token_path=token_path,
                    algorithm=algorithm,
                    _retried_clock=True,
                )
            raise
        with self._state_lock:
            self.private_key = priv
            self.key_id = res["keyId"]
            if res.get("expiresAt"):
                self._key_expires_at = _parse_iso_timestamp(res["expiresAt"])
            else:
                self._key_expires_at = 0.0
            if service_account_token is None:
                self._k8s_token_path = token_path
                self._k8s_algorithm = algorithm
            self._token = None
            self._token_expires_at = 0.0
            self._session_key = None
            self._context_tokens.clear()
        return res

    def sign_in(
        self,
        *,
        bind: Optional[bool] = None,
        read_secret: Union[bool, str] = False,
        context: Optional[Dict[str, str]] = None,
        _retried_clock: bool = False,
        _retried_k8s: bool = False,
    ) -> Dict[str, Any]:
        with self._state_lock:
            k8s_path = self._k8s_token_path
            k8s_alg = self._k8s_algorithm
            stale_key_id = self.key_id
            need_k8s = bool(
                k8s_path
                and (
                    self.private_key is None
                    or (self._key_expires_at > 0 and self._server_now_s() + 300 >= self._key_expires_at)
                )
            )
        if need_k8s and k8s_path:
            self.register_kubernetes_pod(
                token_path=k8s_path,
                algorithm=k8s_alg,
                _expected_stale_key_id=stale_key_id or "",
            )
        # Snapshot private_key and key_id atomically under _state_lock so a concurrent
        # pod-key refresh cannot pair an old key with a mismatched key_id (POD_QUARANTINED).
        with self._state_lock:
            signing_key = self.private_key
            used_key_id = self.key_id
        if signing_key is None:
            raise ValueError("No private key configured; pass private_key_pem or call register_kubernetes_pod()")
        use_bind = self.bind if bind is None else bind

        x_priv: Any = None
        session_key_b64 = None
        session_key_alg = None
        if use_bind:
            agreement = self._key_agreement()
            if agreement == KEY_AGREEMENT_ECDH_P256:
                # Ephemeral-only per sign-in, required by Simault's FIPS 140-3 (SP 800-56A) ECDH-P256 wire protocol.
                x_priv = ec.generate_private_key(ec.SECP256R1())  # nosemgrep: python.cryptography.security.insufficient-ec-key-size.insufficient-ec-key-size
                x_pub_raw = x_priv.public_key().public_bytes(
                    encoding=serialization.Encoding.X962,
                    format=serialization.PublicFormat.UncompressedPoint,
                )
                session_key_alg = KEY_AGREEMENT_ECDH_P256
            else:
                x_priv = x25519.X25519PrivateKey.generate()
                x_pub_raw = x_priv.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
                session_key_alg = KEY_AGREEMENT_X25519
            session_key_b64 = base64.b64encode(x_pub_raw).decode("ascii")

        ctx_claims = self.context if context is None else _validate_context(context)
        ctx_suffix = canonical_context_suffix(ctx_claims) if ctx_claims else ""
        used_ts = 0

        def _build_signin_payload() -> Tuple[Dict[str, Any], Optional[Dict[str, str]]]:
            nonlocal used_ts
            ts = self._now_ms()
            used_ts = ts
            base = (
                f"{self.tenant_id}:{self.app_id}:{ts}:{self.audience}"
                if self.tenant_id
                else f"{self.app_id}:{ts}:{self.audience}"
            )
            # The algorithm is signed too, so it cannot be changed on the way
            to_sign = (
                f"{base}:session={session_key_b64}:session-alg={session_key_alg}"
                if session_key_b64
                else base
            )
            if ctx_suffix:
                to_sign += ctx_suffix
            payload: Dict[str, Any] = {
                "appId": self.app_id,
                "timestamp": str(ts),
                "audience": self.audience,
                "signature": sign_payload(signing_key, to_sign),
            }
            if self.tenant_id:
                payload["tenantId"] = self.tenant_id
            if used_key_id:
                payload["keyId"] = used_key_id
            if session_key_b64:
                payload["sessionKey"] = session_key_b64
            if session_key_alg:
                payload["sessionKeyAlg"] = session_key_alg
            if ctx_claims:
                payload["context"] = dict(ctx_claims)
            if read_secret:
                payload["read"] = f"secret:{read_secret}" if isinstance(read_secret, str) and read_secret != "default" else "secret"
            return payload, None

        try:
            res = self._request("POST", "/api/auth/token", retryable=True, build_request=_build_signin_payload)
        except SimaultError as err:
            server_time = self._parse_server_time(err.body)
            if not _retried_clock and err.status == 401 and server_time is not None:
                self._adjust_clock(server_time)
                return self.sign_in(
                    bind=use_bind,
                    read_secret=read_secret,
                    context=context,
                    _retried_clock=True,
                    _retried_k8s=_retried_k8s,
                )
            if not _retried_k8s and k8s_path and err.status == 401:
                self.register_kubernetes_pod(
                    token_path=k8s_path,
                    algorithm=k8s_alg,
                    _expected_stale_key_id=used_key_id or "",
                )
                return self.sign_in(
                    bind=use_bind,
                    read_secret=read_secret,
                    context=context,
                    _retried_clock=_retried_clock,
                    _retried_k8s=True,
                )
            raise

        if not isinstance(res, dict) or not isinstance(res.get("accessToken"), str) or not res["accessToken"]:
            raise ValueError("Simault returned empty accessToken")
        if use_bind:
            if not res.get("sessionKey"):
                raise ValueError("Simault omitted sessionKey for a bound token request")
            if res.get("sessionKeyAlg") and res.get("sessionKeyAlg") != session_key_alg:
                raise ValueError(
                    f"Simault returned mismatched sessionKeyAlg: expected {session_key_alg}, got {res.get('sessionKeyAlg')}"
                )

        session_key = derive_session_key(x_priv, res["sessionKey"]) if use_bind and x_priv is not None else None
        exp = res.get("expiresAt")
        token_expires_at = _parse_iso_timestamp(exp) if exp else self._server_now_s() + 3600
        key_expires_at = _parse_iso_timestamp(res["keyExpiresAt"]) if res.get("keyExpiresAt") else None
        with self._state_lock:
            self._set_cached_token_locked(ctx_suffix, res["accessToken"], token_expires_at, session_key)
            if key_expires_at is not None:
                self._key_expires_at = key_expires_at

        out = dict(res)
        if read_secret and isinstance(res.get("secret"), dict):
            out["secret"] = self._unwrap_secret(
                res["secret"],
                "POST",
                self._request_path("/api/auth/token"),
                used_ts,
                session_key=session_key,
            )
        return out

    def _unwrap_secret(
        self,
        secret: Dict[str, Any],
        method: str,
        path: str,
        proof_ts: Optional[int],
        session_key: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        if session_key is not None:
            if not secret.get("secretValueEncrypted") or (
                secret.get("encryption") and secret.get("encryption") != "A256GCM-session-v1"
            ):
                raise ValueError("Received an unsealed secret for a bound token")
            if proof_ts is None:
                raise ValueError("Missing proof timestamp for sealed secret")
            aad = secret_aad(method, path, proof_ts, self.app_id)
            out = dict(secret)
            out["secretValue"] = open_sealed_secret(session_key, aad, secret["secretValueEncrypted"])
            return out
        if secret.get("secretValueEncrypted"):
            raise ValueError("Received an encrypted secret without an active session key")
        return secret

    def _ensure_token(self, context: Optional[Dict[str, str]] = None) -> Tuple[str, Optional[bytes], str]:
        ctx_claims = self.context if context is None else _validate_context(context)
        ctx_key = canonical_context_suffix(ctx_claims)
        with self._state_lock:
            tok, exp, sess = self._get_cached_token_locked(ctx_key)
            if tok and self._server_now_s() + 30 < exp:
                return tok, sess, ctx_key
        with self._lock_for_context(ctx_key):
            with self._state_lock:
                tok, exp, sess = self._get_cached_token_locked(ctx_key)
                if tok and self._server_now_s() + 30 < exp:
                    return tok, sess, ctx_key
            self.sign_in(context=context)
            with self._state_lock:
                tok, _, sess = self._get_cached_token_locked(ctx_key)
                if tok is None:
                    raise RuntimeError("sign_in completed without setting an access token")
                return tok, sess, ctx_key

    def _secret_call(
        self,
        method: str,
        path: str,
        *,
        context: Optional[Dict[str, str]] = None,
        _retried_auth: bool = False,
    ) -> Dict[str, Any]:
        token, session_key, ctx_key = self._ensure_token(context=context)
        wire_path = self._request_path(path)
        proof_ts: Optional[int] = None

        def _build_secret_headers() -> Tuple[Optional[Dict[str, Any]], Dict[str, str]]:
            nonlocal proof_ts
            headers = {"X-AGENT-TOKEN": token}
            if session_key is not None:
                proof_ts = self._now_ms()
                headers["X-AGENT-PROOF"] = proof_header(session_key, method, wire_path, proof_ts, b"", token)
            return None, headers

        try:
            res = self._request(
                method,
                path,
                retryable=(method == "GET"),
                build_request=_build_secret_headers,
            )
            return self._unwrap_secret(res, method, wire_path, proof_ts, session_key=session_key)
        except SimaultError as err:
            if not _retried_auth and err.status in (401, 403):
                with self._state_lock:
                    self._invalidate_cached_token_locked(ctx_key, token)
                return self._secret_call(method, path, context=context, _retried_auth=True)
            raise

    def get_secret(
        self,
        secret_name: Optional[str] = None,
        *,
        context: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        if secret_name and secret_name != "default":
            if not _SAFE_ID_RE.match(secret_name) or secret_name == "rotate":
                raise ValueError(f"Invalid secret_name: {secret_name}")
            return self._secret_call(
                "GET",
                f"/api/secrets/{urllib.parse.quote(self.app_id, safe='')}/{urllib.parse.quote(secret_name, safe='')}",
                context=context,
            )
        return self._secret_call("GET", f"/api/secrets/{urllib.parse.quote(self.app_id, safe='')}", context=context)

    def rotate_secret(
        self,
        secret_name: Optional[str] = None,
        *,
        context: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        if secret_name and secret_name != "default":
            if not _SAFE_ID_RE.match(secret_name) or secret_name == "rotate":
                raise ValueError(f"Invalid secret_name: {secret_name}")
            return self._secret_call(
                "POST",
                f"/api/secrets/{urllib.parse.quote(self.app_id, safe='')}/{urllib.parse.quote(secret_name, safe='')}/rotate",
                context=context,
            )
        return self._secret_call(
            "POST",
            f"/api/secrets/{urllib.parse.quote(self.app_id, safe='')}/rotate",
            context=context,
        )

    def rotate_key(
        self,
        *,
        algorithm: str = "auto",
        new_key_pair: Optional[Tuple[str, str]] = None,
        _retried_clock: bool = False,
    ) -> Tuple[Dict[str, Any], str, str]:
        with self._state_lock:
            current_key = self.private_key
        if current_key is None:
            raise ValueError("No current private key configured")
        new_pub_pem, new_priv_pem = (
            new_key_pair if new_key_pair is not None else generate_key_pair(self._pod_key_algorithm(algorithm))
        )
        new_priv = load_private_key(new_priv_pem)
        new_pub_der = new_priv.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        ts = self._now_ms()
        prefix = f"{self.tenant_id}:{self.app_id}" if self.tenant_id else self.app_id
        to_sign = f"key-rotate/v1:{prefix}:{ts}:{self.audience}:{hashlib.sha256(new_pub_der).hexdigest()}"
        payload: Dict[str, Any] = {
            "appId": self.app_id,
            "timestamp": str(ts),
            "audience": self.audience,
            "newPublicKey": new_pub_pem,
            "signature": sign_payload(current_key, to_sign),
            "newKeySignature": sign_payload(new_priv, to_sign),
        }
        if self.tenant_id:
            payload["tenantId"] = self.tenant_id
        try:
            res = self._request("POST", "/api/auth/keys/rotate", payload)
        except SimaultError as err:
            server_time = self._parse_server_time(err.body)
            if not _retried_clock and err.status == 401 and server_time is not None:
                self._adjust_clock(server_time)
                return self.rotate_key(
                    algorithm=algorithm,
                    new_key_pair=(new_pub_pem, new_priv_pem),
                    _retried_clock=True,
                )
            raise
        with self._state_lock:
            self.private_key = new_priv
        return res, new_pub_pem, new_priv_pem


from .agent import AgentSession, SecretlessProxyClient, mcp_server_command  # noqa: E402

