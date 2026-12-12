"""Standards-compliant Python client for Simault Workload Authorization Grant (WAG).

Implements:
- RFC 7523: JWT Bearer Workload Assertion Grant (`urn:ietf:params:oauth:grant-type:jwt-bearer`)
- RFC 8693: Delegated Token Exchange (`urn:ietf:params:oauth:grant-type:token-exchange` with `act`)
- RFC 8707: Resource Indicators (`resource=...`)
- RFC 9449: Demonstrating Proof-of-Possession (DPoP) with ES256 ephemeral keys, RFC 7638 `jkt`
  thumbprints, `ath` access-token binding, and automatic `DPoP-Nonce` challenge-retry at both
  the Authorization Server (`400 use_dpop_nonce`) and Resource Server (`401 use_dpop_nonce`).
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
import uuid
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_json(obj: Dict[str, Any]) -> str:
    raw = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return b64url(raw)


def canonical_htu(url: str) -> str:
    """RFC 9449 §4.2: HTTP URI value without query and fragment parts."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path, "", ""))


def sign_es256_jwt(
    private_key: ec.EllipticCurvePrivateKey,
    header: Dict[str, Any],
    payload: Dict[str, Any],
) -> str:
    signing_input = f"{b64url_json(header)}.{b64url_json(payload)}".encode("ascii")
    der_sig = private_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"{signing_input.decode('ascii')}.{b64url(raw_sig)}"


class DPoPSigner:
    """In-memory ephemeral ECDSA P-256 DPoP keypair (private key never leaves process memory)."""

    def __init__(self, private_key: Optional[ec.EllipticCurvePrivateKey] = None) -> None:
        self._key = private_key or ec.generate_private_key(ec.SECP256R1())
        nums = self._key.public_key().public_numbers()
        self._public_jwk: Dict[str, str] = {
            "crv": "P-256",
            "kty": "EC",
            "x": b64url(nums.x.to_bytes(32, "big")),
            "y": b64url(nums.y.to_bytes(32, "big")),
        }
        # RFC 7638 canonical JSON order for EC keys: crv, kty, x, y
        canonical = json.dumps(self._public_jwk, separators=(",", ":"), sort_keys=True).encode("utf-8")
        self._thumbprint = b64url(hashlib.sha256(canonical).digest())

    @property
    def public_jwk(self) -> Dict[str, str]:
        return dict(self._public_jwk)

    @property
    def jkt(self) -> str:
        return self._thumbprint

    def sign_proof(
        self,
        method: str,
        url: str,
        *,
        access_token: Optional[str] = None,
        nonce: Optional[str] = None,
        now_s: Optional[int] = None,
    ) -> str:
        header = {
            "alg": "ES256",
            "jwk": self.public_jwk,
            "typ": "dpop+jwt",
        }
        payload: Dict[str, Any] = {
            "htm": method.upper(),
            "htu": canonical_htu(url),
            "iat": int(time.time()) if now_s is None else int(now_s),
            "jti": str(uuid.uuid4()),
        }
        if access_token:
            ath = hashlib.sha256(access_token.encode("ascii")).digest()
            payload["ath"] = b64url(ath)
        if nonce:
            payload["nonce"] = nonce
        return sign_es256_jwt(self._key, header, payload)


@dataclass
class WagTokenResponse:
    access_token: str
    token_type: str
    expires_in: int
    scope: str
    issued_token_type: Optional[str] = None


class WagAuthError(RuntimeError):
    def __init__(self, status_code: int, error: str, description: str = "") -> None:
        super().__init__(f"WAG HTTP {status_code} ({error}): {description}")
        self.status_code = status_code
        self.error = error
        self.description = description


class SimaultWagClient:
    """Client for Simault WAG Role A (`/api/t/{tenant}/oauth/token`) + DPoP secret reads."""

    def __init__(
        self,
        base_url: str,
        *,
        tenant_id: Optional[str] = None,
        dpop_signer: Optional[DPoPSigner] = None,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.tenant_id = tenant_id
        self.dpop = dpop_signer or DPoPSigner()
        self._owns_http = http_client is None
        self._http = http_client or httpx.Client(timeout=10.0)
        self._as_nonce: Optional[str] = None
        self._rs_nonce: Optional[str] = None

    def close(self) -> None:
        if self._owns_http:
            self._http.close()

    def __enter__(self) -> "SimaultWagClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    @property
    def token_endpoint(self) -> str:
        if self.tenant_id and self.tenant_id != "default":
            return f"{self.base_url}/api/t/{self.tenant_id}/oauth/token"
        return f"{self.base_url}/api/oauth/token"

    def exchange_workload_assertion(
        self,
        assertion: str,
        *,
        scope: str = "secrets:read",
        resource: Optional[str] = None,
        issuer_id: Optional[str] = None,
    ) -> WagTokenResponse:
        """RFC 7523 workload assertion exchange with RFC 9449 DPoP + nonce negotiation."""
        form: Dict[str, str] = {
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion,
            "scope": scope,
        }
        if resource:
            form["resource"] = resource
        if issuer_id:
            form["issuer_id"] = issuer_id
        return self._post_token_form(form)

    def exchange_delegated_token(
        self,
        *,
        subject_token: str,
        actor_token: str,
        scope: str = "secrets:read",
        resource: Optional[str] = None,
        subject_token_type: str = "urn:ietf:params:oauth:token-type:id_token",
        actor_token_type: str = "urn:ietf:params:oauth:token-type:jwt",
        subject_issuer_id: Optional[str] = None,
        actor_issuer_id: Optional[str] = None,
    ) -> WagTokenResponse:
        """RFC 8693 human-to-agent delegated token exchange (`act` claim) with DPoP."""
        form: Dict[str, str] = {
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": subject_token,
            "subject_token_type": subject_token_type,
            "actor_token": actor_token,
            "actor_token_type": actor_token_type,
            "scope": scope,
        }
        if resource:
            form["resource"] = resource
        if subject_issuer_id:
            form["subject_issuer_id"] = subject_issuer_id
        if actor_issuer_id:
            form["issuer_id"] = actor_issuer_id
        return self._post_token_form(form)

    def _post_token_form(self, form: Dict[str, str]) -> WagTokenResponse:
        url = self.token_endpoint
        for attempt in range(2):
            proof = self.dpop.sign_proof("POST", url, nonce=self._as_nonce)
            resp = self._http.post(
                url,
                data=form,
                headers={"DPoP": proof, "Accept": "application/json"},
            )
            fresh_nonce = resp.headers.get("DPoP-Nonce")
            if fresh_nonce:
                self._as_nonce = fresh_nonce
            if resp.status_code == 200:
                body = resp.json()
                return WagTokenResponse(
                    access_token=body["access_token"],
                    token_type=body["token_type"],
                    expires_in=int(body["expires_in"]),
                    scope=body.get("scope", ""),
                    issued_token_type=body.get("issued_token_type"),
                )
            err_code, err_desc = self._parse_oauth_error(resp)
            if attempt == 0 and resp.status_code == 400 and err_code == "use_dpop_nonce" and fresh_nonce:
                continue
            raise WagAuthError(resp.status_code, err_code, err_desc)
        raise WagAuthError(400, "use_dpop_nonce", "DPoP nonce retry exhausted at token endpoint")

    def read_secret(self, access_token: str, app_id: str, secret_name: str = "default") -> Dict[str, Any]:
        """Fetches a secret using `Authorization: DPoP <swg1.>` + per-request DPoP proof & RS nonce retry."""
        if secret_name == "default":
            url = f"{self.base_url}/api/secrets/{app_id}"
        else:
            url = f"{self.base_url}/api/secrets/{app_id}/{secret_name}"

        for attempt in range(2):
            proof = self.dpop.sign_proof("GET", url, access_token=access_token, nonce=self._rs_nonce)
            resp = self._http.get(
                url,
                headers={
                    "Authorization": f"DPoP {access_token}",
                    "DPoP": proof,
                    "Accept": "application/json",
                },
            )
            fresh_nonce = resp.headers.get("DPoP-Nonce")
            if fresh_nonce:
                self._rs_nonce = fresh_nonce
            if resp.status_code == 200:
                return resp.json()
            www_auth = resp.headers.get("WWW-Authenticate", "")
            if attempt == 0 and resp.status_code == 401 and "use_dpop_nonce" in www_auth and fresh_nonce:
                continue
            err_code, err_desc = self._parse_oauth_error(resp)
            raise WagAuthError(resp.status_code, err_code, err_desc or www_auth)
        raise WagAuthError(401, "use_dpop_nonce", "DPoP nonce retry exhausted at resource server")

    @staticmethod
    def _parse_oauth_error(resp: httpx.Response) -> Tuple[str, str]:
        try:
            body = resp.json()
            if isinstance(body, dict):
                return str(body.get("error", "request_failed")), str(
                    body.get("error_description") or body.get("message") or ""
                )
        except Exception:
            pass
        return f"http_{resp.status_code}", resp.text[:256]
