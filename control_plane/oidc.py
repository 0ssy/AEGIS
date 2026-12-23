"""Strict RS256 OIDC access-token verification for AEGIS API authentication.

This verifier authenticates an external principal only. Authorization remains
with AEGIS scoped RBAC; identity-provider group/role claims never grant access.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import threading
import time
from typing import Any, Callable
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


class OIDCError(RuntimeError):
    """Raised when an OIDC token or provider configuration is invalid."""


def _b64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", value):
        raise OIDCError("invalid base64url JWT segment")
    unpadded = value.rstrip("=")
    try:
        return base64.b64decode(
            unpadded + "=" * (-len(unpadded) % 4),
            altchars=b"-_",
            validate=True,
        )
    except (ValueError, TypeError) as exc:
        raise OIDCError("invalid base64url JWT segment") from exc


def _valid_timestamp(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    if isinstance(value, int):
        return 0 <= value <= 253402300799
    return math.isfinite(value) and 0 <= value <= 253402300799


def _json_segment(value: str) -> dict[str, Any]:
    try:
        decoded = json.loads(
            _b64url_decode(value),
            parse_constant=lambda constant: (_ for _ in ()).throw(
                ValueError("non-finite JSON number: " + constant)
            ),
        )
    except (UnicodeDecodeError, ValueError) as exc:
        raise OIDCError("JWT segment is not valid JSON") from exc
    if not isinstance(decoded, dict):
        raise OIDCError("JWT header and claims must be JSON objects")
    return decoded


def oidc_principal_id(issuer: str, subject: str) -> str:
    """Return the stable opaque AEGIS principal ID for an OIDC subject."""
    if not isinstance(issuer, str) or not issuer:
        raise ValueError("issuer must be a non-empty string")
    if not isinstance(subject, str) or not subject.strip():
        raise ValueError("subject must be a non-empty string")
    digest = hashlib.sha256((issuer + "\0" + subject).encode("utf-8")).hexdigest()
    return "oidc:" + digest


class OIDCVerifier:
    """Verify signed RS256 OIDC access tokens against a pinned issuer/audience.

    JWKS are fetched only from a configured HTTPS URL. A custom loader is
    injectable for deterministic tests; it must return the JWKS JSON object.
    """

    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        jwks_uri: str,
        require_mfa: bool = False,
        mfa_acr_values: tuple[str, ...] = (),
        clock_skew_seconds: int = 60,
        max_token_lifetime_seconds: int = 3600,
        jwks_cache_seconds: int = 300,
        jwks_loader: Callable[[str], dict[str, Any]] | None = None,
    ):
        if not all(isinstance(value, str) and value.strip() for value in (issuer, audience, jwks_uri)):
            raise ValueError("issuer, audience and jwks_uri are required")
        parsed_issuer = urlsplit(issuer)
        parsed_jwks = urlsplit(jwks_uri)
        try:
            parsed_issuer.port
            parsed_jwks.port
        except ValueError as exc:
            raise ValueError("OIDC URLs contain an invalid port") from exc
        if parsed_issuer.scheme != "https" or not parsed_issuer.hostname:
            raise ValueError("OIDC issuer must be an absolute HTTPS URL")
        if parsed_jwks.scheme != "https" or not parsed_jwks.hostname:
            raise ValueError("OIDC JWKS URI must be an absolute HTTPS URL")
        if parsed_issuer.username or parsed_issuer.password or parsed_jwks.username or parsed_jwks.password:
            raise ValueError("OIDC URLs must not embed credentials")
        if parsed_issuer.query or parsed_issuer.fragment or parsed_jwks.query or parsed_jwks.fragment:
            raise ValueError("OIDC URLs must not contain query strings or fragments")
        if not isinstance(require_mfa, bool):
            raise ValueError("require_mfa must be a boolean")
        if not isinstance(clock_skew_seconds, int) or isinstance(clock_skew_seconds, bool) or not 0 <= clock_skew_seconds <= 300:
            raise ValueError("clock_skew_seconds must be between 0 and 300")
        if not isinstance(max_token_lifetime_seconds, int) or isinstance(max_token_lifetime_seconds, bool) or not 60 <= max_token_lifetime_seconds <= 86400:
            raise ValueError("max_token_lifetime_seconds must be between 60 and 86400")
        if not isinstance(jwks_cache_seconds, int) or isinstance(jwks_cache_seconds, bool) or not 1 <= jwks_cache_seconds <= 3600:
            raise ValueError("jwks_cache_seconds must be between 1 and 3600")
        if not all(isinstance(value, str) and value for value in mfa_acr_values):
            raise ValueError("mfa_acr_values must contain non-empty strings")
        self.issuer = issuer
        self.audience = audience
        self.jwks_uri = jwks_uri
        self.require_mfa = require_mfa
        self.mfa_acr_values = frozenset(mfa_acr_values)
        self.clock_skew_seconds = clock_skew_seconds
        self.max_token_lifetime_seconds = max_token_lifetime_seconds
        self.jwks_cache_seconds = jwks_cache_seconds
        self._jwks_loader = jwks_loader or self._fetch_jwks
        self._lock = threading.RLock()
        self._jwks: dict[str, Any] | None = None
        self._jwks_expires_at = 0.0

    @staticmethod
    def _fetch_jwks(uri: str) -> dict[str, Any]:
        request = Request(uri, headers={"Accept": "application/json", "User-Agent": "AEGIS-OIDC/1"})
        try:
            with urlopen(request, timeout=5) as response:
                if response.status != 200:
                    raise OIDCError("OIDC JWKS endpoint returned a non-200 response")
                configured_origin = urlsplit(uri)
                try:
                    final_origin = urlsplit(response.geturl())
                    final_port = final_origin.port
                except ValueError as exc:
                    raise OIDCError("OIDC JWKS redirect URL is invalid") from exc
                if (
                    final_origin.scheme != "https"
                    or final_origin.hostname != configured_origin.hostname
                    or final_port != configured_origin.port
                ):
                    raise OIDCError("OIDC JWKS redirect changed the configured HTTPS origin")
                if response.headers.get_content_type() not in {
                    "application/json", "application/jwk-set+json"
                }:
                    raise OIDCError("OIDC JWKS endpoint must return a JSON key set")
                raw = response.read(1024 * 1024 + 1)
        except (OSError, URLError, TimeoutError) as exc:
            raise OIDCError("unable to retrieve OIDC signing keys") from exc
        if len(raw) > 1024 * 1024:
            raise OIDCError("OIDC JWKS response exceeds 1 MiB")
        try:
            value = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OIDCError("OIDC JWKS response is invalid JSON") from exc
        if not isinstance(value, dict):
            raise OIDCError("OIDC JWKS response must be a JSON object")
        return value

    def _keys(self, *, force_refresh: bool = False) -> list[dict[str, Any]]:
        now = time.monotonic()
        with self._lock:
            if force_refresh or self._jwks is None or now >= self._jwks_expires_at:
                try:
                    value = self._jwks_loader(self.jwks_uri)
                except OIDCError:
                    raise
                except Exception as exc:
                    raise OIDCError("unable to load OIDC signing keys") from exc
                if not isinstance(value, dict) or not isinstance(value.get("keys"), list):
                    raise OIDCError("OIDC JWKS must contain a keys array")
                if len(value["keys"]) > 100:
                    raise OIDCError("OIDC JWKS contains too many keys")
                self._jwks = value
                self._jwks_expires_at = now + self.jwks_cache_seconds
            return self._jwks["keys"]

    @staticmethod
    def _rsa_key(jwk: dict[str, Any]):
        if not isinstance(jwk, dict) or jwk.get("kty") != "RSA":
            raise OIDCError("OIDC signing key must be RSA")
        if jwk.get("use", "sig") != "sig" or jwk.get("alg", "RS256") != "RS256":
            raise OIDCError("OIDC signing key is not authorized for RS256 signatures")
        try:
            modulus = int.from_bytes(_b64url_decode(jwk["n"]), "big")
            exponent = int.from_bytes(_b64url_decode(jwk["e"]), "big")
            if modulus.bit_length() < 2048 or exponent < 3 or exponent % 2 == 0:
                raise OIDCError("OIDC RSA key parameters are too weak or invalid")
            return rsa.RSAPublicNumbers(exponent, modulus).public_key()
        except (KeyError, ValueError, TypeError) as exc:
            if isinstance(exc, OIDCError):
                raise
            raise OIDCError("OIDC RSA signing key is malformed") from exc

    def verify(self, token: str) -> dict[str, Any]:
        if not isinstance(token, str) or not token or len(token) > 16384:
            raise OIDCError("OIDC bearer token is missing or exceeds 16 KiB")
        parts = token.split(".")
        if len(parts) != 3:
            raise OIDCError("OIDC bearer token is not a compact JWT")
        header = _json_segment(parts[0])
        claims = _json_segment(parts[1])
        if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str) or not header["kid"]:
            raise OIDCError("OIDC token must use RS256 and include a key ID")
        if any(name in header for name in ("jku", "x5u", "crit")):
            raise OIDCError("OIDC token contains unsupported critical or remote key headers")
        kid = header["kid"]
        matching_keys = []
        for attempt in range(2):
            matching_keys = [
                jwk for jwk in self._keys(force_refresh=bool(attempt))
                if isinstance(jwk, dict) and jwk.get("kid") == kid
            ]
            if matching_keys:
                break
        if not matching_keys:
            raise OIDCError("OIDC token signing key ID is unknown")
        if len(matching_keys) != 1:
            raise OIDCError("OIDC JWKS contains duplicate signing key IDs")
        signing_key = self._rsa_key(matching_keys[0])
        try:
            signature = _b64url_decode(parts[2])
            signing_key.verify(
                signature,
                (parts[0] + "." + parts[1]).encode("ascii"),
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
        except (InvalidSignature, UnicodeEncodeError, ValueError) as exc:
            raise OIDCError("OIDC token signature is invalid") from exc

        now = time.time()
        skew = self.clock_skew_seconds
        if claims.get("iss") != self.issuer:
            raise OIDCError("OIDC token issuer does not match configured issuer")
        aud = claims.get("aud")
        audiences = [aud] if isinstance(aud, str) else aud
        if (
            not isinstance(audiences, list)
            or not audiences
            or any(not isinstance(item, str) or not item for item in audiences)
            or self.audience not in audiences
        ):
            raise OIDCError("OIDC token audience does not include this API")
        if len(audiences) > 1 and claims.get("azp") != self.audience:
            raise OIDCError("OIDC token authorized party does not match this API")
        if claims.get("azp") is not None and claims.get("azp") != self.audience:
            raise OIDCError("OIDC token authorized party does not match this API")
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject.strip():
            raise OIDCError("OIDC token subject is missing")
        exp, issued = claims.get("exp"), claims.get("iat")
        if not _valid_timestamp(exp):
            raise OIDCError("OIDC token expiry is missing or invalid")
        if not _valid_timestamp(issued):
            raise OIDCError("OIDC token issue time is missing or invalid")
        if now > exp + skew:
            raise OIDCError("OIDC token has expired")
        if issued > now + skew or exp <= issued:
            raise OIDCError("OIDC token issue/expiry times are invalid")
        if exp - issued > self.max_token_lifetime_seconds:
            raise OIDCError("OIDC token lifetime exceeds configured maximum")
        not_before = claims.get("nbf")
        if not_before is not None and (
            not _valid_timestamp(not_before)
            or now + skew < not_before
        ):
            raise OIDCError("OIDC token is not yet valid")

        acr = claims.get("acr")
        if self.mfa_acr_values and acr is not None and acr not in self.mfa_acr_values:
            raise OIDCError("OIDC token authentication context is not permitted")
        if self.require_mfa:
            amr = claims.get("amr", [])
            if not isinstance(amr, list):
                raise OIDCError("OIDC token authentication methods are invalid")
            if "mfa" not in amr and "otp" not in amr and acr not in self.mfa_acr_values:
                raise OIDCError("OIDC token does not satisfy the required MFA context")

        return {
            **claims,
            "principal_id": oidc_principal_id(self.issuer, subject),
        }
