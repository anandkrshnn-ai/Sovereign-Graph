"""OIDC JWT verification with JWKS caching, key rotation, and configurable claim paths.

Security invariants:
- Token size is capped before any parsing (default 16 KiB).
- ``alg: none`` and any algorithm outside the explicit allowlist are rejected.
- ``kid`` header is mandatory; an unknown ``kid`` triggers a rate-limited JWKS refresh (rotation).
- ``iss``, ``exp``, and ``nbf`` are always verified (with small clock skew leeway).
- ``aud`` is verified when configured; callers should log a startup warning when omitted.
- Role and tenant claims are resolved from ordered dotted paths (first non-empty wins).
- Callers should map :class:`AuthError` to HTTP 401 ``{"error": "unauthenticated"}`` without
  exposing internal failure details.
"""
from __future__ import annotations

import json
import re
import threading
import time
from typing import Any, Callable, Optional, Sequence

import httpx
import jwt
from jwt.algorithms import get_default_algorithms
from pydantic import BaseModel, Field

DEFAULT_ALLOWED_ALGORITHMS: tuple[str, ...] = (
    "RS256",
    "RS384",
    "RS512",
    "ES256",
    "ES384",
    "ES512",
    "EdDSA",
)
DEFAULT_ROLES_CLAIMS: tuple[str, ...] = ("roles", "groups", "realm_access.roles")
DEFAULT_TENANT_CLAIMS: tuple[str, ...] = ("tenant", "org_id", "tid")
DEFAULT_CLOCK_SKEW_SECONDS: int = 30
DEFAULT_MAX_TOKEN_BYTES: int = 16384
TENANT_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,63}$")


class AuthError(Exception):
    """Raised when a bearer token is missing, malformed, expired, or fails verification."""


class Principal(BaseModel):
    """Verified (or explicitly dev-asserted) caller identity."""

    subject: str
    roles: list[str] = Field(default_factory=list)
    tenant: str
    extra_tags: list[str] = Field(default_factory=list)
    auth_method: str = "oidc"


def _resolve_dotted(data: dict[str, Any], path: str) -> Any:
    """Walk a dotted claim path like ``realm_access.roles`` safely."""
    current: Any = data
    for segment in path.split("."):
        if not segment or not isinstance(current, dict) or segment not in current:
            return None
        current = current[segment]
    return current


def extract_claim(claims: dict[str, Any], paths: Sequence[str]) -> Any:
    """Return the first non-empty value found along ``paths`` (in order)."""
    for raw_path in paths:
        path = raw_path.strip()
        if not path:
            continue
        value = _resolve_dotted(claims, path)
        if value is None:
            continue
        if isinstance(value, str):
            if value.strip():
                return value.strip()
            continue
        if isinstance(value, (list, tuple, set)):
            cleaned = [str(item).strip() for item in value if item is not None and str(item).strip()]
            if cleaned:
                return cleaned
            continue
        return value
    return None


def extract_roles(claims: dict[str, Any], paths: Sequence[str] = DEFAULT_ROLES_CLAIMS) -> list[str]:
    """Extract subject roles from the first non-empty claim path."""
    value = extract_claim(claims, paths)
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    if isinstance(value, str):
        parts = re.split(r"[,\s]+", value.strip())
        return [p for p in parts if p]
    return []


def extract_tenant(
    claims: dict[str, Any],
    paths: Sequence[str] = DEFAULT_TENANT_CLAIMS,
    *,
    default: Optional[str] = None,
) -> Optional[str]:
    """Extract and validate the tenant identifier from the first non-empty claim path."""
    value = extract_claim(claims, paths)
    if value is None:
        return default
    if isinstance(value, list):
        value = value[0] if value else None
    if not isinstance(value, str) or not TENANT_ID_PATTERN.match(value):
        raise AuthError("invalid tenant claim")
    return value


class JWKSClient:
    """Thread-safe JWKS fetcher with TTL caching and rotation refresh on unknown ``kid``."""

    def __init__(
        self,
        jwks_uri: str,
        *,
        ttl_seconds: float = 300.0,
        min_refresh_interval: float = 5.0,
        timeout_seconds: float = 5.0,
        fetcher: Optional[Callable[[str], dict[str, Any]]] = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.jwks_uri = jwks_uri
        self.ttl_seconds = ttl_seconds
        self.min_refresh_interval = min_refresh_interval
        self.timeout_seconds = timeout_seconds
        self._fetcher = fetcher or self._http_fetch
        self._clock = clock
        self._lock = threading.Lock()
        self._keys: dict[str, dict[str, Any]] = {}
        self._fetched_at: float = -1e9

    def _http_fetch(self, uri: str) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout_seconds) as client:
            resp = client.get(uri, headers={"Accept": "application/json"})
            resp.raise_for_status()
            data = resp.json()
            if not isinstance(data, dict) or not isinstance(data.get("keys"), list):
                raise AuthError("malformed JWKS payload")
            return data

    def _refresh_locked(self) -> None:
        try:
            payload = self._fetcher(self.jwks_uri)
        except AuthError:
            raise
        except Exception as exc:
            raise AuthError(f"failed to fetch JWKS: {type(exc).__name__}") from exc
        keys: dict[str, dict[str, Any]] = {}
        for jwk in payload.get("keys", []):
            if isinstance(jwk, dict) and isinstance(jwk.get("kid"), str) and jwk["kid"]:
                keys[jwk["kid"]] = jwk
        self._keys = keys
        self._fetched_at = self._clock()

    def get_key(self, kid: str) -> dict[str, Any]:
        """Return the JWK dict matching ``kid``, refreshing on TTL expiry or key rotation."""
        with self._lock:
            now = self._clock()
            expired = (now - self._fetched_at) >= self.ttl_seconds
            if not self._keys or expired:
                self._refresh_locked()
            jwk = self._keys.get(kid)
            if jwk is not None:
                return jwk
            # Key rotation: unknown kid triggers a forced refresh if outside the cooldown window.
            if (self._clock() - self._fetched_at) >= self.min_refresh_interval:
                self._refresh_locked()
                jwk = self._keys.get(kid)
                if jwk is not None:
                    return jwk
            raise AuthError("unknown signing key")


def _discover_jwks_uri(issuer: str, *, timeout_seconds: float = 5.0) -> str:
    url = issuer.rstrip("/") + "/.well-known/openid-configuration"
    try:
        with httpx.Client(timeout=timeout_seconds) as client:
            resp = client.get(url, headers={"Accept": "application/json"})
            resp.raise_for_status()
            data = resp.json()
    except Exception as exc:
        raise AuthError(f"OIDC discovery failed: {type(exc).__name__}") from exc
    jwks_uri = data.get("jwks_uri") if isinstance(data, dict) else None
    if not isinstance(jwks_uri, str) or not jwks_uri:
        raise AuthError("OIDC discovery response missing jwks_uri")
    return jwks_uri


class TokenVerifier:
    """Verifies OIDC JWT bearer tokens and extracts :class:`Principal`."""

    def __init__(
        self,
        issuer: str,
        *,
        jwks_uri: Optional[str] = None,
        audience: Optional[str] = None,
        allowed_algorithms: Sequence[str] = DEFAULT_ALLOWED_ALGORITHMS,
        roles_claims: Sequence[str] = DEFAULT_ROLES_CLAIMS,
        tenant_claims: Sequence[str] = DEFAULT_TENANT_CLAIMS,
        default_tenant: Optional[str] = None,
        leeway_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
        max_token_bytes: int = DEFAULT_MAX_TOKEN_BYTES,
        jwks_client: Optional[JWKSClient] = None,
        jwks_fetcher: Optional[Callable[[str], dict[str, Any]]] = None,
        jwks_ttl_seconds: float = 300.0,
        jwks_min_refresh_interval: float = 5.0,
    ) -> None:
        if not issuer or not issuer.strip():
            raise ValueError("issuer must be non-empty")
        algs = tuple(a.strip() for a in allowed_algorithms if a and a.strip())
        if not algs:
            raise ValueError("allowed_algorithms must be non-empty")
        if any(a.lower() == "none" for a in algs):
            raise ValueError("algorithm 'none' is forbidden")
        self.issuer = issuer.rstrip("/")
        self.audience = audience.strip() if audience and audience.strip() else None
        self.allowed_algorithms = algs
        self.roles_claims = tuple(p.strip() for p in roles_claims if p and p.strip()) or DEFAULT_ROLES_CLAIMS
        self.tenant_claims = tuple(p.strip() for p in tenant_claims if p and p.strip()) or DEFAULT_TENANT_CLAIMS
        self.default_tenant = default_tenant
        self.leeway_seconds = leeway_seconds
        self.max_token_bytes = max_token_bytes
        self._jwks_uri = jwks_uri
        self._jwks_client = jwks_client
        self._jwks_fetcher = jwks_fetcher
        self._jwks_ttl_seconds = jwks_ttl_seconds
        self._jwks_min_refresh_interval = jwks_min_refresh_interval
        self._init_lock = threading.Lock()
        self._alg_registry = get_default_algorithms()

    def _client(self) -> JWKSClient:
        if self._jwks_client is not None:
            return self._jwks_client
        with self._init_lock:
            if self._jwks_client is None:
                uri = self._jwks_uri or _discover_jwks_uri(self.issuer)
                self._jwks_client = JWKSClient(
                    uri,
                    ttl_seconds=self._jwks_ttl_seconds,
                    min_refresh_interval=self._jwks_min_refresh_interval,
                    fetcher=self._jwks_fetcher,
                )
            return self._jwks_client

    def verify(self, token: str) -> Principal:
        """Validate ``token`` and return the verified :class:`Principal`."""
        if not isinstance(token, str) or not token.strip():
            raise AuthError("empty token")
        raw = token.strip()
        if len(raw.encode("utf-8")) > self.max_token_bytes:
            raise AuthError("token exceeds maximum allowed size")

        try:
            header = jwt.get_unverified_header(raw)
        except jwt.PyJWTError as exc:
            raise AuthError("malformed token header") from exc

        alg = header.get("alg")
        if not isinstance(alg, str) or alg.lower() == "none" or alg not in self.allowed_algorithms:
            raise AuthError("disallowed token algorithm")

        kid = header.get("kid")
        if not isinstance(kid, str) or not kid.strip():
            raise AuthError("missing kid header")

        jwk = self._client().get_key(kid)
        alg_obj = self._alg_registry.get(alg)
        if alg_obj is None:
            raise AuthError("unsupported algorithm")
        try:
            signing_key = alg_obj.from_jwk(json.dumps(jwk))
        except Exception as exc:
            raise AuthError("invalid JWK for algorithm") from exc

        options: dict[str, Any] = {
            "require": ["exp", "sub", "iss"],
            "verify_signature": True,
            "verify_exp": True,
            "verify_nbf": True,
            "verify_iss": True,
            "verify_aud": self.audience is not None,
        }
        decode_kwargs: dict[str, Any] = {
            "key": signing_key,
            "algorithms": [alg],
            "issuer": self.issuer,
            "leeway": self.leeway_seconds,
            "options": options,
        }
        if self.audience is not None:
            decode_kwargs["audience"] = self.audience

        try:
            claims = jwt.decode(raw, **decode_kwargs)
        except jwt.PyJWTError as exc:
            raise AuthError("token verification failed") from exc

        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub.strip():
            raise AuthError("missing sub claim")

        roles = extract_roles(claims, self.roles_claims)
        tenant = extract_tenant(claims, self.tenant_claims, default=self.default_tenant)
        if tenant is None:
            # Fail closed: a token with no tenant claim must not silently join a
            # shared bucket. Configure SOVEREIGN_DEFAULT_TENANT for single-tenant setups.
            raise AuthError("missing tenant claim")
        return Principal(subject=sub.strip(), roles=roles, tenant=tenant, auth_method="oidc")
