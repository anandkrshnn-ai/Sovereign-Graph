"""OIDC token verification, claim extraction, and startup settings for Sovereign Graph."""
from .settings import ConfigurationError, Settings, is_local_url
from .verifier import (
    DEFAULT_ALLOWED_ALGORITHMS,
    DEFAULT_CLOCK_SKEW_SECONDS,
    DEFAULT_MAX_TOKEN_BYTES,
    DEFAULT_ROLES_CLAIMS,
    DEFAULT_TENANT_CLAIMS,
    TENANT_ID_PATTERN,
    AuthError,
    JWKSClient,
    Principal,
    TokenVerifier,
    extract_claim,
    extract_roles,
    extract_tenant,
)

__all__ = [
    "AuthError",
    "ConfigurationError",
    "DEFAULT_ALLOWED_ALGORITHMS",
    "DEFAULT_CLOCK_SKEW_SECONDS",
    "DEFAULT_MAX_TOKEN_BYTES",
    "DEFAULT_ROLES_CLAIMS",
    "DEFAULT_TENANT_CLAIMS",
    "JWKSClient",
    "Principal",
    "Settings",
    "TENANT_ID_PATTERN",
    "TokenVerifier",
    "extract_claim",
    "extract_roles",
    "extract_tenant",
    "is_local_url",
]
