"""Centralised startup settings and production safety gates.

All runtime configuration is parsed into :class:`Settings` (pydantic-settings) and validated
before the FastAPI application serves a single request. In ``SOVEREIGN_ENV=production`` the
process fails fast with a readable list of every unsafe or missing setting.
"""
from __future__ import annotations

import hmac
import logging
from pathlib import Path
from typing import Literal, Optional
from urllib.parse import urlparse

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .verifier import (
    DEFAULT_ALLOWED_ALGORITHMS,
    DEFAULT_CLOCK_SKEW_SECONDS,
    DEFAULT_MAX_TOKEN_BYTES,
    DEFAULT_ROLES_CLAIMS,
    DEFAULT_TENANT_CLAIMS,
    TENANT_ID_PATTERN,
)

logger = logging.getLogger("sovereign_auth.settings")

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})


class ConfigurationError(ValueError):
    """Raised at startup when required or production-safe configuration is invalid."""


def is_local_url(url: str) -> bool:
    """Return True if ``url`` points to a loopback/local host."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    host = (parsed.hostname or "").strip().lower()
    return host in _LOCAL_HOSTS


def _split_csv(value: Optional[str]) -> list[str]:
    return [item.strip() for item in (value or "").split(",") if item.strip()]


def _detect_repo_root() -> Optional[Path]:
    """Locate the repository root if running from a source checkout."""
    for candidate in (Path.cwd(), *Path.cwd().parents):
        if (candidate / "pyproject.toml").is_file() and (candidate / "packages").is_dir():
            return candidate.resolve()
    return None


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


class Settings(BaseSettings):
    """Single validated configuration surface for Sovereign Graph."""

    model_config = SettingsConfigDict(
        env_file=None,  # dotenv is loaded explicitly by the entrypoint if desired
        extra="ignore",
        populate_by_name=True,
    )

    # Fail safe: an unset SOVEREIGN_ENV must not leave a public deployment in the
    # permissive dev posture. Development is opt-in.
    env: Literal["dev", "staging", "production"] = Field(default="production", validation_alias="SOVEREIGN_ENV")
    host: str = Field(default="0.0.0.0", validation_alias="HOST")
    port: int = Field(default=8000, validation_alias="PORT", ge=1, le=65535)

    # Authentication & dev shortcuts
    api_key: Optional[str] = Field(default=None, validation_alias="SOVEREIGN_API_KEY")
    allow_dev_headers: bool = Field(default=False, validation_alias="SOVEREIGN_ALLOW_DEV_HEADERS")

    # OIDC
    oidc_issuer: Optional[str] = Field(default=None, validation_alias="SOVEREIGN_OIDC_ISSUER")
    oidc_jwks_uri: Optional[str] = Field(default=None, validation_alias="SOVEREIGN_OIDC_JWKS_URI")
    oidc_audience: Optional[str] = Field(default=None, validation_alias="SOVEREIGN_OIDC_AUDIENCE")
    oidc_algorithms: str = Field(
        default=",".join(DEFAULT_ALLOWED_ALGORITHMS),
        validation_alias="SOVEREIGN_OIDC_ALGORITHMS",
    )
    oidc_roles_claim: str = Field(
        default=",".join(DEFAULT_ROLES_CLAIMS),
        validation_alias="SOVEREIGN_OIDC_ROLES_CLAIM",
    )
    oidc_tenant_claim: str = Field(
        default=",".join(DEFAULT_TENANT_CLAIMS),
        validation_alias="SOVEREIGN_OIDC_TENANT_CLAIM",
    )
    oidc_clock_skew_seconds: int = Field(
        default=DEFAULT_CLOCK_SKEW_SECONDS,
        validation_alias="SOVEREIGN_OIDC_CLOCK_SKEW_SECONDS",
        ge=0,
        le=300,
    )
    oidc_max_token_bytes: int = Field(
        default=DEFAULT_MAX_TOKEN_BYTES,
        validation_alias="SOVEREIGN_OIDC_MAX_TOKEN_BYTES",
        ge=256,
        le=65536,
    )

    # Tenancy
    # None means "every token must carry a tenant claim". Set this only for a
    # deliberate single-tenant deployment.
    default_tenant: Optional[str] = Field(default=None, validation_alias="SOVEREIGN_DEFAULT_TENANT")
    # Optional: require X-Metrics-Token on /metrics. Unset = open (restrict at the ingress).
    metrics_token: Optional[str] = Field(default=None, validation_alias="SOVEREIGN_METRICS_TOKEN")

    # Storage & guardrails
    data_dir: str = Field(default="data", validation_alias="SOVEREIGN_DATA_DIR")
    audit_log: Optional[str] = Field(default=None, validation_alias="SOVEREIGN_AUDIT_LOG")
    duckdb_path: Optional[str] = Field(default=None, validation_alias="SOVEREIGN_DUCKDB_PATH")
    policy_file: Optional[str] = Field(default=None, validation_alias="SOVEREIGN_POLICY_FILE")
    pii_packs: Optional[str] = Field(default=None, validation_alias="SOVEREIGN_PII_PACKS")
    privileged_roles: str = Field(default="admin,compliance", validation_alias="SOVEREIGN_PRIVILEGED_ROLES")

    # Local AI bridge egress guard
    local_ai_base_url: str = Field(default="http://localhost:11434/v1", validation_alias="LOCAL_AI_BASE_URL")
    allow_remote_llm: bool = Field(default=False, validation_alias="SOVEREIGN_ALLOW_REMOTE_LLM")

    # Observability & resilience (Stage 2)
    otel_exporter_otlp_endpoint: Optional[str] = Field(
        default=None, validation_alias="OTEL_EXPORTER_OTLP_ENDPOINT"
    )
    max_body_bytes: int = Field(default=1_048_576, validation_alias="SOVEREIGN_MAX_BODY_BYTES", ge=1024)
    rate_limit_rps: float = Field(default=0.0, validation_alias="SOVEREIGN_RATE_LIMIT_RPS", ge=0.0)
    rate_limit_burst: int = Field(default=60, validation_alias="SOVEREIGN_RATE_LIMIT_BURST", ge=1)
    store_url: Optional[str] = Field(default=None, validation_alias="SOVEREIGN_STORE_URL")
    # Direct access to the store's own SPARQL endpoint bypasses OKFGuard and the policy engine. In production the
    # operator must say how it is fenced: "authenticated" (verified at startup by an anonymous probe) or "network"
    # (only trusted hosts can reach it; an attestation, not verified).
    store_query_url: Optional[str] = Field(default=None, validation_alias="SOVEREIGN_STORE_QUERY_URL")
    store_query_access: Optional[Literal["authenticated", "network"]] = Field(
        default=None, validation_alias="SOVEREIGN_STORE_QUERY_ACCESS")
    neo4j_uri: Optional[str] = Field(default=None, validation_alias="NEO4J_URI")
    readiness_timeout_seconds: float = Field(
        default=2.0, validation_alias="SOVEREIGN_READINESS_TIMEOUT_SECONDS", gt=0.0, le=30.0
    )

    @field_validator("env", mode="before")
    @classmethod
    def _normalize_env(cls, v: object) -> object:
        if isinstance(v, str):
            return v.strip().lower()
        return v

    @field_validator("store_query_access", mode="before")
    @classmethod
    def _normalize_store_query_access(cls, v: object) -> object:
        if isinstance(v, str):
            v = v.strip().lower()
            return v or None
        return v

    @field_validator("default_tenant")
    @classmethod
    def _validate_default_tenant(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        if not TENANT_ID_PATTERN.match(v):
            raise ValueError(f"invalid SOVEREIGN_DEFAULT_TENANT: {v!r}")
        return v

    @property
    def is_production(self) -> bool:
        return self.env == "production"

    @property
    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer and self.oidc_issuer.strip())

    @property
    def dev_headers_enabled(self) -> bool:
        """Double-locked: dev headers work ONLY when SOVEREIGN_ENV=dev AND SOVEREIGN_ALLOW_DEV_HEADERS=1."""
        return self.env == "dev" and self.allow_dev_headers and not self.oidc_enabled

    @property
    def allowed_algorithms_list(self) -> list[str]:
        return _split_csv(self.oidc_algorithms)

    @property
    def roles_claim_paths(self) -> list[str]:
        return _split_csv(self.oidc_roles_claim) or list(DEFAULT_ROLES_CLAIMS)

    @property
    def tenant_claim_paths(self) -> list[str]:
        return _split_csv(self.oidc_tenant_claim) or list(DEFAULT_TENANT_CLAIMS)

    @property
    def privileged_roles_set(self) -> set[str]:
        return set(_split_csv(self.privileged_roles) or ["admin", "compliance"])

    @property
    def pii_packs_list(self) -> list[str]:
        return [p.upper() for p in _split_csv(self.pii_packs)]

    def resolved_audit_log(self, override: Optional[str] = None) -> str:
        return override or self.audit_log or str(Path(self.data_dir) / "audit.jsonl")

    def resolved_duckdb_path(self, override: Optional[str] = None) -> str:
        return override or self.duckdb_path or str(Path(self.data_dir) / "memory.duckdb")

    def api_key_matches(self, candidate: Optional[str]) -> bool:
        """Constant-time API key comparison using :func:`hmac.compare_digest`."""
        if not self.api_key or candidate is None:
            return False
        return hmac.compare_digest(candidate.encode("utf-8"), self.api_key.encode("utf-8"))

    def validate_startup(
        self,
        *,
        audit_path: Optional[str] = None,
        repo_root: Optional[Path] = None,
    ) -> None:
        """Fail fast on unsafe configuration; emit startup warnings for risky defaults."""
        errors: list[str] = []

        algs = self.allowed_algorithms_list
        if not algs or any(a.lower() == "none" for a in algs):
            errors.append("SOVEREIGN_OIDC_ALGORITHMS must be non-empty and must not include 'none'")

        if self.oidc_enabled and not (self.oidc_audience and self.oidc_audience.strip()):
            logger.warning(
                "SOVEREIGN_OIDC_AUDIENCE is unset while OIDC is enabled; "
                "aud claim verification is disabled (set SOVEREIGN_OIDC_AUDIENCE for strict audience checks)."
            )

        if self.is_production:
            if self.api_key and self.api_key.strip() == "change-me":
                errors.append("SOVEREIGN_API_KEY must not be the placeholder 'change-me' in production")
            if not self.oidc_enabled:
                errors.append(
                    "SOVEREIGN_OIDC_ISSUER is required in production (SOVEREIGN_API_KEY alone is not allowed)"
                )
            if self.allow_dev_headers:
                errors.append("SOVEREIGN_ALLOW_DEV_HEADERS must be false in production")

            resolved_audit = Path(self.resolved_audit_log(audit_path))
            root = repo_root if repo_root is not None else _detect_repo_root()
            if root is not None and _is_within(resolved_audit, root):
                errors.append(
                    f"SOVEREIGN_AUDIT_LOG ({resolved_audit}) must not reside inside the repository tree ({root}) "
                    "in production"
                )

            if self.store_url and self.store_url.strip() and not self.store_query_access:
                errors.append(
                    "SOVEREIGN_STORE_QUERY_ACCESS must be 'authenticated' or 'network' when SOVEREIGN_STORE_URL is set in "
                    "production: the store's own SPARQL endpoint bypasses OKFGuard, so say how it is fenced"
                )
            if self.local_ai_base_url and not self.allow_remote_llm and not is_local_url(self.local_ai_base_url):
                errors.append(
                    f"LOCAL_AI_BASE_URL ({self.local_ai_base_url}) points at a non-local host while "
                    "SOVEREIGN_ALLOW_REMOTE_LLM is false"
                )

        if errors:
            bullet_list = "\n- ".join(errors)
            raise ConfigurationError(f"Refusing to start with insecure configuration:\n- {bullet_list}")
