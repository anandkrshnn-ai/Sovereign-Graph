"""FastAPI application: guardrail endpoints plus the governed entity vertical slice.

Entity slice (every read and write is policy-checked, tenant-scoped, and written to the
hash-chained audit log)::

    POST /entities                      guardrail-scan payload -> policy(write) -> repo.upsert -> audit
    GET  /entities/{id}                 current version         -> policy(read) -> PII redaction -> audit
    GET  /entities/{id}/as-of           bitemporal point query  (valid_at, optional tx_at)
    GET  /entities/{id}/history         every version, including retired beliefs
    POST /entities/{id}/correct         transaction-time correction (idempotent)
    POST /semantic/check-answerable     osi-adapter multi-hop answerability check

Authentication & tenancy:
- When ``SOVEREIGN_OIDC_ISSUER`` is configured, every non-public route requires a valid
  ``Authorization: Bearer <jwt>`` token verified by :class:`sovereign_auth.TokenVerifier`.
  ``sub``, ``roles``, and ``tenant`` come exclusively from verified token claims; asserted
  headers (``X-Subject`` / ``X-Roles``) are ignored completely.
- In ``SOVEREIGN_ENV=production``, OIDC is mandatory and unsafe defaults fail fast at startup.
- In ``SOVEREIGN_ENV=dev`` without OIDC, ``SOVEREIGN_API_KEY`` (compared in constant time)
  guards requests if set, and ``X-Subject`` / ``X-Roles`` are honoured only when
  ``SOVEREIGN_ALLOW_DEV_HEADERS=1`` is also explicitly enabled.
"""
from __future__ import annotations

import hmac
import logging
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from opentelemetry.sdk.trace.export import SpanExporter
from prometheus_client import CollectorRegistry
from pydantic import BaseModel, Field

from sovereign_auth import AuthError, ConfigurationError, Principal, Settings, TokenVerifier
from sovereign_duckdb_memory import (
    MemoryStore,
    MemoryStoreError,
    TemporalConflictError,
    TenantEntityRepository,
    content_hash,
)
from sovereign_guardrails import (
    AccessRequest,
    AuditLog,
    Decision,
    FreshnessConfig,
    GuardrailEngine,
    PIIType,
    PolicyEngine,
    __version__,
    check_freshness,
    redact_text,
    scan_text,
    types_for_packs,
)
from sovereign_osi_adapter import JoinValidationError, SemanticModel, check_answerable

from .observability import ObservabilityMiddleware, create_metrics, create_tracer_provider
from .resilience import RequestLimitMiddleware, TokenBucketRateLimiter, check_readiness

_log = logging.getLogger("sovereign_api.app")
load_dotenv()

ENTITY_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9:._\-]{0,199}$"

#: Routes that are explicitly allowed without authentication.
PUBLIC_ROUTES: frozenset[str] = frozenset({"/health", "/healthz", "/readyz", "/metrics"})
#: Built-in FastAPI documentation/schema routes.
_FRAMEWORK_ROUTES: frozenset[str] = frozenset({"/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"})


class _UnauthenticatedError(Exception):
    """Internal marker mapped to HTTP 401 ``{"error": "unauthenticated"}``."""


#: Public name for callers (the MCP facade) that resolve a principal through ``app.state.resolve_principal``.
UnauthenticatedError = _UnauthenticatedError


# ---- request models ---------------------------------------------------------------------------
class PIIScanRequest(BaseModel):
    text: str
    types: Optional[list[PIIType]] = None
    packs: Optional[list[str]] = Field(None, description="PII packs to use, e.g. ['US', 'IN'] (default: policy packs)")


class PIIRedactRequest(PIIScanRequest):
    placeholder: str = "[REDACTED:{type}]"


class PolicyEvaluateRequest(BaseModel):
    subject: str = "anonymous"
    roles: list[str] = Field(default_factory=list)
    tenant: Optional[str] = None
    action: str = "read"
    resource: str = ""
    resource_tags: list[str] = Field(default_factory=list)
    content: Optional[str] = Field(None, description="Optional content to scan for PII (never stored)")
    last_updated: Optional[datetime] = Field(None, description="Optional freshness input")


class FreshnessCheckRequest(BaseModel):
    last_updated: Optional[datetime] = None
    max_age_seconds: float = 7 * 24 * 3600
    half_life_seconds: float = 3 * 24 * 3600
    min_score: float = 0.1
    warn_score: float = 0.5


class AuditLogRequest(BaseModel):
    event_type: str = Field(min_length=1, max_length=128)
    actor: str = "api"
    payload: dict[str, Any] = Field(default_factory=dict)


class EntityWriteRequest(BaseModel):
    entity_id: str = Field(pattern=ENTITY_ID_PATTERN)
    entity_type: str = Field(min_length=1, max_length=128)
    attributes: dict[str, Any]
    tags: list[str] = Field(default_factory=list, max_length=64)
    source: Optional[str] = Field(None, max_length=512)
    valid_from: Optional[datetime] = None
    half_life_seconds: float = Field(259200.0, gt=0)


class EntityCorrectRequest(BaseModel):
    attributes: dict[str, Any]
    source: Optional[str] = Field(None, max_length=512)


class CheckAnswerableRequest(BaseModel):
    model: dict[str, Any]
    metrics: list[str]
    dimensions: list[str] = Field(default_factory=list)
    require_certified: bool = True
    strict_joins: bool = False


# Backwards-compatible alias for callers importing Caller.
Caller = Principal


# ---- helpers --------------------------------------------------------------------------------
def _split(header: Optional[str]) -> list[str]:
    return [p.strip() for p in (header or "").split(",") if p.strip()]


def _extract_bearer_token(authorization: Optional[str]) -> Optional[str]:
    if not authorization:
        return None
    parts = authorization.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


def _redact_value(value: Any, packs: list[str]) -> tuple[Any, int, set[str]]:
    """Recursively redact PII inside JSON-like values. Numbers that look like identifiers are redacted too."""
    if isinstance(value, dict):
        out, n, types = {}, 0, set()
        for k, v in value.items():
            out[k], c, t = _redact_value(v, packs)
            n, types = n + c, types | t
        return out, n, types
    if isinstance(value, list):
        out_l, n, types = [], 0, set()
        for v in value:
            r, c, t = _redact_value(v, packs)
            out_l.append(r)
            n, types = n + c, types | t
        return out_l, n, types
    if isinstance(value, str) or (isinstance(value, int) and not isinstance(value, bool)):
        text = str(value)
        redacted, findings = redact_text(text, packs=packs)
        if findings:
            return redacted, len(findings), {f.type.value for f in findings}
    return value, 0, set()


def _pii_types(attributes: dict, packs: list[str]) -> list[str]:
    _, _, types = _redact_value(attributes, packs)
    return sorted(types)


_DECISION_SEVERITY = {Decision.ALLOW: 0, Decision.ESCALATE: 1, Decision.REJECT: 2}


def _evaluate_with_caller_tags(policy, base: dict, server_tags: list[str], caller_tags: list[str]):
    """Evaluate policy, letting caller-asserted tags restrict but never grant.

    ``X-Resource-Tags`` is caller-supplied, so it must not be able to widen access:
    a role-less caller adding ``public`` previously turned a denial into an ALLOW
    because the tag merged into the resource's own tags. The caller's tags are now
    applied only when they make the decision *more* restrictive than the
    server-derived evaluation.
    """
    from sovereign_guardrails import AccessRequest

    trusted = policy.evaluate(AccessRequest(**base, resource_tags=sorted(set(server_tags))))
    if not caller_tags:
        return trusted
    asserted = policy.evaluate(
        AccessRequest(**base, resource_tags=sorted(set(server_tags) | set(caller_tags)))
    )
    if _DECISION_SEVERITY[asserted.decision] >= _DECISION_SEVERITY[trusted.decision]:
        return asserted
    return trusted


def _route_has_dependency(route: APIRoute, dep_fn: Any) -> bool:
    """Return True if ``dep_fn`` appears anywhere in ``route``'s dependency graph."""
    stack = list(route.dependant.dependencies)
    while stack:
        dep = stack.pop()
        if dep.call is dep_fn:
            return True
        stack.extend(dep.dependencies)
    return False


def find_unguarded_routes(app: FastAPI) -> list[str]:
    """Return paths of any non-public API routes missing the app's auth dependency."""
    auth_dep = getattr(app.state, "auth_dependency", None)
    unguarded: list[str] = []
    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue
        if route.path in PUBLIC_ROUTES or route.path in _FRAMEWORK_ROUTES:
            continue
        if auth_dep is None or not _route_has_dependency(route, auth_dep):
            unguarded.append(f"{','.join(sorted(route.methods or []))} {route.path}")
    return unguarded


def _fence_store_query_endpoint(cfg: Settings) -> None:
    """Production refuses to start with a triple store whose own SPARQL endpoint is not fenced (issue #14).

    The settings gate already requires a declaration. ``authenticated`` is verified here with an anonymous probe;
    ``network`` cannot be verified from inside the host and is only logged. Outside production an open endpoint
    is a warning.
    """
    if not (cfg.store_url and cfg.store_url.strip()):
        return
    if cfg.store_query_access == "authenticated":
        from sovereign_okf.sparql_gate import query_endpoint_requires_auth

        ok, detail = query_endpoint_requires_auth(cfg.store_url.strip(), cfg.store_query_url)
        if ok:
            return
        if cfg.is_production:
            raise ConfigurationError(
                "Refusing to start with insecure configuration:\n- SOVEREIGN_STORE_QUERY_ACCESS=authenticated is not "
                f"verified: {detail}. The store's query endpoint answers anonymous callers, so anything that can reach it "
                "can read every tenant graph without OKFGuard"
            )
        _log.warning("triple store query endpoint is not fenced (%s); direct SPARQL bypasses OKFGuard", detail)
    elif cfg.store_query_access == "network":
        _log.warning("SOVEREIGN_STORE_QUERY_ACCESS=network is an attestation and is not verified; "
                     "the store query endpoint must be reachable only from trusted hosts")


def create_app(
    audit_path: Optional[str] = None,
    policy_path: Optional[str] = None,
    db_path: Optional[str] = None,
    *,
    settings: Optional[Settings] = None,
    token_verifier: Optional[TokenVerifier] = None,
    repo_root: Optional[Path] = None,
    metrics_registry: Optional[CollectorRegistry] = None,
    span_exporter: Optional[SpanExporter] = None,
) -> FastAPI:
    cfg = settings or Settings()
    cfg.validate_startup(audit_path=audit_path, repo_root=repo_root)
    _fence_store_query_endpoint(cfg)

    audit_file = cfg.resolved_audit_log(audit_path)
    policy_file = policy_path or cfg.policy_file
    db_file = cfg.resolved_duckdb_path(db_path)
    if db_file != ":memory:":
        Path(db_file).parent.mkdir(parents=True, exist_ok=True)

    audit = AuditLog(audit_file)
    policy = PolicyEngine.from_file(policy_file) if policy_file else PolicyEngine()
    if cfg.pii_packs_list:
        policy.pii_packs = cfg.pii_packs_list
    engine = GuardrailEngine(policy=policy, audit=audit)
    store = MemoryStore(db_file)
    privileged = cfg.privileged_roles_set
    metrics = create_metrics(metrics_registry)
    tracer_provider = create_tracer_provider(cfg.otel_exporter_otlp_endpoint, span_exporter=span_exporter)
    rate_limiter = (
        TokenBucketRateLimiter(cfg.rate_limit_rps, cfg.rate_limit_burst) if cfg.rate_limit_rps > 0 else None
    )

    verifier = token_verifier
    if verifier is None and cfg.oidc_enabled:
        assert cfg.oidc_issuer is not None
        verifier = TokenVerifier(
            cfg.oidc_issuer,
            jwks_uri=cfg.oidc_jwks_uri,
            audience=cfg.oidc_audience,
            allowed_algorithms=cfg.allowed_algorithms_list,
            roles_claims=cfg.roles_claim_paths,
            tenant_claims=cfg.tenant_claim_paths,
            default_tenant=cfg.default_tenant,
            leeway_seconds=cfg.oidc_clock_skew_seconds,
            max_token_bytes=cfg.oidc_max_token_bytes,
        )

    def resolve_principal(
        authorization: Optional[str],
        x_api_key: Optional[str],
        x_subject: Optional[str],
        x_roles: Optional[str],
        extra_tags: list[str],
    ) -> Principal:
        """Resolve the caller from credentials. Shared by HTTP ``require_caller`` and the MCP facade."""
        if verifier is not None:
            # OIDC mode (mandatory in production): X-Subject / X-Roles are ignored completely.
            token = _extract_bearer_token(authorization)
            if not token:
                raise _UnauthenticatedError()
            try:
                principal = verifier.verify(token)
            except AuthError:
                raise _UnauthenticatedError() from None
            return principal.model_copy(update={"extra_tags": extra_tags})

        # Non-OIDC mode (dev/staging only; production startup refuses to reach here).
        if cfg.api_key:
            if not cfg.api_key_matches(x_api_key):
                raise _UnauthenticatedError()
        if cfg.dev_headers_enabled:
            return Principal(
                subject=x_subject or "anonymous",
                roles=_split(x_roles),
                tenant=cfg.default_tenant or "default",
                extra_tags=extra_tags,
                auth_method="dev_headers",
            )
        return Principal(
            subject="anonymous",
            roles=[],
            tenant=cfg.default_tenant or "default",
            extra_tags=extra_tags,
            auth_method="api_key" if cfg.api_key else "dev_anonymous",
        )

    def require_caller(
        request: Request,
        authorization: Optional[str] = Header(default=None),
        x_api_key: Optional[str] = Header(default=None),
        x_subject: Optional[str] = Header(default=None),
        x_roles: Optional[str] = Header(default=None),
        x_resource_tags: Optional[str] = Header(default=None),
    ) -> Principal:
        principal = resolve_principal(authorization, x_api_key, x_subject, x_roles, _split(x_resource_tags))
        request.state.tenant = principal.tenant
        return principal

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        """Close the store and flush tracing on shutdown."""
        try:
            yield
        finally:
            app_instance.state.shutting_down = True
            tracer_provider.shutdown()
            store.close()

    # The interactive docs and schema routes sit outside the auth guard, so production does not serve them.
    doc_urls = (
        {"docs_url": None, "redoc_url": None, "openapi_url": None}
        if cfg.is_production
        else {}
    )
    app = FastAPI(
        title="Sovereign Graph",
        version=__version__,
        description="Governance and audit plane for AI agents that read enterprise data",
        lifespan=lifespan,
        **doc_urls,
    )
    app.state.audit = audit
    app.state.store = store
    app.state.settings = cfg
    app.state.metrics = metrics
    app.state.metrics_registry = metrics.registry
    app.state.tracer_provider = tracer_provider
    app.state.shutting_down = False
    app.state.auth_dependency = require_caller
    app.state.resolve_principal = resolve_principal
    app.state.token_verifier = verifier
    secured = [Depends(require_caller)]

    # Middleware order: inner RequestLimitMiddleware, outer ObservabilityMiddleware.
    app.add_middleware(
        RequestLimitMiddleware,
        max_body_bytes=cfg.max_body_bytes,
        rate_limiter=rate_limiter,
        metrics=metrics,
    )
    app.add_middleware(
        ObservabilityMiddleware,
        metrics=metrics,
        tracer_provider=tracer_provider,
    )

    @app.exception_handler(_UnauthenticatedError)
    def _unauthenticated(_, __: _UnauthenticatedError):
        return JSONResponse(status_code=401, content={"error": "unauthenticated"})

    @app.exception_handler(TemporalConflictError)
    def _temporal_conflict(_, exc: TemporalConflictError):
        return JSONResponse(status_code=409, content={"detail": str(exc), "error": "temporal_conflict"})

    @app.exception_handler(MemoryStoreError)
    def _store_error(_, exc: MemoryStoreError):
        return JSONResponse(status_code=409, content={"detail": str(exc), "error": type(exc).__name__})

    # ---- public liveness, readiness, and metrics --------------------------------------------
    @app.get("/health")
    @app.get("/healthz")
    def health() -> dict:
        return {"status": "ok", "service": "sovereign-graph", "version": __version__}

    @app.get("/readyz")
    def readyz() -> Response:
        ok, payload = check_readiness(
            store,
            audit,
            store_url=cfg.store_url,
            neo4j_uri=cfg.neo4j_uri,
            timeout_seconds=cfg.readiness_timeout_seconds,
            shutting_down=app.state.shutting_down,
        )
        return JSONResponse(status_code=200 if ok else 503, content=payload)

    @app.get("/metrics")
    def prometheus_metrics(x_metrics_token: Optional[str] = Header(default=None)) -> Response:
        """Prometheus scrape endpoint.

        Unauthenticated by default so a scrape works out of the box, but it exposes
        route names, volumes, decision counts and PII-redaction counts by type.
        Set ``SOVEREIGN_METRICS_TOKEN`` to require ``X-Metrics-Token``, or restrict
        the path at the ingress -- see docs/deployment.md.
        """
        if cfg.metrics_token and not hmac.compare_digest(x_metrics_token or "", cfg.metrics_token):
            raise HTTPException(status_code=401, detail="unauthenticated")
        payload, content_type = metrics.render()
        return Response(content=payload, media_type=content_type)

    # ---- guardrails -------------------------------------------------------------------------
    def _packs(req_packs: Optional[list[str]]) -> list[str]:
        packs = req_packs if req_packs is not None else policy.pii_packs
        try:
            types_for_packs(packs)
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e))
        return packs

    @app.post("/guardrails/pii/scan", dependencies=secured)
    def pii_scan(req: PIIScanRequest) -> dict:
        findings = scan_text(req.text, req.types, _packs(req.packs))
        return {"has_pii": bool(findings), "count": len(findings), "findings": [f.to_dict() for f in findings]}

    @app.post("/guardrails/pii/redact", dependencies=secured)
    def pii_redact(req: PIIRedactRequest) -> dict:
        redacted, findings = redact_text(req.text, req.types, req.placeholder, _packs(req.packs))
        return {"redacted": redacted, "count": len(findings), "findings": [f.to_dict() for f in findings]}

    @app.get("/guardrails/policy/rules", dependencies=secured)
    def policy_rules() -> dict:
        return {
            "default_decision": policy.default_decision.value,
            "pii_packs": policy.pii_packs,
            "rules": [r.model_dump(mode="json") for r in policy.rules],
        }

    @app.post("/guardrails/policy/evaluate", dependencies=secured)
    def policy_evaluate(req: PolicyEvaluateRequest, caller: Principal = Depends(require_caller)) -> dict:
        access = AccessRequest(
            subject=req.subject,
            roles=req.roles,
            tenant=req.tenant or caller.tenant,
            action=req.action,
            resource=req.resource,
            resource_tags=req.resource_tags,
        )
        res = engine.evaluate(access, content=req.content, last_updated=req.last_updated)
        metrics.policy_decisions_total.labels(decision=res.decision.decision.value, action=req.action).inc()
        metrics.audit_appends_total.labels(event_type="policy.evaluate").inc()
        return res.model_dump(mode="json")

    @app.post("/guardrails/freshness/check", dependencies=secured)
    def freshness_check(req: FreshnessCheckRequest) -> dict:
        try:
            fcfg = FreshnessConfig(req.max_age_seconds, req.half_life_seconds, req.min_score, req.warn_score)
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e))
        return check_freshness(req.last_updated, fcfg).to_dict()

    @app.post("/audit/log", dependencies=secured)
    def audit_log(req: AuditLogRequest, caller: Principal = Depends(require_caller)) -> dict:
        return audit.append(req.event_type, req.actor, req.payload, tenant=caller.tenant)

    @app.get("/audit/entries", dependencies=secured)
    def audit_entries(limit: int = Query(50, ge=1, le=1000)) -> dict:
        entries = audit.read(limit)
        return {"count": len(entries), "entries": entries}

    @app.get("/audit/verify", dependencies=secured)
    def audit_verify() -> dict:
        return audit.verify_chain().to_dict()

    # ---- entity slice (tenant-scoped via TenantEntityRepository) ----------------------------
    def _repo(caller: Principal) -> TenantEntityRepository:
        return TenantEntityRepository(store, tenant_id=caller.tenant)

    def _authorize_write(caller: Principal, entity_id: str, tags: list[str], attributes: dict, event: str) -> list[str]:
        pii = _pii_types(attributes, policy.pii_packs)
        decision = _evaluate_with_caller_tags(
            policy,
            {
                "subject": caller.subject,
                "roles": caller.roles,
                "tenant": caller.tenant,
                "action": "write",
                "resource": f"entity:{entity_id}",
            },
            tags,
            caller.extra_tags,
        )
        metrics.policy_decisions_total.labels(decision=decision.decision.value, action="write").inc()
        if decision.decision != Decision.ALLOW:
            audit.append(
                event,
                caller.subject,
                {
                    "entity_id": entity_id,
                    "roles": caller.roles,
                    "decision": decision.decision.value,
                    "deciding_rule": decision.deciding_rule,
                    "pii_types": pii,
                    "applied": False,
                },
                tenant=caller.tenant,
            )
            metrics.audit_appends_total.labels(event_type=event).inc()
            raise HTTPException(
                status_code=403,
                detail={"decision": decision.decision.value, "reasons": decision.reasons},
            )
        return pii

    def _read(
        caller: Principal,
        entity_id: str,
        versions: list[dict],
        kind: str,
        extra: Optional[dict] = None,
    ) -> dict:
        """Outbound gate: policy(read) on role + tenant + entity tags, then PII redaction."""
        tags = sorted({t for v in versions for t in v["tags"]})
        decision = _evaluate_with_caller_tags(
            policy,
            {
                "subject": caller.subject,
                "roles": caller.roles,
                "tenant": caller.tenant,
                "action": "read",
                "resource": f"entity:{entity_id}",
            },
            tags,
            caller.extra_tags,
        )
        metrics.policy_decisions_total.labels(decision=decision.decision.value, action="read").inc()
        is_privileged = bool(privileged & set(caller.roles))
        out_versions, redactions, pii = [], 0, set()
        if decision.decision == Decision.ALLOW:
            for v in versions:
                attrs, n, types = _redact_value(v["attributes"], policy.pii_packs)
                pii |= types
                if not is_privileged:
                    redactions += n
                    for ptype in types:
                        metrics.pii_redactions_total.labels(pii_type=ptype).inc()
                    v = {**v, "attributes": attrs}
                out_versions.append(v)
        audit.append(
            f"entity.read.{kind}",
            caller.subject,
            {
                "entity_id": entity_id,
                "roles": caller.roles,
                "decision": decision.decision.value,
                "deciding_rule": decision.deciding_rule,
                "version_ids": [v["version_id"] for v in versions],
                "pii_types": sorted(pii),
                "redactions": redactions,
                **(extra or {}),
            },
            tenant=caller.tenant,
        )
        metrics.audit_appends_total.labels(event_type=f"entity.read.{kind}").inc()
        if decision.decision == Decision.REJECT:
            # Same response as a missing entity, so a rejected caller learns nothing about existence.
            raise HTTPException(status_code=404, detail="entity not found")
        if decision.decision == Decision.ESCALATE:
            raise HTTPException(status_code=403, detail={"decision": "ESCALATE", "reasons": decision.reasons})
        body = {
            "entity_id": entity_id,
            "decision": "ALLOW",
            "redacted": redactions > 0,
            "redactions": redactions,
            "audit_head": audit.head(),
        }
        return body | {"versions": [_public(v) for v in out_versions]}

    def _public(v: dict) -> dict:
        d = {k: v[k] for k in ("version_id", "entity_type", "attributes", "tags", "source")}
        for k in ("valid_from", "valid_to", "tx_from", "tx_to"):
            d[k] = v[k].isoformat() if v[k] is not None else None
        return d

    def _not_found(caller: Principal, entity_id: str, kind: str) -> HTTPException:
        audit.append(
            f"entity.read.{kind}",
            caller.subject,
            {"entity_id": entity_id, "roles": caller.roles, "decision": None, "found": False},
            tenant=caller.tenant,
        )
        return HTTPException(status_code=404, detail="entity not found")

    @app.post("/entities", dependencies=secured, status_code=201)
    def write_entity(req: EntityWriteRequest, caller: Principal = Depends(require_caller)) -> dict:
        pii = _authorize_write(caller, req.entity_id, req.tags, req.attributes, "entity.write")
        repo = _repo(caller)
        try:
            vid = repo.upsert(
                req.entity_id,
                req.entity_type,
                req.attributes,
                valid_from=req.valid_from,
                tags=req.tags,
                source=req.source,
                half_life_seconds=req.half_life_seconds,
            )
        except MemoryStoreError as e:
            audit.append(
                "entity.write",
                caller.subject,
                {
                    "entity_id": req.entity_id,
                    "roles": caller.roles,
                    "decision": "ALLOW",
                    "applied": False,
                    "error": type(e).__name__,
                },
                tenant=caller.tenant,
            )
            raise
        entry = audit.append(
            "entity.write",
            caller.subject,
            {
                "entity_id": req.entity_id,
                "roles": caller.roles,
                "decision": "ALLOW",
                "applied": True,
                "version_id": vid,
                "changed": vid is not None,
                "pii_types": pii,
                "tags": req.tags,
                "content_sha256": content_hash(req.entity_type, req.attributes),
            },
            tenant=caller.tenant,
        )
        return {
            "entity_id": req.entity_id,
            "version_id": vid,
            "changed": vid is not None,
            "pii_types": pii,
            "audit_hash": entry["hash"],
        }

    @app.post("/entities/{entity_id}/correct", dependencies=secured)
    def correct_entity(
        entity_id: str, req: EntityCorrectRequest, caller: Principal = Depends(require_caller)
    ) -> dict:
        repo = _repo(caller)
        cur = repo.current(entity_id)
        if cur is None:
            raise _not_found(caller, entity_id, "correct")
        pii = _authorize_write(caller, entity_id, cur["tags"], req.attributes, "entity.correct")
        vid = repo.correct(entity_id, req.attributes, source=req.source)
        entry = audit.append(
            "entity.correct",
            caller.subject,
            {
                "entity_id": entity_id,
                "roles": caller.roles,
                "decision": "ALLOW",
                "applied": True,
                "replaced_version_id": cur["version_id"] if vid else None,
                "version_id": vid,
                "changed": vid is not None,
                "pii_types": pii,
            },
            tenant=caller.tenant,
        )
        return {
            "entity_id": entity_id,
            "version_id": vid,
            "changed": vid is not None,
            "pii_types": pii,
            "audit_hash": entry["hash"],
        }

    @app.get("/entities/{entity_id}", dependencies=secured)
    def get_entity(entity_id: str, caller: Principal = Depends(require_caller)) -> dict:
        repo = _repo(caller)
        cur = repo.current(entity_id)
        if cur is None:
            raise _not_found(caller, entity_id, "current")
        body = _read(caller, entity_id, [cur], "current")
        return {**body, "entity": body["versions"][0], "freshness": repo.freshness(entity_id)}

    @app.get("/entities/{entity_id}/as-of", dependencies=secured)
    def get_entity_as_of(
        entity_id: str,
        valid_at: datetime,
        tx_at: Optional[datetime] = None,
        caller: Principal = Depends(require_caller),
    ) -> dict:
        repo = _repo(caller)
        v = repo.as_of(entity_id, valid_at, tx_at)
        extra = {"valid_at": valid_at.isoformat(), "tx_at": tx_at.isoformat() if tx_at else None}
        if v is None:
            raise _not_found(caller, entity_id, "as_of")
        body = _read(caller, entity_id, [v], "as_of", extra)
        return {**body, "entity": body["versions"][0], **extra}

    @app.get("/entities/{entity_id}/history", dependencies=secured)
    def get_entity_history(entity_id: str, caller: Principal = Depends(require_caller)) -> dict:
        repo = _repo(caller)
        versions = repo.history(entity_id)
        if not versions:
            raise _not_found(caller, entity_id, "history")
        return _read(caller, entity_id, versions, "history")

    @app.post("/semantic/check-answerable", dependencies=secured)
    def semantic_check_answerable(
        req: CheckAnswerableRequest, caller: Principal = Depends(require_caller)
    ) -> dict:
        try:
            model = SemanticModel.model_validate(req.model)
            result = check_answerable(
                model,
                req.metrics,
                req.dimensions,
                require_certified=req.require_certified,
                strict_joins=req.strict_joins,
            )
        except JoinValidationError as e:
            raise HTTPException(status_code=422, detail={"error": "invalid_joins", "problems": e.problems})
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e))
        audit.append(
            "semantic.check_answerable",
            caller.subject,
            {
                "model": model.name,
                "metrics": req.metrics,
                "dimensions": req.dimensions,
                "answerable": result["answerable"],
            },
            tenant=caller.tenant,
        )
        return result

    return app
