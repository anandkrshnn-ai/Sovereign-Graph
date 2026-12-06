"""FastAPI application: guardrail endpoints plus the governed entity vertical slice.

Entity slice (every read and write is policy-checked and written to the hash-chained audit log)::

    POST /entities                      guardrail-scan payload -> policy(write) -> MemoryStore.upsert -> audit
    GET  /entities/{id}                 current version         -> policy(read) -> PII redaction -> audit
    GET  /entities/{id}/as-of           bitemporal point query  (valid_at, optional tx_at)
    GET  /entities/{id}/history         every version, including retired beliefs
    POST /entities/{id}/correct         transaction-time correction (idempotent)
    POST /semantic/check-answerable     osi-adapter multi-hop answerability check

Caller identity comes from ``X-Subject`` and ``X-Roles`` (comma-separated) headers. These are
*asserted*, not authenticated: put the API behind ``SOVEREIGN_API_KEY`` and a gateway that sets them
(see docs/limitations.md -- there is no OIDC yet).
"""
from __future__ import annotations

import os
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from sovereign_duckdb_memory import MemoryStore, MemoryStoreError, TemporalConflictError, content_hash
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

load_dotenv()

DATA_DIR = Path(os.getenv("SOVEREIGN_DATA_DIR", Path.cwd() / "data"))
ENTITY_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9:._\-]{0,199}$"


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


# ---- helpers --------------------------------------------------------------------------------
def _split(header: Optional[str]) -> list[str]:
    return [p.strip() for p in (header or "").split(",") if p.strip()]


class Caller(BaseModel):
    subject: str
    roles: list[str]
    extra_tags: list[str]


def get_caller(x_subject: Optional[str] = Header(default=None), x_roles: Optional[str] = Header(default=None),
               x_resource_tags: Optional[str] = Header(default=None)) -> Caller:
    return Caller(subject=x_subject or "anonymous", roles=_split(x_roles), extra_tags=_split(x_resource_tags))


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


def create_app(audit_path: Optional[str] = None, policy_path: Optional[str] = None,
               db_path: Optional[str] = None) -> FastAPI:
    audit_file = audit_path or os.getenv("SOVEREIGN_AUDIT_LOG", str(DATA_DIR / "audit.jsonl"))
    policy_file = policy_path or os.getenv("SOVEREIGN_POLICY_FILE")
    db_file = db_path or os.getenv("SOVEREIGN_DUCKDB_PATH", str(DATA_DIR / "memory.duckdb"))
    if db_file != ":memory:":
        Path(db_file).parent.mkdir(parents=True, exist_ok=True)
    audit = AuditLog(audit_file)
    policy = PolicyEngine.from_file(policy_file) if policy_file else PolicyEngine()
    env_packs = _split(os.getenv("SOVEREIGN_PII_PACKS"))
    if env_packs:
        policy.pii_packs = [p.upper() for p in env_packs]
    engine = GuardrailEngine(policy=policy, audit=audit)
    store = MemoryStore(db_file)
    privileged = set(_split(os.getenv("SOVEREIGN_PRIVILEGED_ROLES")) or ["admin", "compliance"])

    def require_key(x_api_key: Optional[str] = Header(default=None)) -> None:
        expected = os.getenv("SOVEREIGN_API_KEY")
        if expected and x_api_key != expected:
            raise HTTPException(status_code=401, detail="invalid or missing X-API-Key")

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        """Close the store on shutdown.

        Without this, every app instance leaks a DuckDB connection (and, in tests,
        a portal thread). Enough leaked connections exhaust the process's thread
        budget and the failure surfaces far from the cause -- see
        tests/test_api_entities.py::test_pii_packs_env_toggle.
        """
        try:
            yield
        finally:
            store.close()

    app = FastAPI(title="Sovereign Graph", version=__version__,
                  description="Governance and audit plane for AI agents that read enterprise data",
                  lifespan=lifespan)
    app.state.audit = audit
    app.state.store = store
    secured = [Depends(require_key)]

    @app.exception_handler(TemporalConflictError)
    def _temporal_conflict(_, exc: TemporalConflictError):
        return JSONResponse(status_code=409, content={"detail": str(exc), "error": "temporal_conflict"})

    @app.exception_handler(MemoryStoreError)
    def _store_error(_, exc: MemoryStoreError):
        return JSONResponse(status_code=409, content={"detail": str(exc), "error": type(exc).__name__})

    # ---- guardrails -------------------------------------------------------------------------
    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "service": "sovereign-graph", "version": __version__}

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
        return {"default_decision": policy.default_decision.value, "pii_packs": policy.pii_packs,
                "rules": [r.model_dump(mode="json") for r in policy.rules]}

    @app.post("/guardrails/policy/evaluate", dependencies=secured)
    def policy_evaluate(req: PolicyEvaluateRequest) -> dict:
        access = AccessRequest(subject=req.subject, roles=req.roles, action=req.action,
                               resource=req.resource, resource_tags=req.resource_tags)
        return engine.evaluate(access, content=req.content, last_updated=req.last_updated).model_dump(mode="json")

    @app.post("/guardrails/freshness/check", dependencies=secured)
    def freshness_check(req: FreshnessCheckRequest) -> dict:
        try:
            cfg = FreshnessConfig(req.max_age_seconds, req.half_life_seconds, req.min_score, req.warn_score)
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e))
        return check_freshness(req.last_updated, cfg).to_dict()

    @app.post("/audit/log", dependencies=secured)
    def audit_log(req: AuditLogRequest) -> dict:
        return audit.append(req.event_type, req.actor, req.payload)

    @app.get("/audit/entries", dependencies=secured)
    def audit_entries(limit: int = Query(50, ge=1, le=1000)) -> dict:
        entries = audit.read(limit)
        return {"count": len(entries), "entries": entries}

    @app.get("/audit/verify", dependencies=secured)
    def audit_verify() -> dict:
        return audit.verify_chain().to_dict()

    # ---- entity slice -----------------------------------------------------------------------
    def _authorize_write(caller: Caller, entity_id: str, tags: list[str], attributes: dict, event: str) -> list[str]:
        # Writes are authorised on role + resource tags. PII in the payload is detected and recorded (types
        # only) but does not block ingestion: storing customer data is the point; protection is applied on
        # the outbound path (policy + redaction on every read).
        pii = _pii_types(attributes, policy.pii_packs)
        decision = policy.evaluate(AccessRequest(subject=caller.subject, roles=caller.roles, action="write",
                                                 resource=f"entity:{entity_id}",
                                                 resource_tags=sorted(set(tags) | set(caller.extra_tags))))
        if decision.decision != Decision.ALLOW:
            audit.append(event, caller.subject, {
                "entity_id": entity_id, "roles": caller.roles, "decision": decision.decision.value,
                "deciding_rule": decision.deciding_rule, "pii_types": pii, "applied": False})
            raise HTTPException(status_code=403, detail={"decision": decision.decision.value,
                                                         "reasons": decision.reasons})
        return pii

    def _read(caller: Caller, entity_id: str, versions: list[dict], kind: str, extra: Optional[dict] = None) -> dict:
        """Outbound gate: policy(read) on role + entity tags, then PII redaction for non-privileged roles."""
        tags = sorted({t for v in versions for t in v["tags"]} | set(caller.extra_tags))
        decision = policy.evaluate(AccessRequest(subject=caller.subject, roles=caller.roles, action="read",
                                                 resource=f"entity:{entity_id}", resource_tags=tags))
        is_privileged = bool(privileged & set(caller.roles))
        out_versions, redactions, pii = [], 0, set()
        if decision.decision == Decision.ALLOW:
            for v in versions:
                attrs, n, types = _redact_value(v["attributes"], policy.pii_packs)
                pii |= types
                if not is_privileged:
                    redactions += n
                    v = {**v, "attributes": attrs}
                out_versions.append(v)
        audit.append(f"entity.read.{kind}", caller.subject, {
            "entity_id": entity_id, "roles": caller.roles, "decision": decision.decision.value,
            "deciding_rule": decision.deciding_rule, "version_ids": [v["version_id"] for v in versions],
            "pii_types": sorted(pii), "redactions": redactions, **(extra or {})})
        if decision.decision == Decision.REJECT:
            # Same response as a missing entity, so a rejected caller learns nothing about existence.
            raise HTTPException(status_code=404, detail="entity not found")
        if decision.decision == Decision.ESCALATE:
            raise HTTPException(status_code=403, detail={"decision": "ESCALATE", "reasons": decision.reasons})
        body = {"entity_id": entity_id, "decision": "ALLOW", "redacted": redactions > 0, "redactions": redactions,
                "audit_head": audit.head()}
        return body | {"versions": [_public(v) for v in out_versions]}

    def _public(v: dict) -> dict:
        d = {k: v[k] for k in ("version_id", "entity_type", "attributes", "tags", "source")}
        for k in ("valid_from", "valid_to", "tx_from", "tx_to"):
            d[k] = v[k].isoformat() if v[k] is not None else None
        return d

    def _not_found(caller: Caller, entity_id: str, kind: str) -> HTTPException:
        audit.append(f"entity.read.{kind}", caller.subject, {"entity_id": entity_id, "roles": caller.roles,
                                                              "decision": None, "found": False})
        return HTTPException(status_code=404, detail="entity not found")

    @app.post("/entities", dependencies=secured, status_code=201)
    def write_entity(req: EntityWriteRequest, caller: Caller = Depends(get_caller)) -> dict:
        pii = _authorize_write(caller, req.entity_id, req.tags, req.attributes, "entity.write")
        try:
            vid = store.upsert(req.entity_id, req.entity_type, req.attributes, valid_from=req.valid_from,
                               tags=req.tags, source=req.source, half_life_seconds=req.half_life_seconds)
        except MemoryStoreError as e:
            audit.append("entity.write", caller.subject, {"entity_id": req.entity_id, "roles": caller.roles,
                                                          "decision": "ALLOW", "applied": False,
                                                          "error": type(e).__name__})
            raise
        entry = audit.append("entity.write", caller.subject, {
            "entity_id": req.entity_id, "roles": caller.roles, "decision": "ALLOW", "applied": True,
            "version_id": vid, "changed": vid is not None, "pii_types": pii, "tags": req.tags,
            "content_sha256": content_hash(req.entity_type, req.attributes)})
        return {"entity_id": req.entity_id, "version_id": vid, "changed": vid is not None, "pii_types": pii,
                "audit_hash": entry["hash"]}

    @app.post("/entities/{entity_id}/correct", dependencies=secured)
    def correct_entity(entity_id: str, req: EntityCorrectRequest, caller: Caller = Depends(get_caller)) -> dict:
        cur = store.current(entity_id)
        if cur is None:
            raise _not_found(caller, entity_id, "correct")
        pii = _authorize_write(caller, entity_id, cur["tags"], req.attributes, "entity.correct")
        vid = store.correct(entity_id, req.attributes, source=req.source)
        entry = audit.append("entity.correct", caller.subject, {
            "entity_id": entity_id, "roles": caller.roles, "decision": "ALLOW", "applied": True,
            "replaced_version_id": cur["version_id"] if vid else None, "version_id": vid,
            "changed": vid is not None, "pii_types": pii})
        return {"entity_id": entity_id, "version_id": vid, "changed": vid is not None, "pii_types": pii,
                "audit_hash": entry["hash"]}

    @app.get("/entities/{entity_id}", dependencies=secured)
    def get_entity(entity_id: str, caller: Caller = Depends(get_caller)) -> dict:
        cur = store.current(entity_id)
        if cur is None:
            raise _not_found(caller, entity_id, "current")
        body = _read(caller, entity_id, [cur], "current")
        return {**body, "entity": body["versions"][0], "freshness": store.freshness(entity_id)}

    @app.get("/entities/{entity_id}/as-of", dependencies=secured)
    def get_entity_as_of(entity_id: str, valid_at: datetime, tx_at: Optional[datetime] = None,
                         caller: Caller = Depends(get_caller)) -> dict:
        v = store.as_of(entity_id, valid_at, tx_at)
        extra = {"valid_at": valid_at.isoformat(), "tx_at": tx_at.isoformat() if tx_at else None}
        if v is None:
            raise _not_found(caller, entity_id, "as_of")
        body = _read(caller, entity_id, [v], "as_of", extra)
        return {**body, "entity": body["versions"][0], **extra}

    @app.get("/entities/{entity_id}/history", dependencies=secured)
    def get_entity_history(entity_id: str, caller: Caller = Depends(get_caller)) -> dict:
        versions = store.history(entity_id)
        if not versions:
            raise _not_found(caller, entity_id, "history")
        return _read(caller, entity_id, versions, "history")

    @app.post("/semantic/check-answerable", dependencies=secured)
    def semantic_check_answerable(req: CheckAnswerableRequest, caller: Caller = Depends(get_caller)) -> dict:
        try:
            model = SemanticModel.model_validate(req.model)
            result = check_answerable(model, req.metrics, req.dimensions, require_certified=req.require_certified,
                                      strict_joins=req.strict_joins)
        except JoinValidationError as e:
            raise HTTPException(status_code=422, detail={"error": "invalid_joins", "problems": e.problems})
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e))
        audit.append("semantic.check_answerable", caller.subject, {
            "model": model.name, "metrics": req.metrics, "dimensions": req.dimensions,
            "answerable": result["answerable"]})
        return result

    return app
