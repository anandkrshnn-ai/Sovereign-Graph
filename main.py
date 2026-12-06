"""Sovereign Graph -- FastAPI entry point exposing the guardrail endpoints.

Run:  python main.py            (or)   uvicorn main:app --host 0.0.0.0 --port 8000
"""
from __future__ import annotations

import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parent
for _pkg in sorted((ROOT / "packages").iterdir()):  # make monorepo packages importable without installing
    if _pkg.is_dir() and str(_pkg) not in sys.path:
        sys.path.insert(0, str(_pkg))

from dotenv import load_dotenv  # noqa: E402
from fastapi import Depends, FastAPI, Header, HTTPException, Query  # noqa: E402
from pydantic import BaseModel, Field  # noqa: E402
from sovereign_guardrails import (  # noqa: E402
    AccessRequest,
    AuditLog,
    FreshnessConfig,
    GuardrailEngine,
    PIIType,
    PolicyEngine,
    __version__,
    check_freshness,
    redact_text,
    scan_text,
)

load_dotenv()


class PIIScanRequest(BaseModel):
    text: str
    types: Optional[list[PIIType]] = None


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


def create_app(audit_path: Optional[str] = None, policy_path: Optional[str] = None) -> FastAPI:
    audit_file = audit_path or os.getenv("SOVEREIGN_AUDIT_LOG", str(ROOT / "data" / "audit.jsonl"))
    policy_file = policy_path or os.getenv("SOVEREIGN_POLICY_FILE")
    audit = AuditLog(audit_file)
    policy = PolicyEngine.from_file(policy_file) if policy_file else PolicyEngine()
    engine = GuardrailEngine(policy=policy, audit=audit)

    def require_key(x_api_key: Optional[str] = Header(default=None)) -> None:
        expected = os.getenv("SOVEREIGN_API_KEY")
        if expected and x_api_key != expected:
            raise HTTPException(status_code=401, detail="invalid or missing X-API-Key")

    app = FastAPI(title="Sovereign Graph", version=__version__,
                  description="Local-first sovereign semantic ontology: guardrail API")
    app.state.audit = audit
    secured = [Depends(require_key)]

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "service": "sovereign-graph", "version": __version__}

    @app.post("/guardrails/pii/scan", dependencies=secured)
    def pii_scan(req: PIIScanRequest) -> dict:
        findings = scan_text(req.text, req.types)
        return {"has_pii": bool(findings), "count": len(findings), "findings": [f.to_dict() for f in findings]}

    @app.post("/guardrails/pii/redact", dependencies=secured)
    def pii_redact(req: PIIRedactRequest) -> dict:
        redacted, findings = redact_text(req.text, req.types, req.placeholder)
        return {"redacted": redacted, "count": len(findings), "findings": [f.to_dict() for f in findings]}

    @app.get("/guardrails/policy/rules", dependencies=secured)
    def policy_rules() -> dict:
        return {"default_decision": policy.default_decision.value,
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

    return app


app = create_app()

if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host=os.getenv("HOST", "0.0.0.0"), port=int(os.getenv("PORT", "8000")))
