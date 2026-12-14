"""High-level facade: PII scan + freshness + policy + audit in one call."""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field

from .audit import AuditLog
from .freshness import FreshnessConfig, FreshnessResult, check_freshness
from .pii import PIIFinding, scan_text
from .policy import AccessRequest, EvaluationContext, PolicyDecision, PolicyEngine


class GuardrailResult(BaseModel):
    decision: PolicyDecision
    pii: list[dict] = Field(default_factory=list)
    freshness: Optional[dict] = None
    audit_hash: Optional[str] = None


class GuardrailEngine:
    def __init__(self, policy: Optional[PolicyEngine] = None, audit: Optional[AuditLog] = None,
                 freshness: Optional[FreshnessConfig] = None):
        self.policy = policy or PolicyEngine()
        self.audit = audit
        self.freshness_config = freshness or FreshnessConfig()

    def evaluate(self, request: AccessRequest, content: Optional[str] = None,
                 last_updated: Optional[datetime] = None, now: Optional[datetime] = None, *,
                 actor: Optional[str] = None, audit_tenant: Optional[str] = None) -> GuardrailResult:
        findings: list[PIIFinding] = scan_text(content, packs=self.policy.pii_packs) if content else []
        fresh: Optional[FreshnessResult] = None
        if last_updated is not None:
            fresh = check_freshness(last_updated, self.freshness_config, now)
        ctx = EvaluationContext(
            pii_types=sorted({f.type for f in findings}, key=lambda t: t.value),
            freshness_score=fresh.score if fresh else None,
            stale=fresh.stale if fresh else None,
        )
        decision = self.policy.evaluate(request, ctx)
        entry = None
        if self.audit is not None:
            # Never log raw content or raw PII values: only types, counts and masked previews.
            entry = self.audit.append(
                "policy.evaluate", actor or request.subject,
                {
                    "asserted_subject": request.subject, "action": request.action, "resource": request.resource, "roles": request.roles,
                    "resource_tags": request.resource_tags, "decision": decision.decision.value,
                    "deciding_rule": decision.deciding_rule, "pii_types": [t.value for t in ctx.pii_types],
                    "freshness": fresh.to_dict() if fresh else None,
                },
                tenant=audit_tenant,
            )
        return GuardrailResult(decision=decision, pii=[f.to_dict() for f in findings],
                               freshness=fresh.to_dict() if fresh else None,
                               audit_hash=entry["hash"] if entry else None)
