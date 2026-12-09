"""Policy-based access control: ALLOW / ESCALATE / REJECT.

Rules match on subject roles, action, resource tags (glob or hierarchical
prefix, e.g. ``finance`` or ``finance.*`` both match ``finance.sensitive``),
PII presence/types and freshness. When several rules match, the most
restrictive effect wins (REJECT > ESCALATE > ALLOW). If no rule matches the
decision is the ``default_decision`` (REJECT: default-deny).
"""
from __future__ import annotations

import fnmatch
import json
from enum import Enum
from pathlib import Path
from typing import Any, Optional, Union

from pydantic import BaseModel, Field

from .pii import DEFAULT_PACKS, HIGH_RISK_TYPES, PIIType, types_for_packs


class Decision(str, Enum):
    ALLOW = "ALLOW"
    ESCALATE = "ESCALATE"
    REJECT = "REJECT"


_SEVERITY = {Decision.ALLOW: 0, Decision.ESCALATE: 1, Decision.REJECT: 2}


def tag_matches(pattern: str, tag: str) -> bool:
    """Glob match, or hierarchical prefix match (``finance`` matches ``finance.sensitive``)."""
    return fnmatch.fnmatchcase(tag, pattern) or tag == pattern or tag.startswith(pattern + ".")


class RuleCondition(BaseModel):
    """Optional extra conditions; every specified condition must hold."""

    pii_present: Optional[bool] = None
    pii_types_any: list[PIIType] = Field(default_factory=list)
    high_risk_pii: Optional[bool] = None
    stale: Optional[bool] = None
    min_freshness_score: Optional[float] = None  # rule matches when score < this


class PolicyRule(BaseModel):
    id: str
    effect: Decision
    description: str = ""
    priority: int = 0  # informational / tie-break ordering in output
    roles: list[str] = Field(default_factory=list)  # empty = any role; supports globs
    not_roles: list[str] = Field(default_factory=list)
    tenants: list[str] = Field(default_factory=list)  # empty = any tenant; supports globs
    actions: list[str] = Field(default_factory=list)  # empty = any action
    resource_tags: list[str] = Field(default_factory=list)  # empty = any resource
    when: RuleCondition = Field(default_factory=RuleCondition)


class AccessRequest(BaseModel):
    subject: str = "anonymous"
    roles: list[str] = Field(default_factory=list)
    tenant: Optional[str] = None
    action: str = "read"
    resource: str = ""
    resource_tags: list[str] = Field(default_factory=list)


class EvaluationContext(BaseModel):
    """Derived facts about the request (PII scan, freshness)."""

    pii_types: list[PIIType] = Field(default_factory=list)
    freshness_score: Optional[float] = None
    stale: Optional[bool] = None


class PolicyDecision(BaseModel):
    decision: Decision
    reasons: list[str]
    matched_rules: list[str]
    deciding_rule: Optional[str] = None


def _any_match(patterns: list[str], values: list[str], *, tags: bool = False) -> bool:
    if tags:
        return any(tag_matches(p, v) for p in patterns for v in values)
    return any(fnmatch.fnmatchcase(v, p) for p in patterns for v in values)


def rule_matches(rule: PolicyRule, req: AccessRequest, ctx: EvaluationContext) -> bool:
    if rule.roles and not _any_match(rule.roles, req.roles):
        return False
    if rule.not_roles and _any_match(rule.not_roles, req.roles):
        return False
    if rule.tenants and (not req.tenant or not _any_match(rule.tenants, [req.tenant])):
        return False
    if rule.actions and not _any_match(rule.actions, [req.action]):
        return False
    if rule.resource_tags and not _any_match(rule.resource_tags, req.resource_tags, tags=True):
        return False
    w = rule.when
    pii = set(ctx.pii_types)
    if w.pii_present is not None and (bool(pii) != w.pii_present):
        return False
    if w.pii_types_any and not (pii & set(w.pii_types_any)):
        return False
    if w.high_risk_pii is not None and (bool(pii & HIGH_RISK_TYPES) != w.high_risk_pii):
        return False
    if w.stale is not None and ctx.stale is not None and ctx.stale != w.stale:
        return False
    if w.stale is not None and ctx.stale is None:
        return False
    if w.min_freshness_score is not None:
        if ctx.freshness_score is None or not ctx.freshness_score < w.min_freshness_score:
            return False
    return True


class PolicyEngine:
    def __init__(self, rules: Optional[list[PolicyRule]] = None, default_decision: Decision = Decision.REJECT,
                 pii_packs: Optional[list[str]] = None):
        self.rules = sorted(rules if rules is not None else default_rules(), key=lambda r: -r.priority)
        self.default_decision = default_decision
        #: PII detector packs used when this policy scans content (default: US + IN).
        self.pii_packs = [p.strip().upper() for p in (pii_packs if pii_packs is not None else DEFAULT_PACKS)]
        types_for_packs(self.pii_packs)  # validate pack names early
        ids = [r.id for r in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate rule ids in policy")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PolicyEngine":
        rules = [PolicyRule.model_validate(r) for r in data.get("rules", [])]
        return cls(rules, Decision(data.get("default_decision", "REJECT")), pii_packs=data.get("pii_packs"))

    @classmethod
    def from_file(cls, path: Union[str, Path]) -> "PolicyEngine":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def evaluate(self, req: AccessRequest, ctx: Optional[EvaluationContext] = None) -> PolicyDecision:
        ctx = ctx or EvaluationContext()
        matched = [r for r in self.rules if rule_matches(r, req, ctx)]
        if not matched:
            return PolicyDecision(
                decision=self.default_decision,
                reasons=[f"no rule matched; default decision {self.default_decision.value}"],
                matched_rules=[],
            )
        winner = max(matched, key=lambda r: (_SEVERITY[r.effect], r.priority))
        reasons = [f"{r.id}: {r.description or r.effect.value}" for r in matched if r.effect == winner.effect]
        return PolicyDecision(
            decision=winner.effect,
            reasons=reasons,
            matched_rules=[r.id for r in matched],
            deciding_rule=winner.id,
        )


def default_rules() -> list[PolicyRule]:
    """Sensible default policy; override with a JSON policy file."""
    privileged = ["admin", "compliance"]
    standard = ["analyst", "steward", "agent"]
    return [
        PolicyRule(id="allow-standard-read", effect=Decision.ALLOW, priority=10,
                   description="standard roles may read/query/traverse untagged or non-sensitive data",
                   roles=standard + privileged, actions=["read", "query", "traverse"]),
        PolicyRule(id="allow-privileged-write", effect=Decision.ALLOW, priority=10,
                   description="admin/compliance may write, delete or certify",
                   roles=privileged, actions=["write", "delete", "certify"]),
        PolicyRule(id="allow-public", effect=Decision.ALLOW, priority=10,
                   description="public data is readable by anyone", actions=["read", "query", "traverse"],
                   resource_tags=["public"]),
        PolicyRule(id="escalate-sensitive-standard", effect=Decision.ESCALATE, priority=50,
                   description="sensitive resources require steward/human approval for standard roles",
                   roles=standard, resource_tags=["*.sensitive", "*.restricted"]),
        PolicyRule(id="reject-sensitive-unprivileged", effect=Decision.REJECT, priority=80,
                   description="sensitive resources are closed to unknown roles",
                   not_roles=standard + privileged, resource_tags=["*.sensitive", "*.restricted"]),
        PolicyRule(id="reject-write-nonprivileged", effect=Decision.REJECT, priority=80,
                   description="only admin/compliance may write or delete",
                   not_roles=privileged, actions=["write", "delete", "certify"]),
        PolicyRule(id="reject-high-risk-pii", effect=Decision.REJECT, priority=90,
                   description="government IDs (SSN, Aadhaar, PAN, passport, voter ID, DL) and card data may not be exposed to non-privileged roles",
                   not_roles=privileged, when=RuleCondition(high_risk_pii=True)),
        PolicyRule(id="escalate-pii", effect=Decision.ESCALATE, priority=60,
                   description="content containing PII needs review",
                   when=RuleCondition(pii_present=True)),
        PolicyRule(id="escalate-stale", effect=Decision.ESCALATE, priority=40,
                   description="stale data needs steward review before use",
                   when=RuleCondition(stale=True)),
    ]
