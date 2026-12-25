"""Turn OKF's advisory fields into enforced decisions.

OKF v0.2 makes ``status``, ``verified``, ``stale_after`` and ``not`` first-class,
but a consumer is only *advised* to respect them -- the spec fixes the interface,
not the runtime. This module is the runtime: each field becomes a rule with a
decision, a reason and an audit entry.

Decision semantics
------------------
* ``ALLOW``    -- serve it; the concept is current, verified and fresh.
* ``ESCALATE`` -- serve only with a human in the loop (no ``human:`` verified entry, or stale).
* ``REJECT``   -- refuse: deprecated, or the request matches a forbidden definition.
* ``REFUSE``   -- cannot answer: an attested computation with no receipt to prove
  the number was produced the sanctioned way.

``REJECT`` and ``REFUSE`` differ on purpose. A REJECT is a policy denial (the
caller was not entitled). A REFUSE is an epistemic admission (the system cannot
vouch for the value), which is the abstention behaviour an enterprise actually
wants from an agent.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable, Optional

from sovereign_guardrails.audit import AuditLog
from sovereign_guardrails.freshness import decay_score

from .loader import Bundle, Concept, TrustTier

#: Documents decay slower than operational data; a quarter is a sane default.
DOCUMENT_HALF_LIFE_SECONDS = 90 * 24 * 3600


class Decision(str, Enum):
    ALLOW = "ALLOW"
    ESCALATE = "ESCALATE"
    REJECT = "REJECT"
    REFUSE = "REFUSE"


_SEVERITY = {Decision.ALLOW: 0, Decision.ESCALATE: 1, Decision.REFUSE: 2, Decision.REJECT: 3}


class Intent(str, Enum):
    READ = "read"            # show the concept (docs, metadata)
    SERVE_VALUE = "serve_value"  # serve a number computed from it
    AUTHOR = "author"        # a steward editing it
    HISTORICAL = "historical"    # as-of / audit query into the past


@dataclass(frozen=True)
class Verdict:
    concept_id: str
    decision: Decision
    rule: str
    reasons: tuple[str, ...] = ()
    evidence: dict[str, Any] = field(default_factory=dict)
    audit_hash: Optional[str] = None

    @property
    def allowed(self) -> bool:
        return self.decision is Decision.ALLOW

    def to_dict(self) -> dict[str, Any]:
        return {
            "concept_id": self.concept_id,
            "decision": self.decision.value,
            "rule": self.rule,
            "reasons": list(self.reasons),
            "evidence": self.evidence,
            "audit_hash": self.audit_hash,
        }


def _normalise(text: str) -> str:
    return " ".join(text.lower().split())


class OKFGuard:
    """Policy enforcement over an OKF bundle."""

    def __init__(
        self,
        bundle: Bundle,
        audit: Optional[AuditLog] = None,
        *,
        privileged_roles: Iterable[str] = ("admin", "compliance", "steward"),
        half_life_seconds: float = DOCUMENT_HALF_LIFE_SECONDS,
    ):
        self.bundle = bundle
        self.audit = audit
        self.privileged_roles = frozenset(privileged_roles)
        self.half_life_seconds = half_life_seconds
        self.fingerprint = bundle.fingerprint()

    # --- public ----------------------------------------------------------

    def check(
        self,
        concept_id: str,
        *,
        actor: str = "anonymous",
        roles: Iterable[str] = (),
        intent: Intent = Intent.READ,
        query: Optional[str] = None,
        has_receipt: bool = False,
        now: Optional[datetime] = None,
    ) -> Verdict:
        concept = self.bundle.get(concept_id)
        now_dt = now or datetime.now(timezone.utc)
        roles_set = {r.lower() for r in roles}
        privileged = bool(roles_set & self.privileged_roles)

        candidates: list[tuple[Decision, str, str]] = []

        # R1 lifecycle: a deprecated concept is not served for current work.
        if concept.is_deprecated and intent is not Intent.HISTORICAL:
            candidates.append((Decision.REJECT, "okf.deprecated",
                               f"{concept.id} is status=deprecated; use the superseding concept "
                               f"or request intent=historical"))

        # R2 negative definition: the spec's best guardrail, and nobody enforces it.
        if query:
            normalised = _normalise(query)
            for term in concept.not_terms:
                needle = _normalise(str(term.get("term", "")))
                if needle and needle in normalised:
                    instead = str(term.get("instead") or "").strip()
                    why = str(term.get("why") or "").strip()
                    candidates.append((Decision.REJECT, "okf.negative-definition",
                                       f"request matches a forbidden definition of {concept.id}: "
                                       f"'{term.get('term')}'"
                                       + (f" -- {why}" if why else "")
                                       + (f" Use instead: {instead}." if instead else "")))

        # R3 attestation: an attested computation without a receipt cannot be served.
        if concept.is_attested_computation and intent is Intent.SERVE_VALUE and not has_receipt:
            candidates.append((Decision.REFUSE, "okf.unattested",
                               f"{concept.id} is an Attested Computation and no attester receipt "
                               f"was supplied; the value cannot be vouched for"))

        # R4 trust tier: only a human: verified entry clears a concept for serving. A concept
        # nobody verified, or one verified only by a process or an agent, is a human decision.
        if intent in (Intent.READ, Intent.SERVE_VALUE):
            if concept.trust_tier is TrustTier.UNVERIFIED:
                candidates.append((Decision.ESCALATE, "okf.unverified",
                                   f"{concept.id} has no 'verified' entry (tier: unverified); "
                                   f"steward review required before it is served"))
            elif concept.trust_tier is TrustTier.MACHINE_CONFIRMED:
                actors = ", ".join(str(v.get("by")) for v in concept.verified)
                candidates.append((Decision.ESCALATE, "okf.machine-confirmed",
                                   f"{concept.id} is verified only by non-human actors ({actors}); "
                                   f"steward review (a 'human:' verified entry) is required "
                                   f"before it is served"))

        # R5 freshness: past stale_after is an escalation with the age attached.
        if concept.is_stale(now_dt) and intent is not Intent.HISTORICAL:
            age = concept.age_seconds(now_dt)
            candidates.append((Decision.ESCALATE, "okf.stale",
                               f"{concept.id} passed stale_after "
                               f"{concept.stale_after.isoformat() if concept.stale_after else '?'}"
                               + (f" ({age / 86400:.0f} days since generated)" if age is not None else "")))

        # R6 classification tags on the concept itself.
        high_risk_tags = {t.lower() for t in concept.tags} & {"pii.aadhaar", "pii.pan", "pii.high", "restricted"}
        if high_risk_tags and not privileged:
            candidates.append((Decision.REJECT, "okf.classification",
                               f"{concept.id} is tagged {sorted(high_risk_tags)} and actor "
                               f"'{actor}' lacks a privileged role"))

        if candidates:
            decision, rule, reason = max(candidates, key=lambda c: _SEVERITY[c[0]])
            reasons = tuple(r for d, _, r in candidates if d is decision)
        else:
            decision, rule, reasons = Decision.ALLOW, "okf.allow", (
                f"{concept.id} is {concept.status}, {concept.trust_tier.value}, fresh at "
                f"{now_dt.date().isoformat()}",)

        evidence = self._evidence(concept, now_dt, query, has_receipt, privileged)
        audit_hash = None
        if self.audit is not None:
            entry = self.audit.append("okf.check", actor, {
                "concept_id": concept.id,
                "concept_type": concept.type,
                "decision": decision.value,
                "rule": rule,
                "intent": intent.value,
                "roles": sorted(roles_set),
                "trust": concept.trust_tier.value,
                "status": concept.status,
                "stale": concept.is_stale(now_dt),
                "bundle_fingerprint": self.fingerprint,
                "sources": len(concept.sources),
                "has_receipt": has_receipt,
            })
            audit_hash = entry["hash"]

        return Verdict(concept_id=concept.id, decision=decision, rule=rule,
                       reasons=reasons, evidence=evidence, audit_hash=audit_hash)

    # --- internals -------------------------------------------------------

    def _evidence(self, concept: Concept, now: datetime, query: Optional[str],
                  has_receipt: bool, privileged: bool) -> dict[str, Any]:
        age = concept.age_seconds(now)
        score = decay_score(age, self.half_life_seconds) if age is not None else None
        return {
            "type": concept.type,
            "title": concept.title or concept.id,
            "status": concept.status,
            "trust": concept.trust_tier.value,
            "verified_by": [str(v.get("by")) for v in concept.verified],
            "generated_at": concept.generated_at.isoformat() if concept.generated_at else None,
            "stale_after": concept.stale_after.isoformat() if concept.stale_after else None,
            "age_days": round(age / 86400, 1) if age is not None else None,
            "freshness_score": round(score, 4) if score is not None else None,
            "sources": [{"id": s.get("id"), "author": s.get("author"), "resource": s.get("resource")}
                        for s in concept.sources],
            "negative_definitions": concept.negative_terms(),
            "has_receipt": has_receipt,
            "privileged": privileged,
            "query": query,
            "bundle_fingerprint": self.fingerprint,
        }

    def evidence_pack(self, verdicts: list[Verdict]) -> dict[str, Any]:
        """A JSON-serialisable pack: every decision, the chain status, the fingerprint."""
        chain = self.audit.verify_chain().to_dict() if self.audit is not None else None
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "bundle_fingerprint": self.fingerprint,
            "concepts": len(self.bundle),
            "types": self.bundle.types(),
            "audit_chain": chain,
            "decisions": [v.to_dict() for v in verdicts],
            "summary": {
                d.value: sum(1 for v in verdicts if v.decision is d) for d in Decision
            },
        }
