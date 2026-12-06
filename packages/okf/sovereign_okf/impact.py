"""Impact analysis for an ontology change: what breaks when a concept changes.

An ontology change is a breaking change for everything downstream -- metrics,
agents, policies -- and a Git PR review does not show that. This module produces
the report that should sit on every ontology PR:

    old bundle ──┐
                 ├──> diff ──> breaking? ──> who depends on it?
    new bundle ──┘

"Dependency" is any inbound edge we can see: a markdown link from another
concept, a ``sources`` entry pointing at the concept's file, or an
``Attested Computation`` referenced by a metric's body. The report is deliberately
conservative: an unknown dependent is reported as affected, never assumed safe.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from .compile import _links
from .loader import Bundle, Concept


class ChangeKind(str, Enum):
    ADDED = "added"
    REMOVED = "removed"
    MODIFIED = "modified"


class Severity(str, Enum):
    BREAKING = "breaking"
    WARNING = "warning"
    INFO = "info"


@dataclass
class FieldChange:
    name: str
    old: Any
    new: Any
    severity: Severity
    why: str


@dataclass
class ConceptChange:
    concept_id: str
    kind: ChangeKind
    fields: list[FieldChange] = field(default_factory=list)
    dependents: list[str] = field(default_factory=list)

    @property
    def severity(self) -> Severity:
        if self.kind is ChangeKind.REMOVED:
            return Severity.BREAKING
        if any(f.severity is Severity.BREAKING for f in self.fields):
            return Severity.BREAKING
        if any(f.severity is Severity.WARNING for f in self.fields):
            return Severity.WARNING
        return Severity.INFO


@dataclass
class ImpactReport:
    changes: list[ConceptChange]
    fingerprint_old: str
    fingerprint_new: str
    generated_at: datetime

    @property
    def breaking(self) -> list[ConceptChange]:
        return [c for c in self.changes if c.severity is Severity.BREAKING]

    @property
    def warnings(self) -> list[ConceptChange]:
        return [c for c in self.changes if c.severity is Severity.WARNING]

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at.isoformat(),
            "fingerprint": {"old": self.fingerprint_old, "new": self.fingerprint_new},
            "summary": {
                "changes": len(self.changes),
                "breaking": len(self.breaking),
                "warnings": len(self.warnings),
            },
            "changes": [
                {
                    "concept_id": c.concept_id,
                    "kind": c.kind.value,
                    "severity": c.severity.value,
                    "dependents": c.dependents,
                    "fields": [
                        {"field": f.name, "old": f.old, "new": f.new,
                         "severity": f.severity.value, "why": f.why}
                        for f in c.fields
                    ],
                }
                for c in self.changes
            ],
        }

    def to_markdown(self) -> str:
        lines = ["## Ontology impact report", ""]
        old, new = self.fingerprint_old[:12], self.fingerprint_new[:12]
        lines.append(f"`{old}` → `{new}` · {len(self.changes)} concept(s) changed · "
                     f"**{len(self.breaking)} breaking** · {len(self.warnings)} warning(s)")
        lines.append("")
        if not self.changes:
            lines.append("No concept changed. The generated Turtle artefact is identical.")
            return "\n".join(lines) + "\n"
        for change in self.changes:
            marker = {Severity.BREAKING: "🛑", Severity.WARNING: "⚠️", Severity.INFO: "ℹ️"}[change.severity]
            lines.append(f"### {marker} `{change.concept_id}` — {change.kind.value}")
            if change.dependents:
                shown = ", ".join(f"`{d}`" for d in change.dependents[:12])
                more = f" and {len(change.dependents) - 12} more" if len(change.dependents) > 12 else ""
                lines.append(f"Affects {len(change.dependents)} dependent concept(s): {shown}{more}.")
            for f in change.fields:
                lines.append(f"- `{f.name}`: `{f.old}` → `{f.new}` — {f.why}")
            lines.append("")
        if self.breaking:
            lines.append("**Migration required** for the breaking changes above before this is merged.")
        return "\n".join(lines) + "\n"


# --- dependency graph ------------------------------------------------------


def dependents_of(bundle: Bundle) -> dict[str, set[str]]:
    """Map concept id -> the concepts that point at it (links, sources, references)."""
    ids = set(bundle.concepts)
    by_basename = {cid.rsplit("/", 1)[-1]: cid for cid in ids}
    deps: dict[str, set[str]] = {cid: set() for cid in ids}

    for concept in bundle.concepts.values():
        for target in _links(concept):
            if target in ids:
                deps[target].add(concept.id)
            elif target.rsplit("/", 1)[-1] in by_basename:
                deps[by_basename[target.rsplit("/", 1)[-1]]].add(concept.id)
        for source in concept.sources:
            ref = str(source.get("resource") or "")
            for cid in ids:
                if cid != concept.id and (ref == cid or ref == f"{cid}.md" or ref.endswith(f"/{cid}.md")):
                    deps[cid].add(concept.id)
    return deps


# --- diff -----------------------------------------------------------------


def _compare(old: Concept, new: Concept) -> list[FieldChange]:
    fields: list[FieldChange] = []

    if old.type != new.type:
        fields.append(FieldChange("type", old.type, new.type, Severity.BREAKING,
                                  "consumers route on type; a change moves the concept to a different class"))
    if old.status != new.status:
        severity = Severity.BREAKING if new.status == "deprecated" else Severity.WARNING
        fields.append(FieldChange("status", old.status, new.status, severity,
                                  "deprecation removes the concept from current use"))
    if old.trust_tier != new.trust_tier:
        order = {"unverified": 0, "machine-confirmed": 1, "human-reviewed": 2}
        downgrade = order[new.trust_tier.value] < order[old.trust_tier.value]
        fields.append(FieldChange(
            "trust", old.trust_tier.value, new.trust_tier.value,
            Severity.BREAKING if downgrade else Severity.INFO,
            "a trust downgrade means knowledge that was served now needs a steward again"
            if downgrade else "a trust upgrade; nothing that served before stops working"))
    if old.tags != new.tags:
        removed = sorted(set(old.tags) - set(new.tags))
        severity = Severity.BREAKING if removed else Severity.WARNING
        fields.append(FieldChange("tags", sorted(old.tags), sorted(new.tags), severity,
                                  f"classification drives policy; removed: {removed or 'none'}"))
    if old.stale_after != new.stale_after:
        severity = Severity.WARNING
        if old.stale_after and new.stale_after and new.stale_after < old.stale_after:
            severity = Severity.BREAKING
        fields.append(FieldChange("stale_after",
                                  old.stale_after.isoformat() if old.stale_after else None,
                                  new.stale_after.isoformat() if new.stale_after else None,
                                  severity, "an earlier expiry retires the concept sooner"))
    if old.negative_terms() != new.negative_terms():
        fields.append(FieldChange("not", old.negative_terms(), new.negative_terms(), Severity.WARNING,
                                  "negative definitions gate requests; agents may start or stop being refused"))
    if old.title != new.title or old.description != new.description:
        fields.append(FieldChange("title/description", old.title, new.title, Severity.INFO,
                                  "presentation only"))
    if old.body != new.body:
        fields.append(FieldChange("body", "changed", "changed", Severity.INFO,
                                  "content changed; re-verify if the definition moved"))
    if not fields and old.canonical() != new.canonical():
        fields.append(FieldChange("metadata", "changed", "changed", Severity.INFO,
                                  "provenance or sources changed"))
    return fields


def diff_bundles(old: Bundle, new: Bundle, now: Optional[datetime] = None) -> ImpactReport:
    """Compare two bundles and report what changed and who is affected."""
    deps = dependents_of(new)
    changes: list[ConceptChange] = []

    for concept_id in sorted(set(old.concepts) | set(new.concepts)):
        before, after = old.concepts.get(concept_id), new.concepts.get(concept_id)
        if before is None and after is not None:
            changes.append(ConceptChange(concept_id, ChangeKind.ADDED, dependents=sorted(deps.get(concept_id, ()))))
        elif before is not None and after is None:
            changes.append(ConceptChange(concept_id, ChangeKind.REMOVED,
                                         dependents=sorted(dependents_of(old).get(concept_id, ()))))
        elif before is not None and after is not None:
            fields = _compare(before, after)
            if fields:
                changes.append(ConceptChange(concept_id, ChangeKind.MODIFIED, fields,
                                             sorted(deps.get(concept_id, ()))))

    return ImpactReport(changes=changes, fingerprint_old=old.fingerprint(),
                        fingerprint_new=new.fingerprint(),
                        generated_at=now or datetime.now(timezone.utc))


def affected_closure(report: ImpactReport, deps: dict[str, set[str]]) -> set[str]:
    """Transitive set of concepts touched by the change (for a preview scope)."""
    frontier = {c.concept_id for c in report.changes}
    seen: set[str] = set()
    while frontier:
        current = frontier.pop()
        if current in seen:
            continue
        seen.add(current)
        frontier |= deps.get(current, set()) - seen
    return seen
