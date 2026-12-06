"""OKF bundle loader: markdown + YAML frontmatter -> Concept objects.

Implements the parts of OKF v0.2 that a consumer must get right:

* ``type`` is the only required key; a concept carrying just ``type`` is conformant.
* ``index.md`` and ``log.md`` are reserved filenames, never concepts.
* unknown keys are preserved (``Concept.extra``) so a round-trip does not destroy
  producer extensions -- the spec requires consumers not to reject them.
* ``verified`` may be a single mapping or a list of them; both normalise to a list.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Optional

import yaml

RESERVED = frozenset({"index.md", "log.md"})
_FRONTMATTER = re.compile(r"\A---\s*\n(.*?)\n---\s*\n?(.*)\Z", re.S)


class TrustTier(str, Enum):
    """Derived from ``verified`` (OKF spec section 5.3)."""

    UNVERIFIED = "unverified"
    MACHINE_CONFIRMED = "machine-confirmed"
    HUMAN_REVIEWED = "human-reviewed"


def _parse_dt(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value).strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


@dataclass
class Concept:
    """One OKF concept document."""

    id: str  # bundle-relative path without the .md suffix
    path: Path
    type: str
    title: str = ""
    description: str = ""
    resource: Optional[str] = None
    tags: list[str] = field(default_factory=list)
    sources: list[dict[str, Any]] = field(default_factory=list)
    generated: dict[str, Any] = field(default_factory=dict)
    verified: list[dict[str, Any]] = field(default_factory=list)
    status: str = "stable"  # draft | stable | deprecated
    stale_after: Optional[datetime] = None
    not_terms: list[dict[str, str]] = field(default_factory=list)
    body: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    # --- derived ---------------------------------------------------------

    @property
    def trust_tier(self) -> TrustTier:
        if not self.verified:
            return TrustTier.UNVERIFIED
        if any(str(v.get("by", "")).startswith("human:") for v in self.verified):
            return TrustTier.HUMAN_REVIEWED
        return TrustTier.MACHINE_CONFIRMED

    @property
    def generated_at(self) -> Optional[datetime]:
        return _parse_dt(self.generated.get("at")) if self.generated else None

    @property
    def is_deprecated(self) -> bool:
        return self.status == "deprecated"

    @property
    def is_attested_computation(self) -> bool:
        return self.type.strip().lower() == "attested computation"

    def is_stale(self, now: Optional[datetime] = None) -> bool:
        if self.stale_after is None:
            return False
        return (now or datetime.now(timezone.utc)) >= self.stale_after

    def age_seconds(self, now: Optional[datetime] = None) -> Optional[float]:
        at = self.generated_at
        if at is None:
            return None
        return max(((now or datetime.now(timezone.utc)) - at).total_seconds(), 0.0)

    def negative_terms(self) -> list[str]:
        """The ``not:`` terms: definitions this concept explicitly forbids."""
        return [str(t.get("term", "")).strip().lower() for t in self.not_terms if t.get("term")]

    def to_summary(self, now: Optional[datetime] = None) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "title": self.title or self.id,
            "status": self.status,
            "trust": self.trust_tier.value,
            "stale": self.is_stale(now),
            "stale_after": self.stale_after.isoformat() if self.stale_after else None,
            "sources": len(self.sources),
        }

    def canonical(self) -> dict[str, Any]:
        """Order-independent representation, for fingerprinting."""
        return {
            "id": self.id,
            "type": self.type,
            "title": self.title,
            "description": self.description,
            "resource": self.resource,
            "tags": sorted(self.tags),
            "sources": sorted(({"id": s.get("id"), "resource": s.get("resource")} for s in self.sources),
                              key=lambda s: str(s.get("id") or s.get("resource"))),
            "verified": sorted(({"by": v.get("by"), "at": str(v.get("at"))} for v in self.verified),
                               key=lambda v: str(v.get("by"))),
            "status": self.status,
            "stale_after": self.stale_after.isoformat() if self.stale_after else None,
            "not": sorted(self.not_terms, key=lambda t: str(t.get("term"))),
            "body_sha256": hashlib.sha256(self.body.encode("utf-8")).hexdigest(),
        }


@dataclass
class Bundle:
    """A directory of OKF concept documents."""

    root: Path
    concepts: dict[str, Concept] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.concepts)

    def __iter__(self):
        return iter(self.concepts.values())

    def get(self, concept_id: str) -> Concept:
        key = concept_id.strip().strip("/").removesuffix(".md")
        if key not in self.concepts:
            raise KeyError(f"no concept '{key}' in bundle {self.root}")
        return self.concepts[key]

    def by_type(self, type_name: str) -> list[Concept]:
        want = type_name.strip().lower()
        return [c for c in self.concepts.values() if c.type.strip().lower() == want]

    def types(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for c in self.concepts.values():
            counts[c.type] = counts.get(c.type, 0) + 1
        return dict(sorted(counts.items()))

    def fingerprint(self) -> str:
        """Canonical SHA-256 over the whole bundle: same knowledge, same hash.

        Independent of file order and of key order, so it is safe to gate a GitOps
        apply on it (mirrors ``sovereign_osi_adapter.fingerprint``).
        """
        payload = [self.concepts[k].canonical() for k in sorted(self.concepts)]
        blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def parse_concept(path: Path, root: Path) -> Concept:
    text = path.read_text(encoding="utf-8")
    m = _FRONTMATTER.match(text)
    if not m:
        raise ValueError(f"{path}: missing YAML frontmatter")
    meta = yaml.safe_load(m.group(1)) or {}
    body = m.group(2) or ""
    if not isinstance(meta, dict):
        raise ValueError(f"{path}: frontmatter is not a mapping")
    if not meta.get("type"):
        raise ValueError(f"{path}: frontmatter has no 'type' (required by OKF)")

    known = {"type", "title", "description", "resource", "tags", "sources", "generated",
             "verified", "status", "stale_after", "not"}
    concept_id = path.relative_to(root).as_posix().removesuffix(".md")

    return Concept(
        id=concept_id,
        path=path,
        type=str(meta["type"]),
        title=str(meta.get("title") or ""),
        description=str(meta.get("description") or ""),
        resource=meta.get("resource"),
        tags=[str(t) for t in _as_list(meta.get("tags"))],
        sources=[s for s in _as_list(meta.get("sources")) if isinstance(s, dict)],
        generated=meta.get("generated") or {},
        verified=[v for v in _as_list(meta.get("verified")) if isinstance(v, dict)],
        status=str(meta.get("status") or "stable").strip().lower(),
        stale_after=_parse_dt(meta.get("stale_after")),
        not_terms=[n for n in _as_list(meta.get("not")) if isinstance(n, dict)],
        body=body,
        extra={k: v for k, v in meta.items() if k not in known},
    )


def load_bundle(root: str | Path) -> Bundle:
    """Load every concept under ``root``, skipping reserved filenames."""
    base = Path(root)
    if not base.is_dir():
        raise NotADirectoryError(f"bundle root is not a directory: {base}")
    bundle = Bundle(root=base)
    for path in sorted(base.rglob("*.md")):
        if path.name in RESERVED:
            continue
        if any(part.startswith(".") for part in path.relative_to(base).parts):
            continue
        try:
            concept = parse_concept(path, base)
        except ValueError as exc:
            bundle.skipped.append(f"{path.relative_to(base)}: {exc}")
            continue
        bundle.concepts[concept.id] = concept
    return bundle


def dump_concept(concept: Concept) -> str:
    """Round-trip a concept back to markdown, preserving unknown keys."""
    meta: dict[str, Any] = {
        "type": concept.type,
        "title": concept.title,
        "description": concept.description,
        "resource": concept.resource,
        "tags": concept.tags,
        "generated": concept.generated,
        "verified": concept.verified,
        "status": concept.status,
        "stale_after": concept.stale_after.isoformat() if concept.stale_after else None,
        "not": concept.not_terms,
        "sources": concept.sources,
        **concept.extra,
    }
    meta = {k: v for k, v in meta.items() if v not in (None, "", [], {})}
    front = yaml.safe_dump(meta, sort_keys=False, allow_unicode=True).strip()
    return f"---\n{front}\n---\n\n{concept.body.lstrip()}"
