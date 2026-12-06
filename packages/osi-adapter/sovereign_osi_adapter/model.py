"""Minimal semantic-model interchange layer (OSI-style).

This is a deliberately small subset modelled on the open semantic-model interchange idea (Apache Ossie / OSI)
(datasets, fields, metrics, relationships). It is NOT a complete implementation of any
external spec; map additional properties through ``extra``.

Capabilities
------------
* ``fingerprint``  -- canonical SHA-256 of a model, stable across key order / list order (idempotent GitOps)
* ``validate_joins`` -- report of relationships that reference missing datasets/fields or mismatched types
* ``require_valid_joins`` -- the same check as a gate, raising ``JoinValidationError``
* ``join_path`` -- shortest valid multi-hop join path between two datasets (BFS, cycle-safe)
* ``check_answerable`` -- can a question needing given metrics / dimensions be answered, and which
  certified metrics back it? Abstains (answerable=False) with reasons otherwise.
"""
from __future__ import annotations

import hashlib
import json
from collections import deque
from typing import Any, Optional

from pydantic import BaseModel, Field


class FieldDef(BaseModel):
    name: str
    type: str = "string"
    description: str = ""
    tags: list[str] = Field(default_factory=list)


class Dataset(BaseModel):
    name: str
    source: str = ""
    primary_key: list[str] = Field(default_factory=list)
    fields: list[FieldDef] = Field(default_factory=list)


class Metric(BaseModel):
    name: str
    expression: str
    dataset: str
    certified: bool = False
    certified_by: Optional[str] = None
    description: str = ""


class Relationship(BaseModel):
    name: str
    from_dataset: str
    from_field: str
    to_dataset: str
    to_field: str


class SemanticModel(BaseModel):
    name: str
    version: str = "0.1.0"
    datasets: list[Dataset] = Field(default_factory=list)
    metrics: list[Metric] = Field(default_factory=list)
    relationships: list[Relationship] = Field(default_factory=list)
    extra: dict[str, Any] = Field(default_factory=dict)

    def dataset(self, name: str) -> Optional[Dataset]:
        return next((d for d in self.datasets if d.name == name), None)


def load_model(data: dict[str, Any]) -> SemanticModel:
    return SemanticModel.model_validate(data)


def load_model_file(path: str) -> SemanticModel:
    """Load JSON (always) or YAML (if PyYAML is installed)."""
    text = open(path, encoding="utf-8").read()
    if path.endswith((".yaml", ".yml")):
        import yaml  # optional dependency

        return load_model(yaml.safe_load(text))
    return load_model(json.loads(text))


def _canonical(model: SemanticModel) -> dict:
    d = model.model_dump(mode="json")
    d["datasets"] = sorted(
        ({**ds, "fields": sorted(ds["fields"], key=lambda f: f["name"]), "primary_key": sorted(ds["primary_key"])}
         for ds in d["datasets"]), key=lambda x: x["name"])
    d["metrics"] = sorted(d["metrics"], key=lambda m: m["name"])
    d["relationships"] = sorted(d["relationships"], key=lambda r: r["name"])
    return d


def fingerprint(model: SemanticModel) -> str:
    """Canonical SHA-256: same logical model => same fingerprint, regardless of ordering."""
    blob = json.dumps(_canonical(model), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode()).hexdigest()


class JoinValidationError(ValueError):
    """Raised by :func:`require_valid_joins` when the model contains invalid relationships."""

    def __init__(self, problems: list[str]):
        self.problems = list(problems)
        super().__init__("invalid joins: " + "; ".join(self.problems))


def relationship_problems(model: SemanticModel, r: Relationship) -> list[str]:
    """Problems with a single relationship (empty = valid)."""
    problems: list[str] = []
    ends = []
    for side, ds_name, f_name in (("from", r.from_dataset, r.from_field), ("to", r.to_dataset, r.to_field)):
        ds = model.dataset(ds_name)
        if ds is None:
            problems.append(f"{r.name}: {side} dataset '{ds_name}' not found")
            continue
        f = next((x for x in ds.fields if x.name == f_name), None)
        if f is None:
            problems.append(f"{r.name}: field '{ds_name}.{f_name}' not found")
            continue
        ends.append(f)
    if len(ends) == 2 and ends[0].type != ends[1].type:
        problems.append(f"{r.name}: type mismatch {ends[0].type} vs {ends[1].type}")
    return problems


def validate_joins(model: SemanticModel) -> list[str]:
    """Return every join problem in the model (empty = all joins valid). Pure report, never raises."""
    problems: list[str] = []
    for r in model.relationships:
        problems.extend(relationship_problems(model, r))
    return problems


def require_valid_joins(model: SemanticModel) -> None:
    """Model-wide gate (e.g. for CI / GitOps): raise :class:`JoinValidationError` if any join is invalid."""
    problems = validate_joins(model)
    if problems:
        raise JoinValidationError(problems)


def join_path(model: SemanticModel, start: str, goal: str, *,
              only_valid: bool = True) -> Optional[list[Relationship]]:
    """Shortest relationship path between two datasets (BFS, cycle-safe, joins usable in both directions).

    Deterministic: neighbours are expanded in relationship-name order, so the same model always yields
    the same path regardless of declaration order. Returns ``[]`` when ``start == goal`` and ``None``
    when unreachable. With ``only_valid`` (default) invalid relationships are not traversed.
    """
    if start == goal:
        return []
    adj: dict[str, list[tuple[str, str, Relationship]]] = {}
    for r in model.relationships:
        if only_valid and relationship_problems(model, r):
            continue
        adj.setdefault(r.from_dataset, []).append((r.name, r.to_dataset, r))
        adj.setdefault(r.to_dataset, []).append((r.name, r.from_dataset, r))
    for v in adj.values():
        v.sort(key=lambda t: (t[0], t[1]))
    prev: dict[str, tuple[str, Relationship]] = {}
    seen = {start}
    q = deque([start])
    while q:
        node = q.popleft()
        for _, nxt, rel in adj.get(node, []):
            if nxt in seen:
                continue
            seen.add(nxt)
            prev[nxt] = (node, rel)
            if nxt == goal:
                path: list[Relationship] = []
                cur = goal
                while cur != start:
                    cur, rel_ = prev[cur]
                    path.append(rel_)
                return list(reversed(path))
            q.append(nxt)
    return None


def check_answerable(model: SemanticModel, metrics: list[str], dimensions: Optional[list[str]] = None,
                     require_certified: bool = True, strict_joins: bool = False) -> dict[str, Any]:
    """Decide whether a question is answerable from the model; abstain with reasons otherwise.

    ``dimensions`` are ``dataset.field`` strings. A dimension must live on the metric's dataset or be
    reachable from it through a chain of *valid* relationships of any length (multi-hop, cycle-safe,
    traversable in both directions). Join validation is scoped to the path actually used: a broken
    relationship elsewhere in the model does not make an unrelated question unanswerable. When a
    dimension is only reachable through a broken join, the reason names the broken join(s) on that path.

    ``strict_joins=True`` additionally applies the model-wide gate and raises
    :class:`JoinValidationError` if any relationship in the model is invalid.

    The result includes ``join_paths``: for each ``metric`` -> ``dimension``, the relationship names used.
    """
    if strict_joins:
        require_valid_joins(model)
    reasons: list[str] = []
    used: list[str] = []
    paths: dict[str, dict[str, list[str]]] = {}
    for mname in metrics:
        m = next((x for x in model.metrics if x.name == mname), None)
        if m is None:
            reasons.append(f"metric '{mname}' is not defined")
            continue
        if require_certified and not m.certified:
            reasons.append(f"metric '{mname}' is not steward-certified")
            continue
        if model.dataset(m.dataset) is None:
            reasons.append(f"metric '{mname}' refers to unknown dataset '{m.dataset}'")
            continue
        used.append(mname)
        for dim in dimensions or []:
            ds_name, _, f_name = dim.partition(".")
            ds = model.dataset(ds_name)
            if ds is None or not any(f.name == f_name for f in ds.fields):
                reasons.append(f"dimension '{dim}' does not exist")
                continue
            path = join_path(model, m.dataset, ds_name)
            if path is not None:
                paths.setdefault(mname, {})[dim] = [r.name for r in path]
                continue
            broken = join_path(model, m.dataset, ds_name, only_valid=False)
            if broken is None:
                reasons.append(f"dimension '{dim}' is not joinable to metric '{mname}'")
            else:
                for r in broken:
                    reasons.extend(f"join problem on path to '{dim}': {p}" for p in relationship_problems(model, r))
    return {"answerable": not reasons and bool(used), "reasons": sorted(set(reasons)), "metrics_used": used,
            "join_paths": paths}
