"""Minimal semantic-model interchange layer (OSI-style).

This is a deliberately small subset modelled on the open semantic-model interchange idea (Apache Ossie / OSI)
(datasets, fields, metrics, relationships). It is NOT a complete implementation of any
external spec; map additional properties through ``extra``.

Capabilities
------------
* ``fingerprint``  -- canonical SHA-256 of a model, stable across key order / list order (idempotent GitOps)
* ``validate_joins`` -- relationships must reference existing datasets/fields with compatible types
* ``check_answerable`` -- can a question needing given metrics / dimensions be answered, and which
  certified metrics back it? Abstains (answerable=False) with reasons otherwise.
"""
from __future__ import annotations

import hashlib
import json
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


def validate_joins(model: SemanticModel) -> list[str]:
    """Return a list of problems (empty = all joins valid)."""
    problems: list[str] = []
    for r in model.relationships:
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


def check_answerable(model: SemanticModel, metrics: list[str], dimensions: Optional[list[str]] = None,
                     require_certified: bool = True) -> dict[str, Any]:
    """Decide whether a question is answerable from the model; abstain with reasons otherwise.

    ``dimensions`` are ``dataset.field`` strings. A dimension must live on the metric's dataset or
    be reachable through a (valid) relationship from it.
    """
    reasons: list[str] = []
    used: list[str] = []
    join_issues = validate_joins(model)
    for mname in metrics:
        m = next((x for x in model.metrics if x.name == mname), None)
        if m is None:
            reasons.append(f"metric '{mname}' is not defined")
            continue
        if require_certified and not m.certified:
            reasons.append(f"metric '{mname}' is not steward-certified")
            continue
        used.append(mname)
        reachable = {m.dataset}
        reachable |= {r.to_dataset for r in model.relationships if r.from_dataset == m.dataset}
        reachable |= {r.from_dataset for r in model.relationships if r.to_dataset == m.dataset}
        for dim in dimensions or []:
            ds_name, _, f_name = dim.partition(".")
            ds = model.dataset(ds_name)
            if ds is None or not any(f.name == f_name for f in ds.fields):
                reasons.append(f"dimension '{dim}' does not exist")
            elif ds_name not in reachable:
                reasons.append(f"dimension '{dim}' is not joinable to metric '{mname}'")
    if join_issues and used:
        reasons.extend(f"join problem: {p}" for p in join_issues)
    return {"answerable": not reasons and bool(used), "reasons": sorted(set(reasons)), "metrics_used": used}
