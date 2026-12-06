"""Compile an OKF bundle to Turtle: the generated artefact, not the source of truth.

The bundle in git stays authoritative; this module produces the RDF that a triple
store ingests and a reasoner works over. Two properties matter:

* **Deterministic.** The same bundle always compiles to byte-identical Turtle, so
  a CI job can diff the artefact and fail a PR that forgot to regenerate it.
* **Lossless where it counts.** Every field an enforcement decision depends on
  (status, trust tier, stale_after, negative definitions, sources) survives the
  trip into RDF, so the governance layer can be queried in SPARQL rather than
  only in Python.

No RDF library is required: Turtle is emitted directly, which keeps the
dependency surface at zero and the output readable in a diff.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import quote

from .loader import Bundle, Concept

PREFIXES = {
    "sg": "urn:sg:vocab:",
    "rdfs": "http://www.w3.org/2000/01/rdf-schema#",
    "dcterms": "http://purl.org/dc/terms/",
    "skos": "http://www.w3.org/2004/02/skos/core#",
    "xsd": "http://www.w3.org/2001/XMLSchema#",
}

_LINK = re.compile(r"\[[^\]]*\]\(([^)#?]+\.md)(?:#[^)]*)?\)")


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", text).strip("_") or "Concept"


def _pascal(text: str) -> str:
    return "".join(part[:1].upper() + part[1:] for part in _slug(text).split("_") if part)


def concept_iri(bundle_name: str, concept_id: str) -> str:
    """Stable IRI for a concept: ``urn:sg:<bundle>:<path with ':' separators>``."""
    path = ":".join(quote(part, safe="") for part in concept_id.split("/"))
    return f"urn:sg:{quote(bundle_name, safe='')}:{path}"


def _literal(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "")
    return f'"{escaped}"'


def _date(value: datetime) -> str:
    return f'"{value.astimezone(timezone.utc).isoformat()}"^^xsd:dateTime'


def _links(concept: Concept) -> list[str]:
    """Markdown links to other concepts in the same bundle, as concept ids."""
    base = concept.id.rsplit("/", 1)[0] if "/" in concept.id else ""
    out: list[str] = []
    for target in _LINK.findall(concept.body):
        if target.startswith(("http://", "https://")):
            continue
        # OKF concept ids are bundle-relative; a leading '/' means the bundle root.
        if target.startswith("/"):
            parts = target.lstrip("/").split("/")
        else:
            parts = (base.split("/") if base else []) + target.split("/")
        resolved: list[str] = []
        for part in parts:
            if part in ("", "."):
                continue
            if part == "..":
                if resolved:
                    resolved.pop()
            else:
                resolved.append(part)
        out.append("/".join(resolved).removesuffix(".md"))
    return sorted(set(out))


def concept_triples(concept: Concept, bundle_name: str, now: Optional[datetime] = None) -> list[str]:
    iri = f"<{concept_iri(bundle_name, concept.id)}>"
    cls = f"sg:{_pascal(concept.type)}"
    lines = [
        f"{iri} a {cls}, sg:Concept ;",
        f"    sg:conceptId {_literal(concept.id)} ;",
        f"    sg:conceptType {_literal(concept.type)} ;",
        f"    sg:status {_literal(concept.status)} ;",
        f"    sg:trustTier {_literal(concept.trust_tier.value)} ;",
    ]
    if concept.title:
        lines.append(f"    rdfs:label {_literal(concept.title)} ;")
    if concept.description:
        lines.append(f"    dcterms:description {_literal(concept.description)} ;")
    if concept.resource:
        lines.append(f"    dcterms:source <{concept.resource}> ;")
    if concept.generated_at:
        lines.append(f"    sg:generatedAt {_date(concept.generated_at)} ;")
    if concept.stale_after:
        lines.append(f"    sg:staleAfter {_date(concept.stale_after)} ;")
    for tag in sorted(set(concept.tags)):
        lines.append(f"    sg:tag {_literal(tag)} ;")
    for verified in concept.verified:
        lines.append(f"    sg:verifiedBy {_literal(str(verified.get('by')))} ;")
    for source in concept.sources:
        ref = source.get("resource")
        if ref:
            lines.append(f"    sg:source <{ref}> ;" if str(ref).startswith("http")
                         else f"    sg:source {_literal(str(ref))} ;")
    for term in concept.not_terms:
        lines.append("    sg:negativeDefinition [")
        lines.append(f"        sg:term {_literal(str(term.get('term', '')))} ;")
        if term.get("why"):
            lines.append(f"        sg:why {_literal(str(term.get('why')))} ;")
        if term.get("instead"):
            lines.append(f"        sg:instead {_literal(str(term.get('instead')))} ;")
        lines.append("    ] ;")
    for target in _links(concept):
        lines.append(f"    sg:relatesTo <{concept_iri(bundle_name, target)}> ;")
    lines.append(f"    sg:bodySha256 {_literal(hashlib.sha256(concept.body.encode()).hexdigest())} .")
    return lines


def compile_bundle(bundle: Bundle, bundle_name: Optional[str] = None,
                   now: Optional[datetime] = None) -> str:
    """Render the whole bundle as Turtle. Deterministic for a given bundle."""
    name = bundle_name or bundle.root.name
    header = [
        "# Generated from an OKF v0.2 bundle by sovereign-okf. Do not edit by hand.",
        f"# bundle      : {name}",
        f"# concepts    : {len(bundle)}",
        f"# fingerprint : {bundle.fingerprint()}",
        "",
    ]
    prefixes = [f"@prefix {prefix}: <{uri}> ." for prefix, uri in PREFIXES.items()]
    body: list[str] = [
        f"<urn:sg:{quote(name, safe='')}:bundle> a sg:Bundle ;",
        f"    sg:bundleName {_literal(name)} ;",
        f"    sg:fingerprint {_literal(bundle.fingerprint())} ;",
        f"    sg:conceptCount {len(bundle)} .",
        "",
    ]
    for concept_id in sorted(bundle.concepts):
        body.extend(concept_triples(bundle.concepts[concept_id], name, now))
        body.append("")
    return "\n".join(header + prefixes + [""] + body).rstrip() + "\n"
