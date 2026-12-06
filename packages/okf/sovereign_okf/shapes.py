"""SHACL shapes for the OKF vocabulary, and a validator.

The compiler emits whatever the bundle says. These shapes are the gate that says
whether what it emitted is *well formed*: a concept must carry a status, a trust
tier and a type; a trust tier must be one of the three the spec defines; a
timestamp must be a timestamp; an actor must follow the ``human:`` /
``process:`` / ``<producer>/<version>`` convention.

Run them in CI before the artefact is published, not after a consumer trips over
it. ``pyshacl`` is an optional dependency: the rest of the package works without
it, and :func:`validate` says so rather than crashing.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

SHAPES_TTL = """\
@prefix sh:   <http://www.w3.org/ns/shacl#> .
@prefix sg:   <urn:sg:vocab:> .
@prefix xsd:  <http://www.w3.org/2001/XMLSchema#> .

sg:ConceptShape a sh:NodeShape ;
    sh:targetClass sg:Concept ;
    sh:property [
        sh:path sg:conceptId ; sh:minCount 1 ; sh:maxCount 1 ;
        sh:message "a concept must have exactly one sg:conceptId" ;
    ] ;
    sh:property [
        sh:path sg:conceptType ; sh:minCount 1 ; sh:maxCount 1 ;
        sh:message "a concept must have exactly one sg:conceptType" ;
    ] ;
    sh:property [
        sh:path sg:status ; sh:minCount 1 ; sh:maxCount 1 ;
        sh:in ( "draft" "stable" "deprecated" ) ;
        sh:message "status must be draft, stable or deprecated" ;
    ] ;
    sh:property [
        sh:path sg:trustTier ; sh:minCount 1 ; sh:maxCount 1 ;
        sh:in ( "unverified" "machine-confirmed" "human-reviewed" ) ;
        sh:message "trustTier must be unverified, machine-confirmed or human-reviewed" ;
    ] ;
    sh:property [
        sh:path sg:staleAfter ; sh:maxCount 1 ; sh:datatype xsd:dateTime ;
        sh:message "staleAfter must be a single xsd:dateTime" ;
    ] ;
    sh:property [
        sh:path sg:generatedAt ; sh:maxCount 1 ; sh:datatype xsd:dateTime ;
        sh:message "generatedAt must be a single xsd:dateTime" ;
    ] ;
    sh:property [
        sh:path sg:verifiedBy ;
        sh:pattern "^(human:.+|process:.+|[A-Za-z0-9_-]+/[A-Za-z0-9._-]+)$" ;
        sh:message "verifiedBy must be human:<id>, process:<id> or <producer>/<version>" ;
    ] .

sg:NegativeDefinitionShape a sh:NodeShape ;
    sh:targetObjectsOf sg:negativeDefinition ;
    sh:property [
        sh:path sg:term ; sh:minCount 1 ; sh:maxCount 1 ;
        sh:message "a negative definition must name the term it forbids" ;
    ] .

sg:BundleShape a sh:NodeShape ;
    sh:targetClass sg:Bundle ;
    sh:property [
        sh:path sg:fingerprint ; sh:minCount 1 ; sh:maxCount 1 ;
        sh:pattern "^[0-9a-f]{64}$" ;
        sh:message "the bundle node must carry exactly one sha256 fingerprint" ;
    ] .
"""


@dataclass(frozen=True)
class ValidationResult:
    conforms: bool
    report_text: str
    violations: int

    def to_dict(self) -> dict:
        return {"conforms": self.conforms, "violations": self.violations, "report": self.report_text}


def validate(data_ttl: str, shapes_ttl: Optional[str] = None) -> ValidationResult:
    """Validate compiled Turtle against the OKF shapes.

    Returns a :class:`ValidationResult`; raises ``RuntimeError`` if ``pyshacl`` is
    not installed, because silently passing would be worse than failing loudly.
    """
    try:
        import rdflib
        from pyshacl import validate as shacl_validate
    except ImportError as exc:  # pragma: no cover - exercised only without the extra
        raise RuntimeError("SHACL validation needs pyshacl: pip install '.[okf-rdf]'") from exc

    data = rdflib.Graph().parse(data=data_ttl, format="turtle")
    shapes = rdflib.Graph().parse(data=shapes_ttl or SHAPES_TTL, format="turtle")
    conforms, _, report = shacl_validate(data, shacl_graph=shapes, inference="none",
                                         abort_on_first=False)
    violations = report.count("Constraint Violation")
    return ValidationResult(conforms=bool(conforms), report_text=report, violations=violations)
