"""Publish a compiled bundle to a triple store: the GitOps apply step.

The architecture has one rule: **the bundle in git is authoritative, the store is
a projection.** This module is the only thing allowed to write to the store, and
it writes only when the bundle fingerprint changed, so re-running a pipeline is a
no-op rather than a churn of identical graphs.

Two backends:

* :class:`RdfLibStore` -- an in-process rdflib ``Dataset``. Used by the tests and
  by ``sync --store memory``, and the reference for what "publish" means.
* :class:`GraphStoreClient` -- the SPARQL 1.1 Graph Store HTTP Protocol, which is
  what Jena Fuseki, GraphDB, Stardog and Blazegraph all speak. One client, most
  triple stores, no vendor SDK.

Neo4j is deliberately *not* a target here. It is an LPG, it cannot ingest
Turtle without ``neosemantics``, and it is a projection of the triple store for
traversal and visualisation -- not the authority. Keep the two writes separate so
a Neo4j outage can never corrupt the semantic layer.
"""
from __future__ import annotations

import contextlib
import os
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Protocol

from .compile import compile_bundle
from .loader import Bundle
from .shapes import validate as validate_shapes


@dataclass(frozen=True)
class SyncResult:
    graph: str
    fingerprint: str
    published: bool
    reason: str
    validated: Optional[bool] = None

    def to_dict(self) -> dict:
        return {"graph": self.graph, "fingerprint": self.fingerprint, "published": self.published,
                "reason": self.reason, "validated": self.validated}


class TripleStore(Protocol):
    """The three operations a store must support to be a projection target."""

    def put_graph(self, graph: str, turtle: str) -> None: ...

    def get_graph(self, graph: str) -> Optional[str]: ...

    def delete_graph(self, graph: str) -> None: ...

    def query(self, sparql: str) -> list[dict[str, str]]: ...


# --- in-process backend ----------------------------------------------------


class RdfLibStore:
    """rdflib dataset. In memory by default; give it a ``path`` and it persists.

    Persistence matters because idempotency is a claim about *the store across
    runs*: a fresh in-memory dataset is always empty, so a second sync would
    always look like a first one.
    """

    def __init__(self, path: Optional[str] = None) -> None:
        import rdflib

        self._rdflib = rdflib
        self.path = path
        self.dataset = rdflib.Dataset()
        if path and Path(path).exists():
            with _quiet_rdflib_internals():
                self.dataset.parse(path, format="trig")

    def _flush(self) -> None:
        if self.path:
            target = Path(self.path)
            target.parent.mkdir(parents=True, exist_ok=True)
            with _quiet_rdflib_internals():
                self.dataset.serialize(destination=str(target), format="trig")

    def put_graph(self, graph: str, turtle: str) -> None:
        parsed = self._rdflib.Graph()
        parsed.parse(data=turtle, format="turtle")
        target = self.dataset.graph(self._rdflib.URIRef(graph))
        target.remove((None, None, None))
        for triple in parsed:
            target.add(triple)
        self._flush()

    def get_graph(self, graph: str) -> Optional[str]:
        target = self.dataset.graph(self._rdflib.URIRef(graph))
        if len(target) == 0:
            return None
        return target.serialize(format="turtle")

    def delete_graph(self, graph: str) -> None:
        self.dataset.graph(self._rdflib.URIRef(graph)).remove((None, None, None))
        self._flush()

    def query(self, sparql: str) -> list[dict[str, str]]:
        """Run a SPARQL SELECT over the whole dataset; rows are ``{variable: lexical value}``.

        Unbound variables (an unmatched ``OPTIONAL``) are omitted from the row, exactly as a
        SPARQL 1.1 JSON result omits them, so both backends return the same shape.
        """
        with _quiet_rdflib_internals():
            result = self.dataset.query(sparql)
            if result.type != "SELECT":
                raise ValueError(f"query() runs SELECT queries; got {result.type}")
            return [{str(var): str(value) for var, value in row.asdict().items()} for row in result]

    def triples(self, graph: str) -> int:
        return len(self.dataset.graph(self._rdflib.URIRef(graph)))


# --- HTTP backend ----------------------------------------------------------


def graph_store_auth(
    user: Optional[str] = None,
    password: Optional[str] = None,
) -> Optional[tuple[str, str]]:
    """Return ``(user, password)`` for :class:`GraphStoreClient`, or ``None``.

    Explicit arguments win over ``SOVEREIGN_STORE_USER`` / ``SOVEREIGN_STORE_PASSWORD``.
    Both must be set together. The password is never logged.
    """
    if user is None:
        user = os.environ.get("SOVEREIGN_STORE_USER")
    if password is None:
        password = os.environ.get("SOVEREIGN_STORE_PASSWORD")
    user = user or None
    password = password or None
    if user and password:
        return (user, password)
    if user or password:
        raise ValueError(
            "Graph Store auth needs both a user and a password "
            "(SOVEREIGN_STORE_USER / SOVEREIGN_STORE_PASSWORD, or --user / --password)"
        )
    return None


class GraphStoreClient:
    """SPARQL 1.1 Graph Store HTTP Protocol client (Fuseki, GraphDB, Stardog, Blazegraph)."""

    def __init__(self, url: str, *, timeout: float = 30.0, auth: Optional[tuple[str, str]] = None,
                 query_url: Optional[str] = None):
        import httpx

        self.url = url.rstrip("/")
        self._query_url = query_url
        self._client = httpx.Client(timeout=timeout, auth=auth)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "GraphStoreClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _params(self, graph: str) -> dict:
        return {"graph": graph}

    def put_graph(self, graph: str, turtle: str) -> None:
        response = self._client.put(self.url, params=self._params(graph), content=turtle.encode("utf-8"),
                                    headers={"Content-Type": "text/turtle; charset=utf-8"})
        response.raise_for_status()

    def get_graph(self, graph: str) -> Optional[str]:
        response = self._client.get(self.url, params=self._params(graph),
                                    headers={"Accept": "text/turtle"})
        if response.status_code == 404:
            return None
        response.raise_for_status()
        return response.text or None

    def delete_graph(self, graph: str) -> None:
        response = self._client.delete(self.url, params=self._params(graph))
        if response.status_code not in (200, 202, 204, 404):
            response.raise_for_status()

    @property
    def query_url(self) -> str:
        """The SPARQL 1.1 Query endpoint that sits beside the Graph Store endpoint.

        Precedence: the ``query_url=`` argument, then ``SOVEREIGN_STORE_QUERY_URL``, then a
        sibling of the Graph Store URL:

        * Fuseki ``.../ds/data``  -> ``.../ds/query`` (``/ds/sparql`` is an alias; both exist)
        * Oxigraph ``.../store``  -> ``.../query``    (the Graph Store is at ``/store``, queries at ``/query``)
        * anything else           -> ``<url>/query``, which is only a guess: set the override.
        """
        explicit = self._query_url or os.environ.get("SOVEREIGN_STORE_QUERY_URL")
        if explicit:
            return explicit
        head, _, tail = self.url.rpartition("/")
        if tail in ("data", "store") and head:
            return f"{head}/query"
        return f"{self.url}/query"

    def query(self, sparql: str) -> list[dict[str, str]]:
        """Run a SPARQL SELECT *in the store* and return rows as ``{variable: lexical value}``.

        Querying where the graph lives (rather than fetching it and querying locally) is the
        point: it proves the published graph is answerable. Unbound variables are omitted.
        """
        response = self._client.post(
            self.query_url,
            data={"query": sparql},
            headers={"Accept": "application/sparql-results+json"},
        )
        response.raise_for_status()
        payload = response.json()
        if "results" not in payload:
            raise ValueError("query() runs SELECT queries; the store returned a non-SELECT result")
        return [{name: cell["value"] for name, cell in binding.items()} for binding in payload["results"]["bindings"]]


# --- the apply step --------------------------------------------------------

_FINGERPRINT_QUERY = "PREFIX sg: <urn:sg:vocab:> SELECT ?f WHERE { ?b a sg:Bundle ; sg:fingerprint ?f } LIMIT 1"


def stored_fingerprint(store: TripleStore, graph: str) -> Optional[str]:
    """Read the fingerprint of what is currently published, if anything is."""
    if isinstance(store, RdfLibStore):
        rdflib = store._rdflib
        rows = list(store.dataset.graph(rdflib.URIRef(graph)).query(_FINGERPRINT_QUERY))
        return str(rows[0][0]) if rows else None
    turtle = store.get_graph(graph)
    if not turtle:
        return None
    import rdflib

    graph_obj = rdflib.Graph().parse(data=turtle, format="turtle")
    rows = list(graph_obj.query(_FINGERPRINT_QUERY))
    return str(rows[0][0]) if rows else None


class ShapeValidationError(ValueError):
    """Raised by :func:`sync` when the compiled bundle does not conform to the OKF shapes."""

    def __init__(self, violations: int, report_text: str) -> None:
        self.violations = violations
        self.report_text = report_text
        super().__init__(f"bundle does not conform to the OKF shapes "
                         f"({violations} violation(s)):\n{report_text}")


@contextlib.contextmanager
def _quiet_rdflib_internals():
    """Silence DeprecationWarnings raised *inside* rdflib's own Dataset parse/serialize.

    rdflib 7.x routes ``Dataset.parse``/``serialize`` through ``ConjunctiveGraph`` and
    ``Dataset.default_context`` internally and warns about its own code; our calls use the
    recommended ``Dataset`` API. Only warnings attributed to rdflib modules are filtered, so a
    deprecation in this package still surfaces.
    """
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", category=DeprecationWarning, module=r"rdflib(\.|$)")
        yield


def sync(bundle: Bundle, store: TripleStore, *, graph: Optional[str] = None,
         tenant: Optional[str] = None, force: bool = False, validate: bool = True) -> SyncResult:
    """Publish the bundle to ``store`` if — and only if — its fingerprint changed.

    ``validate=True`` runs the SHACL shapes first and refuses to publish a
    malformed graph. If ``pyshacl`` is not installed the check is reported as
    ``validated=None`` rather than silently claiming a pass.
    """
    if graph:
        target = graph
    elif tenant:
        target = f"urn:sg:{tenant}:{bundle.root.name}"
    else:
        target = f"urn:sg:{bundle.root.name}"
    fingerprint = bundle.fingerprint()
    turtle = compile_bundle(bundle)

    validated: Optional[bool] = None
    if validate:
        try:
            result = validate_shapes(turtle)
        except RuntimeError:
            validated = None
        else:
            validated = result.conforms
            if not result.conforms:
                raise ShapeValidationError(result.violations, result.report_text)

    current = stored_fingerprint(store, target)
    if current == fingerprint and not force:
        return SyncResult(target, fingerprint, published=False,
                          reason="store already holds this fingerprint", validated=validated)

    store.put_graph(target, turtle)
    reason = "published" if current is None else "fingerprint changed; graph replaced"
    if force and current == fingerprint:
        reason = "forced republish"
    return SyncResult(target, fingerprint, published=True, reason=reason, validated=validated)
