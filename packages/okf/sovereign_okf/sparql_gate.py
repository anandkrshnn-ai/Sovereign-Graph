"""The one sanctioned SPARQL read path: identity, tenant, policy and audit in front of a triple store.

``TripleStore.query()`` runs whatever it is given, so it must never be reachable by a caller who has not been
decided on. :class:`SparqlGate` is the decision point. For every ``select()``:

1. the caller must be an authenticated principal with a well-formed tenant (identity comes from the verified
   principal the caller passes in, never from the query);
2. the query is parsed and statically restricted: SELECT only; every triple pattern must sit inside
   ``GRAPH <iri>`` with a literal IRI that starts with ``urn:sg:<tenant>:``; no ``GRAPH ?g``, no default-graph
   patterns, no ``FROM`` / ``FROM NAMED``, no ``SERVICE`` (egress), no IRI-named function calls, no SPARQL Update;
3. the policy engine decides ``query`` on the tenant's graphs (default: privileged roles ALLOW, standard roles
   ESCALATE, others REJECT; see ``RESOURCE_TAG``);
4. a ``sparql.query`` audit entry is appended **before** anything runs, and if it cannot be written nothing runs;
5. rows are paged (``limit`` / ``offset``) and capped at ``max_rows``.

Denials raise :class:`SparqlDenied` after being audited. The audit entry holds the SHA-256 of the query, the
graph IRIs and the decision, never the query text, because literals in a query can be personal data.

What this does not do (see docs/limitations.md): it does not stop anyone who can reach the store's own query
endpoint (that is what the production startup fence is for); it does not apply OKF trust-tier checks per concept;
it relies on rdflib's SPARQL parser agreeing with the store's parser about where IRIs and graph names are.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Optional

from sovereign_guardrails.audit import AuditLog
from sovereign_guardrails.policy import AccessRequest, Decision, PolicyEngine

#: Same shape as sovereign_auth.verifier.TENANT_ID_PATTERN. No ``:`` so a tenant can never widen the IRI prefix.
_TENANT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,63}$")

#: Raw-triple SPARQL cannot apply per-concept OKF trust tiers, so the resource is tagged ``*.restricted``: with
#: the default policy only admin/compliance are ALLOWed, analyst/steward/agent ESCALATE, and everyone else is
#: REJECTed. A policy file can change that deliberately.
RESOURCE_TAG = "sparql.restricted"

DEFAULT_MAX_ROWS = 1000
DEFAULT_MAX_QUERY_CHARS = 8192


class SparqlDenied(Exception):
    """The query was not run. ``decision`` is REJECT or ESCALATE; ``reason`` is a stable ``sparql.*`` code."""

    def __init__(self, decision: str, reason: str, message: str) -> None:
        self.decision = decision
        self.reason = reason
        super().__init__(message)


@dataclass(frozen=True)
class SparqlResult:
    rows: list[dict[str, str]]
    truncated: bool
    graphs: tuple[str, ...]
    audit_hash: str


@dataclass
class _Analysis:
    graphs: set[str]
    reason: Optional[str] = None
    message: str = ""

    def fail(self, reason: str, message: str) -> None:
        if self.reason is None:  # keep the first, most specific reason
            self.reason, self.message = reason, message


def _walk(node: Any, graph: Optional[str], tenant_prefix: str, out: _Analysis) -> None:
    from rdflib import URIRef, Variable
    from rdflib.plugins.sparql.parserutils import CompValue

    if isinstance(node, CompValue):
        name = node.name
        if name == "DatasetClause":
            out.fail("sparql.dataset-clause", "FROM / FROM NAMED is not allowed")
            return
        if name == "ServiceGraphPattern":
            out.fail("sparql.service", "SERVICE (federated query) is not allowed")
            return
        if name == "Function":
            out.fail("sparql.function", "calls to IRI-named functions are not allowed")
            return
        if name == "GraphGraphPattern":
            term = node.get("term")
            if isinstance(term, Variable):
                out.fail("sparql.variable-graph", "GRAPH ?variable is not allowed; name the graph")
                return
            if not isinstance(term, URIRef):
                out.fail("sparql.graph-term", "the graph must be written as a full <IRI>")
                return
            iri = str(term)
            if not (iri.startswith(tenant_prefix) and len(iri) > len(tenant_prefix)):
                out.fail("sparql.cross-tenant-graph", "the query names a graph outside the caller's tenant")
                return
            out.graphs.add(iri)
            _walk(node.get("graph"), iri, tenant_prefix, out)
            return
        if name == "TriplesBlock":
            if graph is None and len(node.get("triples") or []) > 0:
                out.fail("sparql.default-graph", "triple patterns must sit inside GRAPH <tenant graph> { ... }")
            return
        for value in node.values():
            _walk(value, graph, tenant_prefix, out)
    elif isinstance(node, (list, tuple)) or type(node).__name__ == "ParseResults":
        for item in node:
            _walk(item, graph, tenant_prefix, out)


def analyse(sparql: str, tenant: str) -> tuple[_Analysis, Any]:
    """Parse ``sparql`` and check it against the tenant fence. Returns the analysis and the SelectQuery node."""
    from rdflib.plugins.sparql.parser import parseQuery

    out = _Analysis(graphs=set())
    try:
        parsed = parseQuery(sparql)
        query = parsed[1]
    except Exception:  # noqa: BLE001 - anything unparseable, including SPARQL Update, is refused
        out.fail("sparql.not-select", "not a parseable SPARQL SELECT query")
        return out, None
    if getattr(query, "name", None) != "SelectQuery":
        out.fail("sparql.not-select", "only SELECT queries are allowed")
        return out, query
    _walk(query, None, f"urn:sg:{tenant}:", out)
    return out, query


class SparqlGate:
    def __init__(self, store: Any, audit: AuditLog, policy: Optional[PolicyEngine] = None, *,
                 max_rows: int = DEFAULT_MAX_ROWS, max_query_chars: int = DEFAULT_MAX_QUERY_CHARS) -> None:
        if audit is None:
            raise ValueError("SparqlGate requires an audit log: an unaudited read path is not allowed")
        if max_rows < 1:
            raise ValueError("max_rows must be >= 1")
        self.store = store
        self.audit = audit
        self.policy = policy or PolicyEngine()
        self.max_rows = max_rows
        self.max_query_chars = max_query_chars

    # -- internals ------------------------------------------------------------------------------
    def _record(self, actor: str, tenant: Optional[str], decision: str, reason: str, digest: str,
                graphs: list[str], limit: int, offset: int) -> str:
        entry = self.audit.append("sparql.query", actor, {
            "decision": decision, "reason": reason, "query_sha256": digest, "graphs": graphs,
            "limit": limit, "offset": offset,
        }, tenant=tenant)
        return entry["hash"]

    def _deny(self, decision: str, reason: str, message: str, **audit_args: Any) -> SparqlDenied:
        self._record(decision=decision, reason=reason, **audit_args)
        return SparqlDenied(decision, reason, message)

    # -- public ---------------------------------------------------------------------------------
    def select(self, principal: Any, sparql: str, *, limit: Optional[int] = None, offset: int = 0) -> SparqlResult:
        if limit is None:
            limit = self.max_rows
        if not (1 <= limit <= self.max_rows):
            raise ValueError(f"limit must be between 1 and {self.max_rows}")
        if offset < 0:
            raise ValueError("offset must be >= 0")

        digest = hashlib.sha256(sparql.encode("utf-8", "replace")).hexdigest()
        subject = getattr(principal, "subject", None)
        tenant = getattr(principal, "tenant", None)
        roles = list(getattr(principal, "roles", None) or [])
        common = {"digest": digest, "limit": limit, "offset": offset}

        if (not isinstance(subject, str) or not subject.strip() or not isinstance(tenant, str)
                or not _TENANT_RE.match(tenant)):
            raise self._deny("REJECT", "sparql.unauthenticated", "an authenticated principal with a tenant is required",
                             actor=subject if isinstance(subject, str) and subject.strip() else "anonymous",
                             tenant=None, graphs=[], **common)
        base = {"actor": subject, "tenant": tenant, **common}

        if len(sparql) > self.max_query_chars:
            raise self._deny("REJECT", "sparql.too-large", "query is too large", graphs=[], **base)

        analysis, query = analyse(sparql, tenant)
        graphs = sorted(analysis.graphs)
        if analysis.reason:
            raise self._deny("REJECT", analysis.reason, analysis.message, graphs=graphs, **base)

        verdict = self.policy.evaluate(AccessRequest(
            subject=subject, roles=roles, tenant=tenant, action="query",
            resource=f"urn:sg:{tenant}:", resource_tags=[RESOURCE_TAG]))
        if verdict.decision is not Decision.ALLOW:
            raise self._deny(verdict.decision.value, "sparql.policy",
                             f"policy decision {verdict.decision.value} for query", graphs=graphs, **base)

        # Record the decision first. If this raises, nothing has been executed (fail closed).
        audit_hash = self._record(decision="ALLOW", reason="sparql.allowed", graphs=graphs, **base)

        text, pushed = sparql, False
        if query.get("limitoffset") is None and query.get("valuesClause") is None:
            # Push paging down so the store does not materialise rows we would drop. One extra row detects "more".
            text, pushed = f"{sparql}\nLIMIT {limit + 1} OFFSET {offset}", True
        rows = self.store.query(text)
        if not pushed:
            rows = rows[offset:]
        truncated = len(rows) > limit
        return SparqlResult(rows=rows[:limit], truncated=truncated, graphs=tuple(graphs), audit_hash=audit_hash)


def query_endpoint_requires_auth(store_url: str, query_url: Optional[str] = None, *,
                                 timeout: float = 5.0) -> tuple[bool, str]:
    """Probe the store's own SPARQL endpoint **without credentials**; True only if it answers 401 or 403.

    This is the startup check behind ``SOVEREIGN_STORE_QUERY_ACCESS=authenticated``. Anything else (a 2xx, a
    redirect, a 4xx/5xx that is not an authentication refusal, a timeout, a connection error) returns False,
    because an endpoint that could not be shown to refuse anonymous queries must be treated as open.
    No credentials are sent, whatever SOVEREIGN_STORE_USER / SOVEREIGN_STORE_PASSWORD hold.
    """
    import httpx

    from .store import GraphStoreClient

    client = GraphStoreClient(store_url, timeout=timeout, auth=None, query_url=query_url)
    target = client.query_url
    try:
        response = client._client.post(target, data={"query": "SELECT * WHERE { ?s ?p ?o } LIMIT 1"},
                                       headers={"Accept": "application/sparql-results+json"},
                                       follow_redirects=False)
    except httpx.HTTPError as exc:
        return False, f"could not reach the query endpoint ({type(exc).__name__})"
    finally:
        client.close()
    if response.status_code in (401, 403):
        return True, f"query endpoint refused an anonymous query with HTTP {response.status_code}"
    return False, f"query endpoint answered an anonymous query with HTTP {response.status_code}"