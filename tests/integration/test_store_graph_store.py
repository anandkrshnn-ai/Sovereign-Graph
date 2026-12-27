"""The publish path against a real HTTP Graph Store, not a mock.

Two backends, one test:

* ``SOVEREIGN_STORE_URL`` set -> the test runs against that store. CI's
  ``store-integration`` job points it at Fuseki; point it at
  ``http://localhost:7878/store`` for Oxigraph and the same tests run.
* not set -> the test starts a minimal in-process Graph Store server (rdflib
  behind ``http.server``) on a random port, so the HTTP path -- PUT, GET, DELETE,
  ``?graph=``, 404 -- is exercised on every run, including a
  laptop with no Docker.

The same two backends also serve the SPARQL assertions at the bottom of the file: they publish a
bundle and then *query* the named graph, proving the governance fields are queryable (not just
stored. ``GraphStoreClient.query()`` posts to ``SOVEREIGN_STORE_QUERY_URL`` or the endpoint derived
from the store URL (``.../ds/data`` -> ``.../ds/query``, ``.../store`` -> ``.../query``). Every query
names its graph, so a shared live store with leftovers from other tests cannot change a result.

``SOVEREIGN_REQUIRE_STORE=1`` turns "the store is unreachable" into a failure
instead of a skip, so the integration job can never pass by silently skipping.
"""
from __future__ import annotations

import os
import shutil
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from sovereign_okf import load_bundle, sync
from sovereign_okf.compile import concept_iri
from sovereign_okf.store import GraphStoreClient, RdfLibStore, graph_store_auth, stored_fingerprint

BUNDLE = Path(__file__).resolve().parents[2] / "demo" / "bundles" / "acme_retail"

# rdflib 7.x warns about its *own* Dataset.query internals (default_context / contexts) when the
# in-process store answers a SPARQL query; only warnings attributed to rdflib modules are ignored.
pytestmark = [
    pytest.mark.store,
    pytest.mark.filterwarnings(r"ignore:Dataset\..* is deprecated:DeprecationWarning:rdflib(\..*)?"),
]


# --- a minimal Graph Store Protocol server, for when no store is configured ---


def _make_handler():
    import rdflib

    dataset = rdflib.Dataset()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *args):  # keep pytest output clean
            pass

        def _graph_name(self):
            query = parse_qs(urlparse(self.path).query)
            return (query.get("graph") or [None])[0]

        def _graph(self, name):
            return dataset.graph(rdflib.URIRef(name)) if name else dataset.default_graph

        def _reply(self, status, body: bytes = b"", content_type="text/turtle"):
            self.send_response(status)
            if body:
                self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_PUT(self):
            length = int(self.headers.get("Content-Length") or 0)
            payload = self.rfile.read(length).decode("utf-8")
            try:
                parsed = rdflib.Graph().parse(data=payload, format="turtle")
            except Exception as exc:  # noqa: BLE001 - surface a 400 like a real store
                self._reply(400, str(exc).encode())
                return
            target = self._graph(self._graph_name())
            target.remove((None, None, None))
            for triple in parsed:
                target.add(triple)
            self._reply(204)

        def do_GET(self):
            target = self._graph(self._graph_name())
            if len(target) == 0:
                self._reply(404)
                return
            self._reply(200, target.serialize(format="turtle").encode("utf-8"))

        def do_POST(self):
            """SPARQL 1.1 Protocol query via POST (form-encoded ``query=``), JSON results."""
            length = int(self.headers.get("Content-Length") or 0)
            form = parse_qs(self.rfile.read(length).decode("utf-8"))
            if not urlparse(self.path).path.endswith("/query") or "query" not in form:
                self._reply(400, b"expected POST .../query with a form-encoded 'query'")
                return
            try:
                result = dataset.query(form["query"][0])
            except Exception as exc:  # noqa: BLE001 - surface a 400 like a real store
                self._reply(400, str(exc).encode())
                return
            self._reply(200, result.serialize(format="json"), content_type="application/sparql-results+json")

        def do_DELETE(self):
            self._graph(self._graph_name()).remove((None, None, None))
            self._reply(204)

    return Handler


@contextmanager
def _local_graph_store():
    server = HTTPServer(("127.0.0.1", 0), _make_handler())
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/store"
    finally:
        server.shutdown()
        server.server_close()


# --- fixtures --------------------------------------------------------------


def _unavailable(reason: str):
    if os.getenv("SOVEREIGN_REQUIRE_STORE") == "1":
        pytest.fail(f"triple store required but unavailable: {reason}")
    pytest.skip(f"triple store not available: {reason}")


def _wait_for(url: str, timeout: float = 60.0) -> None:
    """Poll until the endpoint answers anything at all (a fresh container is slow)."""
    import httpx

    deadline = time.monotonic() + timeout
    last: Exception | None = None
    while time.monotonic() < deadline:
        try:
            httpx.get(url, timeout=2.0)
            return
        except Exception as exc:  # noqa: BLE001 - any connection error means "not yet"
            last = exc
            time.sleep(0.5)
    _unavailable(f"{url} did not answer within {timeout:.0f}s ({last})")


@pytest.fixture()
def store_url():
    url = os.getenv("SOVEREIGN_STORE_URL")
    if url:
        _wait_for(url)
        yield url
        return
    with _local_graph_store() as local:
        yield local


@pytest.fixture()
def client(store_url):
    # In-process server has no login. A live Fuseki (CI or compose) sets
    # SOVEREIGN_STORE_USER / SOVEREIGN_STORE_PASSWORD; graph_store_auth() is then a tuple.
    with GraphStoreClient(store_url, auth=graph_store_auth()) as c:
        yield c


@pytest.fixture(autouse=True)
def _leave_no_graphs_behind(client):
    """Remove every graph the tests in this file publish, so a shared live store stays clean."""
    yield
    for graph in ("urn:sg:test:round-trip", "urn:sg:test:idempotent", "urn:sg:test:changed",
                  "urn:sg:test:never-existed"):
        client.delete_graph(graph)


# --- tests -----------------------------------------------------------------


def test_put_and_get_round_trip(client, store_url):
    from sovereign_okf import compile_bundle

    bundle = load_bundle(BUNDLE)
    graph = "urn:sg:test:round-trip"
    client.put_graph(graph, compile_bundle(bundle))

    fetched = client.get_graph(graph)
    assert fetched and "gross-margin" in fetched
    assert stored_fingerprint(client, graph) == bundle.fingerprint()
    client.delete_graph(graph)
    assert client.get_graph(graph) is None


def test_sync_publishes_once_then_no_ops(client):
    bundle = load_bundle(BUNDLE)
    graph = "urn:sg:test:idempotent"
    client.delete_graph(graph)

    first = sync(bundle, client, graph=graph)
    assert first.published and first.validated is True

    second = sync(bundle, client, graph=graph)
    assert not second.published
    assert "already holds this fingerprint" in second.reason


def test_sync_replaces_a_changed_bundle(client, tmp_path):
    import shutil

    bundle = load_bundle(BUNDLE)
    graph = "urn:sg:test:changed"
    client.delete_graph(graph)
    sync(bundle, client, graph=graph)

    dest = tmp_path / "acme_retail"
    shutil.copytree(BUNDLE, dest)
    metric = dest / "metrics" / "revenue.md"
    metric.write_text(metric.read_text().replace("status: stable", "status: draft", 1))

    changed = load_bundle(dest)
    result = sync(changed, client, graph=graph)
    assert result.published and "fingerprint changed" in result.reason
    assert stored_fingerprint(client, graph) == changed.fingerprint()


def test_deleting_an_absent_graph_is_not_an_error(client):
    client.delete_graph("urn:sg:test:never-existed")
    assert client.get_graph("urn:sg:test:never-existed") is None


# --- SPARQL assertions: the governance fields are *queryable*, not just stored ---------------

SG = "PREFIX sg: <urn:sg:vocab:>\nPREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>\n" \
     "PREFIX xsd: <http://www.w3.org/2001/XMLSchema#>\n"


@pytest.fixture()
def publish(client):
    """Publish a bundle to a named graph and remove every graph again afterwards."""
    graphs: list[str] = []

    def _publish(bundle, graph: str):
        graphs.append(graph)
        client.delete_graph(graph)
        result = sync(bundle, client, graph=graph)
        assert result.published and result.validated is True
        return result

    yield _publish
    for graph in graphs:
        client.delete_graph(graph)


def _exists(client, pattern: str) -> bool:
    """True if ``pattern`` (a graph pattern, usually ``GRAPH <g> { ... }``) has a solution."""
    (row,) = client.query(f"{SG} SELECT (COUNT(*) AS ?n) WHERE {{ {pattern} }}")
    return int(row["n"]) > 0


def _utc(lexical: str) -> datetime:
    """Parse an xsd:dateTime. Stores may normalise ``+00:00`` to ``Z``, so compare instants, not text."""
    return datetime.fromisoformat(lexical.replace("Z", "+00:00")).astimezone(timezone.utc)


def _variant(tmp_path: Path, *, draft_revenue: bool = False, drop_skill: bool = False,
             add_concept: bool = False) -> Path:
    dest = tmp_path / "acme_retail"
    shutil.copytree(BUNDLE, dest)
    if draft_revenue:
        metric = dest / "metrics" / "revenue.md"
        metric.write_text(metric.read_text().replace("status: stable", "status: draft", 1))
    if drop_skill:
        (dest / "skills" / "run-on-bq.md").unlink()
    if add_concept:
        src = dest / "metrics" / "revenue.md"
        (dest / "metrics" / "net-revenue.md").write_text(src.read_text().replace("Revenue", "Net revenue", 1))
    return dest


def test_every_concept_exposes_its_governance_fields(client, publish):
    """Status, trust tier and freshness of *every* concept, read back through SPARQL."""
    bundle = load_bundle(BUNDLE)
    graph = "urn:sg:test:sparql-governance"
    publish(bundle, graph)

    rows = client.query(f"""{SG}
        SELECT ?id ?status ?tier ?generated ?stale WHERE {{
          GRAPH <{graph}> {{
            ?c a sg:Concept ; sg:conceptId ?id ; sg:status ?status ; sg:trustTier ?tier .
            OPTIONAL {{ ?c sg:generatedAt ?generated }}
            OPTIONAL {{ ?c sg:staleAfter ?stale }}
          }}
        }}""")
    assert len(rows) == len(bundle) == 9
    by_id = {row["id"]: row for row in rows}
    for cid in bundle:
        concept = bundle.get(cid) if isinstance(cid, str) else cid
        row = by_id[concept.id]
        assert row["status"] == concept.status, concept.id
        assert row["tier"] == concept.trust_tier.value, concept.id
        if concept.generated_at:
            assert _utc(row["generated"]) == concept.generated_at.astimezone(timezone.utc), concept.id
        else:
            assert "generated" not in row
        if concept.stale_after:
            assert _utc(row["stale"]) == concept.stale_after.astimezone(timezone.utc), concept.id
        else:
            assert "stale" not in row, concept.id


def test_trust_tiers_and_lifecycle_are_countable(client, publish):
    bundle = load_bundle(BUNDLE)
    graph = "urn:sg:test:sparql-tiers"
    publish(bundle, graph)

    tiers = {r["tier"]: int(r["n"]) for r in client.query(f"""{SG}
        SELECT ?tier (COUNT(?c) AS ?n) WHERE {{
          GRAPH <{graph}> {{ ?c a sg:Concept ; sg:trustTier ?tier }}
        }} GROUP BY ?tier""")}
    assert tiers == {"human-reviewed": 8, "unverified": 1}

    deprecated = client.query(f"""{SG}
        SELECT ?id WHERE {{ GRAPH <{graph}> {{ ?c sg:conceptId ?id ; sg:status "deprecated" }} }}""")
    assert [r["id"] for r in deprecated] == ["metrics/gross-margin-legacy"]

    # A typed-literal comparison evaluated by the *store*: only concepts that go stale in 2026.
    stale_2026 = client.query(f"""{SG}
        SELECT ?id WHERE {{ GRAPH <{graph}> {{
          ?c sg:conceptId ?id ; sg:staleAfter ?s .
          FILTER (?s >= "2026-01-01T00:00:00Z"^^xsd:dateTime && ?s < "2027-01-01T00:00:00Z"^^xsd:dateTime) }} }}""")
    expected = {
        c.id for c in (bundle.get(i) if isinstance(i, str) else i for i in bundle)
        if c.stale_after and c.stale_after.year == 2026
    }
    assert expected and {r["id"] for r in stale_2026} == expected


def test_tags_provenance_negative_definitions_and_links(client, publish):
    bundle = load_bundle(BUNDLE)
    graph = "urn:sg:test:sparql-detail"
    publish(bundle, graph)
    gm = f"<{concept_iri('acme_retail', 'metrics/gross-margin')}>"

    tags = {r["t"] for r in client.query(
        f"{SG} SELECT ?t WHERE {{ GRAPH <{graph}> {{ {gm} sg:tag ?t }} }}")}
    assert tags == {"finance", "margin", "headline-metric"}

    verified = [r["v"] for r in client.query(
        f"{SG} SELECT ?v WHERE {{ GRAPH <{graph}> {{ {gm} sg:verifiedBy ?v }} }}")]
    assert verified == ["human:jsmith@acme"]

    # The negative definition is a blank node: term, reason and replacement must travel together.
    assert _exists(client, f"""GRAPH <{graph}> {{
        {gm} sg:negativeDefinition [ sg:term "revenue minus product cost only" ; sg:why ?why ; sg:instead ?instead ]
    }}""")

    related = {r["to"] for r in client.query(
        f"{SG} SELECT ?to WHERE {{ GRAPH <{graph}> {{ {gm} sg:relatesTo ?to }} }}")}
    assert related == {concept_iri("acme_retail", cid) for cid in (
        "computations/gross-margin-period", "metrics/gross-margin-legacy", "metrics/revenue")}

    # The bundle node carries the same numbers the store was published with.
    meta = client.query(f"""{SG}
        SELECT ?fingerprint ?count WHERE {{ GRAPH <{graph}> {{ ?b a sg:Bundle ; sg:fingerprint ?fingerprint ;
                                                              sg:conceptCount ?count }} }}""")
    assert meta == [{"fingerprint": bundle.fingerprint(), "count": "9"}]


def test_named_graphs_isolate_tenants(client, publish, tmp_path):
    """Tenant A and tenant B publish the same bundle name; each sees only its own governance data."""
    base = load_bundle(BUNDLE)
    other = load_bundle(_variant(tmp_path, draft_revenue=True, add_concept=True))
    graph_a, graph_b = "urn:sg:sparqltest-a:acme_retail", "urn:sg:sparqltest-b:acme_retail"
    publish(base, graph_a)
    publish(other, graph_b)

    revenue = f"<{concept_iri('acme_retail', 'metrics/revenue')}>"

    def status(graph: str) -> list[str]:
        return [r["s"] for r in client.query(
            f"{SG} SELECT ?s WHERE {{ GRAPH <{graph}> {{ {revenue} sg:status ?s }} }}")]

    # The very same concept IRI carries a different status in each tenant's graph...
    assert status(graph_a) == ["stable"]
    assert status(graph_b) == ["draft"]

    # ...and a concept that only tenant B published does not exist in tenant A's graph.
    extra = f"<{concept_iri('acme_retail', 'metrics/net-revenue')}>"
    assert _exists(client, f"GRAPH <{graph_b}> {{ {extra} ?p ?o }}")
    assert not _exists(client, f"GRAPH <{graph_a}> {{ {extra} ?p ?o }}")

    # Enumerating graphs by bundle node: exactly these two, with their own concept counts.
    counts = {r["g"]: int(r["n"]) for r in client.query(f"""{SG}
        SELECT ?g ?n WHERE {{ GRAPH ?g {{ ?b a sg:Bundle ; sg:conceptCount ?n }}
                              FILTER (STRSTARTS(STR(?g), "urn:sg:sparqltest-")) }}""")}
    assert counts == {graph_a: len(base), graph_b: len(other)}
    assert len(other) == len(base) + 1

    # Removing tenant B's graph leaves tenant A untouched.
    client.delete_graph(graph_b)
    assert not _exists(client, f"GRAPH <{graph_b}> {{ ?s ?p ?o }}")
    assert status(graph_a) == ["stable"]


def test_resync_leaves_no_stale_triples(client, publish, tmp_path):
    """A changed bundle replaces the graph: new values appear, removed concepts and old values vanish."""
    import rdflib

    from sovereign_okf import compile_bundle

    graph = "urn:sg:test:sparql-resync"
    publish(load_bundle(BUNDLE), graph)
    skill = f"<{concept_iri('acme_retail', 'skills/run-on-bq')}>"
    revenue = f"<{concept_iri('acme_retail', 'metrics/revenue')}>"
    assert _exists(client, f"GRAPH <{graph}> {{ {skill} ?p ?o }}")

    v2 = load_bundle(_variant(tmp_path, draft_revenue=True, drop_skill=True))
    result = sync(v2, client, graph=graph)
    assert result.published and "fingerprint changed" in result.reason

    assert not _exists(client, f"GRAPH <{graph}> {{ {skill} ?p ?o }}")
    assert [r["s"] for r in client.query(
        f"{SG} SELECT ?s WHERE {{ GRAPH <{graph}> {{ {revenue} sg:status ?s }} }}")] == ["draft"]
    assert client.query(f"{SG} SELECT ?n WHERE {{ GRAPH <{graph}> {{ ?b a sg:Bundle ; sg:conceptCount ?n }} }}") \
        == [{"n": str(len(v2))}]
    assert len(v2) == 8

    # The strongest form: the store holds exactly as many triples as the new bundle compiles to.
    expected = len(rdflib.Graph().parse(data=compile_bundle(v2), format="turtle"))
    (row,) = client.query(f"SELECT (COUNT(*) AS ?n) WHERE {{ GRAPH <{graph}> {{ ?s ?p ?o }} }}")
    assert int(row["n"]) == expected


def test_published_graph_carries_the_bundle_fingerprint_and_count_in_its_own_graph(client, publish):
    """Scoped to the graph under test: leftovers in a shared store must not change the answer."""
    bundle = load_bundle(BUNDLE)
    graph = "urn:sg:test:sparql-fingerprint"
    publish(bundle, graph)
    # Another graph holding the same bundle: an unscoped `GRAPH ?g` query would now return 18 rows.
    publish(bundle, "urn:sg:test:sparql-fingerprint-twin")

    rows = client.query(f"{SG} SELECT ?fingerprint WHERE {{ GRAPH <{graph}> {{ ?b a sg:Bundle ; sg:fingerprint ?fingerprint }} }}")
    assert rows == [{"fingerprint": bundle.fingerprint()}]
    (count,) = client.query(f"{SG} SELECT (COUNT(DISTINCT ?id) AS ?n) WHERE {{ GRAPH <{graph}> {{ ?c sg:conceptId ?id }} }}")
    assert int(count["n"]) == len(bundle)
    (graphs,) = client.query(f"{SG} SELECT (COUNT(DISTINCT ?g) AS ?n) WHERE {{ GRAPH ?g {{ ?b a sg:Bundle }} "
                             f'FILTER (STRSTARTS(STR(?g), "urn:sg:test:sparql-fingerprint")) }}')
    assert int(graphs["n"]) == 2


def test_unbound_optional_variables_are_omitted_not_stringified(client, publish):
    """`skills/run-on-bq` has no staleAfter: the row must lack the key (never the string 'None')."""
    graph = "urn:sg:test:sparql-optional"
    publish(load_bundle(BUNDLE), graph)
    rows = client.query(f"""{SG} SELECT ?id ?stale WHERE {{ GRAPH <{graph}> {{
        ?c sg:conceptId ?id . OPTIONAL {{ ?c sg:staleAfter ?stale }} }} }}""")
    by_id = {r["id"]: r for r in rows}
    assert "stale" not in by_id["skills/run-on-bq"]
    assert "stale" in by_id["metrics/gross-margin"]
    assert all("None" not in r.values() for r in rows)


def test_in_process_and_http_stores_answer_identically(client, publish):
    """RdfLibStore.query() and GraphStoreClient.query() are one interface: same rows, same shape."""
    bundle = load_bundle(BUNDLE)
    graph = "urn:sg:test:sparql-parity"
    publish(bundle, graph)
    local = RdfLibStore()
    sync(bundle, local, graph=graph)

    query = f"""{SG} SELECT ?id ?status ?tier ?stale WHERE {{ GRAPH <{graph}> {{
        ?c sg:conceptId ?id ; sg:status ?status ; sg:trustTier ?tier .
        OPTIONAL {{ ?c sg:staleAfter ?stale }} }} }} ORDER BY ?id"""

    def normal(rows):
        # Stores may rewrite "+00:00" to "Z" in dateTime lexical forms; compare instants.
        return [{k: (_utc(v) if k == "stale" else v) for k, v in row.items()} for row in rows]

    assert normal(local.query(query)) == normal(client.query(query))
    assert len(local.query(query)) == len(bundle)


def test_query_rejects_malformed_and_non_select_queries(client):
    import httpx

    with pytest.raises(httpx.HTTPStatusError):
        client.query("SELECT WHERE {{{ not sparql")
    with pytest.raises(ValueError, match="SELECT"):
        RdfLibStore().query("ASK { ?s ?p ?o }")
    with pytest.raises(ValueError, match="SELECT"):
        client.query("ASK { ?s ?p ?o }")


def test_query_url_is_derived_from_the_graph_store_url(monkeypatch):
    monkeypatch.delenv("SOVEREIGN_STORE_QUERY_URL", raising=False)

    def derived(url: str, **kw) -> str:
        with GraphStoreClient(url, **kw) as c:
            return c.query_url

    assert derived("http://fuseki.test:3030/ds/data") == "http://fuseki.test:3030/ds/query"
    assert derived("http://fuseki.test:3030/ds/data/") == "http://fuseki.test:3030/ds/query"
    assert derived("http://oxigraph.test:7878/store") == "http://oxigraph.test:7878/query"   # not /store/query
    assert derived("http://oxigraph.test:7878/store/") == "http://oxigraph.test:7878/query"
    assert derived("http://other.test/graphs") == "http://other.test/graphs/query"           # a guess; override it

    monkeypatch.setenv("SOVEREIGN_STORE_QUERY_URL", "http://elsewhere.test/sparql")
    assert derived("http://fuseki.test:3030/ds/data") == "http://elsewhere.test/sparql"
    # An explicit argument beats the environment.
    assert derived("http://fuseki.test:3030/ds/data", query_url="http://arg.test/q") == "http://arg.test/q"


# --- SPARQL gate against the live store (issue #14) ---------------------------------------------------
# Marked ``store`` by the module's pytestmark, so CI runs these against Fuseki and Oxigraph. The point of the
# direct ``client.query`` calls is to show the store WOULD have served tenant B's graph: the denial below is
# the gate's doing, not an empty result.

TENANT_A, TENANT_B = "gate-a", "gate-b"
GRAPH_A, GRAPH_B = f"urn:sg:{TENANT_A}:acme_retail", f"urn:sg:{TENANT_B}:acme_retail"


@pytest.fixture()
def two_tenants(publish):
    bundle = load_bundle(BUNDLE)
    publish(bundle, GRAPH_A)
    publish(bundle, GRAPH_B)


@pytest.fixture()
def gate(client, tmp_path):
    from sovereign_guardrails import AuditLog
    from sovereign_okf.sparql_gate import SparqlGate

    return SparqlGate(client, AuditLog(tmp_path / "gate-audit.jsonl"))


def _caller(tenant, roles=("admin",)):
    from sovereign_auth import Principal

    return Principal(subject=f"user-{tenant}", roles=list(roles), tenant=tenant)


def _audit_entries(gate):
    import json

    return [json.loads(line) for line in gate.audit.path.read_text(encoding="utf-8").splitlines() if line.strip()]


COUNT = "SELECT (COUNT(*) AS ?n) WHERE {{ GRAPH <{g}> {{ ?s ?p ?o }} }}"


def test_gate_serves_the_callers_own_tenant_graph_and_audits_it(two_tenants, gate, client):
    (direct,) = client.query(COUNT.format(g=GRAPH_A))
    (row,) = gate.select(_caller(TENANT_A), COUNT.format(g=GRAPH_A)).rows
    assert int(row["n"]) == int(direct["n"]) > 0
    (entry,) = _audit_entries(gate)
    assert entry["tenant"] == TENANT_A and entry["payload"]["decision"] == "ALLOW"
    assert entry["payload"]["graphs"] == [GRAPH_A]


def test_cross_tenant_read_is_denied_and_audited_although_the_store_would_serve_it(two_tenants, gate, client):
    from sovereign_okf.sparql_gate import SparqlDenied

    (direct,) = client.query(COUNT.format(g=GRAPH_B))
    assert int(direct["n"]) > 0  # the store itself answers: only the gate stands in the way
    with pytest.raises(SparqlDenied) as exc:
        gate.select(_caller(TENANT_A), COUNT.format(g=GRAPH_B))
    assert exc.value.decision == "REJECT" and exc.value.reason == "sparql.cross-tenant-graph"
    (entry,) = _audit_entries(gate)
    assert entry["tenant"] == TENANT_A and entry["payload"]["decision"] == "REJECT"
    assert entry["payload"]["reason"] == "sparql.cross-tenant-graph"


@pytest.mark.parametrize("query,reason", [
    ("SELECT ?g (COUNT(*) AS ?n) WHERE { GRAPH ?g { ?s ?p ?o } } GROUP BY ?g", "sparql.variable-graph"),
    ("SELECT (COUNT(*) AS ?n) WHERE { ?s ?p ?o }", "sparql.default-graph"),
    (f"SELECT (COUNT(*) AS ?n) FROM <{GRAPH_B}> WHERE {{ ?s ?p ?o }}", "sparql.dataset-clause"),
    (f"SELECT ?s WHERE {{ GRAPH <{GRAPH_A}> {{ ?s ?p ?o }} }} LIMIT 1 # {GRAPH_B}", None),
])
def test_ways_around_the_graph_fence_are_denied_live(two_tenants, gate, query, reason):
    from sovereign_okf.sparql_gate import SparqlDenied

    if reason is None:  # a comment that merely mentions another tenant's graph is not a read of it
        assert len(gate.select(_caller(TENANT_A), query).rows) == 1
        return
    with pytest.raises(SparqlDenied) as exc:
        gate.select(_caller(TENANT_A), query)
    assert exc.value.reason == reason


def test_standard_role_escalates_and_unknown_role_is_rejected_live(two_tenants, gate):
    from sovereign_okf.sparql_gate import SparqlDenied

    for roles, decision in ((("analyst",), "ESCALATE"), ((), "REJECT")):
        with pytest.raises(SparqlDenied) as exc:
            gate.select(_caller(TENANT_A, roles), COUNT.format(g=GRAPH_A))
        assert exc.value.decision == decision and exc.value.reason == "sparql.policy"


def test_paging_is_pushed_down_to_the_live_store(two_tenants, gate):
    q = f"{SG} SELECT ?id WHERE {{ GRAPH <{GRAPH_A}> {{ ?c sg:conceptId ?id }} }} ORDER BY ?id"
    first = gate.select(_caller(TENANT_A), q, limit=3)
    second = gate.select(_caller(TENANT_A), q, limit=3, offset=3)
    assert len(first.rows) == 3 and first.truncated is True
    assert len(second.rows) == 3 and not set(map(str, first.rows)) & set(map(str, second.rows))
    everything = gate.select(_caller(TENANT_A), q, limit=1000)
    assert [r["id"] for r in everything.rows[:3]] == [r["id"] for r in first.rows]
