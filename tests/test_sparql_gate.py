"""Issue #14: the only sanctioned SPARQL read path is SparqlGate (identity + tenant + policy + audit).

Runs against the in-process rdflib store. The same gate is proved against live Fuseki and Oxigraph by the
``store``-marked tests in tests/integration/test_store_graph_store.py.
"""
import json

import pytest

from sovereign_auth import Principal
from sovereign_guardrails import AuditLog
from sovereign_okf.sparql_gate import SparqlDenied, SparqlGate
from sovereign_okf.store import RdfLibStore

TURTLE = '@prefix ex: <urn:ex:> . ex:{n} ex:label "{n}" ; ex:note "{note}" .'
AADHAAR_IN_QUERY = "4918 3750 2640"  # shaped like an Aadhaar; must never reach the audit log


@pytest.fixture()
def world(tmp_path):
    store = RdfLibStore()
    store.put_graph("urn:sg:acme:bundle", TURTLE.format(n="a1", note="alpha"))
    store.put_graph("urn:sg:acme:other", TURTLE.format(n="a2", note="alpha2"))
    store.put_graph("urn:sg:globex:bundle", TURTLE.format(n="g1", note="secret-of-globex"))
    store.put_graph("urn:sg:acme-evil:bundle", TURTLE.format(n="e1", note="prefix-trap"))
    store.put_graph("urn:sg:untenanted", TURTLE.format(n="u1", note="no-tenant"))
    audit = AuditLog(tmp_path / "audit.jsonl")
    return store, audit, SparqlGate(store, audit)


def principal(tenant="acme", roles=("admin",), subject="alice"):
    return Principal(subject=subject, roles=list(roles), tenant=tenant)


def select_own(gate, who=None, graph="urn:sg:acme:bundle", **kw):
    return gate.select(who or principal(), f"SELECT ?s ?note WHERE {{ GRAPH <{graph}> {{ ?s <urn:ex:note> ?note }} }}", **kw)


def entries(audit):
    return [json.loads(line) for line in audit.path.read_text(encoding="utf-8").splitlines() if line.strip()]


def denied(gate, who, query, **kw):
    with pytest.raises(SparqlDenied) as exc:
        gate.select(who, query, **kw)
    return exc.value


# ---- allowed path ----------------------------------------------------------------------------------
def test_privileged_caller_reads_own_tenant_graph_and_it_is_audited(world):
    _, audit, gate = world
    result = select_own(gate)
    assert result.rows == [{"s": "urn:ex:a1", "note": "alpha"}] and result.truncated is False
    (entry,) = entries(audit)
    assert entry["event_type"] == "sparql.query" and entry["tenant"] == "acme" and entry["actor"] == "alice"
    assert entry["payload"]["decision"] == "ALLOW" and entry["payload"]["graphs"] == ["urn:sg:acme:bundle"]
    assert audit.verify_chain().valid


def test_audit_entry_has_query_hash_not_the_query_text(world):
    _, audit, gate = world
    q = f'SELECT ?s WHERE {{ GRAPH <urn:sg:acme:bundle> {{ ?s ?p "{AADHAAR_IN_QUERY}" }} }}'
    gate.select(principal(), q)
    denied(gate, principal(), q.replace("urn:sg:acme:bundle", "urn:sg:globex:bundle"))
    text = audit.path.read_text(encoding="utf-8")
    assert AADHAAR_IN_QUERY not in text and "SELECT" not in text
    assert all(len(e["payload"]["query_sha256"]) == 64 for e in entries(audit))


@pytest.mark.parametrize("q", [
    "SELECT ?s WHERE { { GRAPH <urn:sg:acme:bundle> { ?s ?p ?o } } UNION { GRAPH <urn:sg:acme:other> { ?s ?p ?o } } }",
    "SELECT ?s WHERE { GRAPH <urn:sg:acme:bundle> { ?s ?p ?o OPTIONAL { ?s <urn:ex:note> ?n } FILTER EXISTS { ?s ?p2 ?o2 } } }",
    "SELECT ?s WHERE { GRAPH <urn:sg:acme:bundle> { { SELECT ?s WHERE { ?s ?p ?o } } } }",
    "SELECT ?s WHERE { GRAPH <urn:sg:acme:bundle> { ?s <urn:ex:label>|<urn:ex:note> ?o } }",
])
def test_nested_patterns_inside_own_graph_are_allowed(world, q):
    _, _, gate = world
    assert gate.select(principal(), q).rows


# ---- identity -----------------------------------------------------------------------------------
@pytest.mark.parametrize("who", [None, Principal(subject="", roles=["admin"], tenant="acme"),
                                 Principal(subject="alice", roles=["admin"], tenant="")])
def test_unauthenticated_or_tenantless_caller_is_rejected_and_audited(world, who):
    _, audit, gate = world
    err = denied(gate, who, "SELECT ?s WHERE { GRAPH <urn:sg:acme:bundle> { ?s ?p ?o } }")
    assert err.decision == "REJECT" and err.reason == "sparql.unauthenticated"
    (entry,) = entries(audit)
    assert entry["payload"]["decision"] == "REJECT" and entry["payload"]["reason"] == "sparql.unauthenticated"


def test_malformed_tenant_cannot_widen_the_prefix(world):
    _, _, gate = world
    # a tenant of "*" or containing ":" must never be turned into a prefix match
    for tenant in ("*", "acme:bundle", "acme/../globex", " acme"):
        err = denied(gate, principal(tenant=tenant), "SELECT ?s WHERE { GRAPH <urn:sg:acme:bundle> { ?s ?p ?o } }")
        assert err.reason == "sparql.unauthenticated"


# ---- tenancy ------------------------------------------------------------------------------------
@pytest.mark.parametrize("graph", ["urn:sg:globex:bundle", "urn:sg:acme-evil:bundle", "urn:sg:untenanted",
                                   "urn:sg:acme", "urn:sg:acme:", "http://example.org/g", "urn:sg:ACME:bundle"])
def test_cross_tenant_or_lookalike_graph_is_rejected_and_audited(world, graph):
    _, audit, gate = world
    err = denied(gate, principal(), f"SELECT ?s WHERE {{ GRAPH <{graph}> {{ ?s ?p ?o }} }}")
    assert err.decision == "REJECT" and err.reason == "sparql.cross-tenant-graph"
    (entry,) = entries(audit)
    assert entry["tenant"] == "acme" and entry["payload"]["decision"] == "REJECT"
    assert entry["payload"]["reason"] == "sparql.cross-tenant-graph"


def test_cross_tenant_graph_hidden_in_a_nested_pattern_is_rejected(world):
    _, _, gate = world
    for q in [
        "SELECT ?s WHERE { { GRAPH <urn:sg:acme:bundle> { ?s ?p ?o } } UNION { GRAPH <urn:sg:globex:bundle> { ?s ?p ?o } } }",
        "SELECT ?s WHERE { GRAPH <urn:sg:acme:bundle> { ?s ?p ?o FILTER EXISTS { GRAPH <urn:sg:globex:bundle> { ?s ?p2 ?o2 } } } }",
        "SELECT ?s WHERE { GRAPH <urn:sg:acme:bundle> { ?s ?p ?o MINUS { GRAPH <urn:sg:globex:bundle> { ?s ?p ?o } } } }",
        "SELECT ?s WHERE { { SELECT ?s WHERE { GRAPH <urn:sg:globex:bundle> { ?s ?p ?o } } } }",
    ]:
        assert denied(gate, principal(), q).reason == "sparql.cross-tenant-graph"


def test_globex_cannot_read_acme_and_acme_data_does_not_leak_into_the_error(world):
    _, _, gate = world
    err = denied(gate, principal(tenant="globex"), "SELECT ?s ?n WHERE { GRAPH <urn:sg:acme:bundle> { ?s <urn:ex:note> ?n } }")
    assert "alpha" not in str(err)


@pytest.mark.parametrize("q,reason", [
    ("SELECT ?g ?s WHERE { GRAPH ?g { ?s ?p ?o } }", "sparql.variable-graph"),
    ("SELECT ?s WHERE { ?s ?p ?o }", "sparql.default-graph"),
    ("PREFIX t: <urn:sg:acme:> SELECT ?s WHERE { GRAPH t:bundle { ?s ?p ?o } }", "sparql.graph-term"),
    ("SELECT ?s WHERE { GRAPH <urn:sg:acme:bundle> { ?s ?p ?o } ?s ?p2 ?o2 }", "sparql.default-graph"),
    ("SELECT ?s FROM <urn:sg:globex:bundle> WHERE { ?s ?p ?o }", "sparql.dataset-clause"),
    ("SELECT ?s FROM NAMED <urn:sg:globex:bundle> WHERE { GRAPH <urn:sg:acme:bundle> { ?s ?p ?o } }", "sparql.dataset-clause"),
    ("SELECT ?s WHERE { SERVICE <http://attacker.example/sparql> { ?s ?p ?o } }", "sparql.service"),
    ("SELECT ?s WHERE { GRAPH <urn:sg:acme:bundle> { SERVICE SILENT <http://attacker.example/s> { ?s ?p ?o } } }", "sparql.service"),
    ("ASK { GRAPH <urn:sg:acme:bundle> { ?s ?p ?o } }", "sparql.not-select"),
    ("CONSTRUCT { ?s ?p ?o } WHERE { GRAPH <urn:sg:acme:bundle> { ?s ?p ?o } }", "sparql.not-select"),
    ("DESCRIBE <urn:ex:a1>", "sparql.not-select"),
    ("INSERT DATA { GRAPH <urn:sg:acme:bundle> { <urn:ex:x> <urn:ex:p> 1 } }", "sparql.not-select"),
    ("DROP GRAPH <urn:sg:acme:bundle>", "sparql.not-select"),
    ("SELECT WHERE {{{ not sparql", "sparql.not-select"),
    ("SELECT ?s WHERE { GRAPH <urn:sg:acme:bundle> { ?s ?p ?o FILTER(<http://example.org/fn>(?o)) } }", "sparql.function"),
])
def test_unsupported_query_shapes_are_rejected_and_audited(world, q, reason):
    store, audit, gate = world
    err = denied(gate, principal(), q)
    assert err.decision == "REJECT" and err.reason == reason
    assert entries(audit)[-1]["payload"]["reason"] == reason
    assert store.triples("urn:sg:acme:bundle") == 2  # nothing was written or dropped


def test_oversized_query_is_rejected(world):
    _, _, gate = world
    q = "SELECT ?s WHERE { GRAPH <urn:sg:acme:bundle> { ?s ?p ?o } } #" + "x" * 9000
    assert denied(gate, principal(), q).reason == "sparql.too-large"


# ---- policy -------------------------------------------------------------------------------------
def test_standard_role_escalates_and_gets_no_rows(world):
    _, audit, gate = world
    err = denied(gate, principal(roles=("analyst",)), "SELECT ?s WHERE { GRAPH <urn:sg:acme:bundle> { ?s ?p ?o } }")
    assert err.decision == "ESCALATE" and err.reason == "sparql.policy"
    assert entries(audit)[-1]["payload"]["decision"] == "ESCALATE"


def test_caller_with_no_known_role_is_rejected(world):
    _, _, gate = world
    for roles in ((), ("guest",)):
        err = denied(gate, principal(roles=roles), "SELECT ?s WHERE { GRAPH <urn:sg:acme:bundle> { ?s ?p ?o } }")
        assert err.decision == "REJECT" and err.reason == "sparql.policy"


# ---- paging, limits, fail-closed ----------------------------------------------------------------
def test_paging_limit_and_offset_and_truncation_flag(world):
    store, _, gate = world
    store.put_graph("urn:sg:acme:big", "@prefix ex: <urn:ex:> . " + " ".join(f"ex:n{i} ex:i {i} ." for i in range(30)))
    q = "SELECT ?s WHERE { GRAPH <urn:sg:acme:big> { ?s <urn:ex:i> ?i } } ORDER BY ?i"
    page = gate.select(principal(), q, limit=10)
    assert len(page.rows) == 10 and page.truncated is True
    nxt = gate.select(principal(), q, limit=10, offset=10)
    assert nxt.rows[0] != page.rows[0] and len(nxt.rows) == 10
    last = gate.select(principal(), q, limit=10, offset=25)
    assert len(last.rows) == 5 and last.truncated is False


def test_row_cap_applies_even_without_a_limit_argument(world):
    store, _, _ = world
    store.put_graph("urn:sg:acme:big", "@prefix ex: <urn:ex:> . " + " ".join(f"ex:n{i} ex:i {i} ." for i in range(30)))
    gate = SparqlGate(store, world[1], max_rows=7)
    res = gate.select(principal(), "SELECT ?s WHERE { GRAPH <urn:sg:acme:big> { ?s <urn:ex:i> ?i } }")
    assert len(res.rows) == 7 and res.truncated is True


@pytest.mark.parametrize("kw", [{"limit": 0}, {"limit": -1}, {"offset": -1}, {"limit": 10**9}])
def test_bad_paging_arguments_are_rejected(world, kw):
    _, _, gate = world
    with pytest.raises(ValueError):
        select_own(gate, **kw)


def test_if_the_audit_write_fails_nothing_is_executed(world):
    store, audit, _ = world

    class BrokenAudit:
        def append(self, *a, **k):
            raise OSError("disk full")

    ran = []
    real = store.query
    store.query = lambda q: ran.append(q) or real(q)  # type: ignore[method-assign]
    gate = SparqlGate(store, BrokenAudit())
    with pytest.raises(OSError):
        select_own(gate)
    assert ran == []


def test_gate_requires_an_audit_log():
    with pytest.raises(ValueError):
        SparqlGate(RdfLibStore(), None)  # type: ignore[arg-type]
