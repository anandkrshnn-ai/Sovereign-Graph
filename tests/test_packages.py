from datetime import datetime, timedelta, timezone

import httpx
import pytest

from sovereign_duckdb_memory import MemoryStore
from sovereign_guardrails import AccessRequest, PolicyEngine
from sovereign_local_ai_bridge import LocalAIBridge, RemoteHostError
from sovereign_neo4j_graph import SCHEMA_STATEMENTS, GraphClient, InMemoryGraph
from sovereign_osi_adapter import (
    Dataset,
    FieldDef,
    Metric,
    Relationship,
    SemanticModel,
    check_answerable,
    fingerprint,
    validate_joins,
)

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


# ---- duckdb-memory ----
def test_bitemporal_versions_and_asof():
    s = MemoryStore()
    v1 = s.upsert("acct:1", "account", {"limit": 100}, valid_from=T0, now=T0)
    assert s.upsert("acct:1", "account", {"limit": 100}, now=T0 + timedelta(days=1)) is None  # idempotent
    v2 = s.upsert("acct:1", "account", {"limit": 200}, valid_from=T0 + timedelta(days=10), now=T0 + timedelta(days=10))
    assert v1 != v2
    assert s.current("acct:1")["attributes"] == {"limit": 200}
    assert s.as_of("acct:1", T0 + timedelta(days=5))["attributes"] == {"limit": 100}
    assert s.as_of("acct:1", T0 + timedelta(days=11))["attributes"] == {"limit": 200}
    assert len(s.history("acct:1")) == 2
    # correction: on day 20 we learn the limit from day 10 was really 250
    assert s.correct("acct:1", {"limit": 250}, now=T0 + timedelta(days=20)) is not None
    assert s.current("acct:1")["attributes"] == {"limit": 250}
    assert s.as_of("acct:1", T0 + timedelta(days=11))["attributes"] == {"limit": 250}
    assert s.as_of("acct:1", T0 + timedelta(days=11), tx_at=T0 + timedelta(days=15))["attributes"] == {"limit": 200}
    assert s.as_of("acct:1", T0 + timedelta(days=5), tx_at=T0 + timedelta(days=15))["attributes"] == {"limit": 100}
    assert len(s.history("acct:1")) == 3
    assert s.correct("nope", {}) is None


def test_duckdb_freshness_decay():
    s = MemoryStore()
    s.upsert("e", "t", {"a": 1}, half_life_seconds=86400, now=T0)
    assert s.freshness("e", now=T0) == pytest.approx(1.0)
    assert s.freshness("e", now=T0 + timedelta(days=1)) == pytest.approx(0.5)
    assert s.freshness("missing") is None


# ---- neo4j-graph ----
def test_neo4j_schema_and_client_with_fake_driver():
    calls = []

    class Rec:
        def data(self):
            return {}

    class Sess:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def run(self, q, **p):
            calls.append(q)
            return [Rec()]

    class Drv:
        def session(self, database=None): return Sess()
        def close(self): pass

    c = GraphClient(driver=Drv())
    assert c.apply_schema() == len(SCHEMA_STATEMENTS) == len(calls)
    assert all("IF NOT EXISTS" in q for q in calls)


def test_policy_governed_traversal():
    eng = PolicyEngine()
    g = InMemoryGraph()
    g.add_node("a")
    g.add_node("b", ["public"])
    g.add_node("c", ["finance.sensitive"])
    g.add_node("d", ["hr.secret.sensitive"])
    g.add_node("e")
    for src, dst in [("a", "b"), ("a", "c"), ("b", "e"), ("c", "e")]:
        g.add_edge(src, "REL", dst)
    g.add_edge("a", "REL", "d")

    def authorize(role):
        return lambda n: eng.evaluate(AccessRequest(roles=[role], action="traverse", resource_tags=n.tags)).decision

    res = g.traverse("a", authorize("analyst"))
    assert res.visited == ["b", "e"] and res.escalated == ["c", "d"] and res.rejected_count is None
    res = g.traverse("a", authorize("guest"))
    assert res.visited == ["b"]  # guest sees only the public node; untagged/sensitive nodes are pruned
    assert res.rejected_count is None and res.escalated == []  # nothing about hidden nodes leaks
    assert g.traverse("a", authorize("guest"), debug=True).rejected_count >= 2  # explicit admin/debug opt-in
    assert g.traverse("a", authorize("admin"), max_hops=1).visited == ["b", "c", "d"]
    assert g.traverse("zzz", authorize("admin")).visited == []


# ---- osi-adapter ----
def model():
    return SemanticModel(
        name="sales",
        datasets=[
            Dataset(name="orders", primary_key=["id"], fields=[FieldDef(name="id", type="int"),
                    FieldDef(name="customer_id", type="int"), FieldDef(name="amount", type="float")]),
            Dataset(name="customers", primary_key=["id"], fields=[FieldDef(name="id", type="int"),
                    FieldDef(name="region")]),
        ],
        metrics=[Metric(name="revenue", expression="SUM(amount)", dataset="orders", certified=True, certified_by="steward"),
                 Metric(name="draft", expression="COUNT(*)", dataset="orders")],
        relationships=[Relationship(name="o_c", from_dataset="orders", from_field="customer_id",
                                    to_dataset="customers", to_field="id")],
    )


def test_fingerprint_is_order_independent():
    a = model()
    b = model()
    b.datasets.reverse()
    b.datasets[0].fields.reverse()
    b.metrics.reverse()
    assert fingerprint(a) == fingerprint(b)
    b.metrics[0].expression = "AVG(amount)"
    assert fingerprint(a) != fingerprint(b)


def test_join_validation():
    assert validate_joins(model()) == []
    m = model()
    m.relationships[0].to_field = "nope"
    assert "not found" in validate_joins(m)[0]
    m = model()
    m.datasets[1].fields[0].type = "string"
    assert "type mismatch" in validate_joins(m)[0]


def test_check_answerable():
    m = model()
    assert check_answerable(m, ["revenue"], ["customers.region"])["answerable"] is True
    r = check_answerable(m, ["draft"])
    assert not r["answerable"] and "not steward-certified" in r["reasons"][0]
    assert not check_answerable(m, ["ghost"])["answerable"]
    assert not check_answerable(m, ["revenue"], ["customers.nope"])["answerable"]
    assert check_answerable(m, ["draft"], require_certified=False)["answerable"]


# ---- local-ai-bridge ----
def test_bridge_redacts_pii_and_audits(tmp_path):
    from sovereign_guardrails import AuditLog
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        import json
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"choices": [{"message": {"content": "hi"}}]})

    log = AuditLog(tmp_path / "a.jsonl")
    b = LocalAIBridge(model="m", audit=log, transport=httpx.MockTransport(handler))
    assert b.chat([{"role": "user", "content": "my ssn is 123-45-6789"}]) == "hi"
    assert "123-45-6789" not in str(seen["body"]) and "[REDACTED:SSN]" in str(seen["body"])
    assert log.read()[0]["payload"]["pii_redactions"] == 1
    assert log.verify_chain().valid


def test_bridge_refuses_remote_host():
    with pytest.raises(RemoteHostError):
        LocalAIBridge(base_url="https://api.example.com/v1")
    LocalAIBridge(base_url="https://api.example.com/v1", allow_remote=True)
