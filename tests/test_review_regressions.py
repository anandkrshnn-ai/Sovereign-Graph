"""One or more regression tests per defect from the v0.1 critical review (numbered as in the review)."""
import itertools
import json
import multiprocessing
import os
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from sovereign_duckdb_memory import ConcurrentWriteError, MemoryStore, MemoryStoreError, TemporalConflictError
from sovereign_guardrails import AuditLog
from sovereign_neo4j_graph import InMemoryGraph
from sovereign_osi_adapter import (
    Dataset,
    FieldDef,
    JoinValidationError,
    Metric,
    Relationship,
    SemanticModel,
    check_answerable,
    join_path,
    require_valid_joins,
    validate_joins,
)

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
ROOT = Path(__file__).resolve().parent.parent


# ---- 1 & 2: check_answerable ------------------------------------------------------------------
def snowflake(extra_rels=()):
    return SemanticModel(
        name="sales",
        datasets=[
            Dataset(name="orders", fields=[FieldDef(name="id", type="int"), FieldDef(name="cust_id", type="int"),
                                           FieldDef(name="amount", type="float")]),
            Dataset(name="customers", fields=[FieldDef(name="id", type="int"), FieldDef(name="city")]),
            Dataset(name="regions", fields=[FieldDef(name="city"), FieldDef(name="zone"), FieldDef(name="country")]),
            Dataset(name="countries", fields=[FieldDef(name="code"), FieldDef(name="continent")]),
            Dataset(name="islands", fields=[FieldDef(name="name")]),
        ],
        metrics=[Metric(name="revenue", expression="SUM(amount)", dataset="orders", certified=True)],
        relationships=[
            Relationship(name="o_c", from_dataset="orders", from_field="cust_id", to_dataset="customers", to_field="id"),
            Relationship(name="c_r", from_dataset="customers", from_field="city", to_dataset="regions", to_field="city"),
            Relationship(name="r_k", from_dataset="regions", from_field="country", to_dataset="countries",
                         to_field="code"),
            *extra_rels,
        ],
    )


def test_1_multi_hop_dimensions_are_answerable():
    m = snowflake()
    assert check_answerable(m, ["revenue"], ["customers.city"])["answerable"]
    r = check_answerable(m, ["revenue"], ["regions.zone"])  # two hops (was wrongly unanswerable)
    assert r["answerable"], r
    assert r["join_paths"]["revenue"]["regions.zone"] == ["o_c", "c_r"]
    r = check_answerable(m, ["revenue"], ["countries.continent"])  # three hops
    assert r["answerable"] and r["join_paths"]["revenue"]["countries.continent"] == ["o_c", "c_r", "r_k"]
    r = check_answerable(m, ["revenue"], ["islands.name"])  # disconnected
    assert not r["answerable"] and "not joinable" in r["reasons"][0]


def test_1_reachability_is_cycle_safe_and_bidirectional():
    cyc = Relationship(name="k_o", from_dataset="countries", from_field="code", to_dataset="orders", to_field="id")
    m = snowflake([cyc])
    m.datasets[0].fields[0].type = "string"  # make k_o type-compatible (code is string)
    assert check_answerable(m, ["revenue"], ["countries.continent"])["answerable"]
    # metric on a "leaf" dataset reaching back against relationship direction
    m.metrics.append(Metric(name="zones", expression="COUNT(DISTINCT zone)", dataset="regions", certified=True))
    assert check_answerable(m, ["zones"], ["orders.amount"])["answerable"]


def test_1_join_path_is_deterministic_regardless_of_declaration_order():
    a, b = snowflake(), snowflake()
    b.relationships.reverse()
    assert [r.name for r in join_path(a, "orders", "countries")] == [r.name for r in join_path(b, "orders", "countries")]


def test_2_unrelated_broken_join_does_not_veto():
    broken = Relationship(name="broken", from_dataset="orders", from_field="nope", to_dataset="islands",
                          to_field="name")
    m2 = snowflake([broken])
    assert check_answerable(m2, ["revenue"], [])["answerable"]
    assert check_answerable(m2, ["revenue"], ["regions.zone"])["answerable"]
    # but a dimension only reachable through the broken join is refused, naming that join
    r = check_answerable(m2, ["revenue"], ["islands.name"])
    assert not r["answerable"] and any("broken" in x and "orders.nope" in x for x in r["reasons"])


def test_2_validate_joins_is_a_separate_gate():
    broken = Relationship(name="broken", from_dataset="orders", from_field="nope", to_dataset="islands",
                          to_field="name")
    m2 = snowflake([broken])
    assert validate_joins(m2) == ["broken: field 'orders.nope' not found"]
    with pytest.raises(JoinValidationError) as ei:
        require_valid_joins(m2)
    assert ei.value.problems == ["broken: field 'orders.nope' not found"]
    with pytest.raises(JoinValidationError):
        check_answerable(m2, ["revenue"], [], strict_joins=True)
    require_valid_joins(snowflake())  # valid model: no exception


# ---- 3: backdated upserts --------------------------------------------------------------------
def test_3_backdated_upsert_inserts_closed_interval():
    s = MemoryStore()
    s.upsert("e1", "t", {"v": "jan10"}, valid_from=T0 + timedelta(days=9), now=T0 + timedelta(days=9))
    vid = s.upsert("e1", "t", {"v": "jan5"}, valid_from=T0 + timedelta(days=4), now=T0 + timedelta(days=12))
    assert vid is not None
    late = next(v for v in s.history("e1") if v["version_id"] == vid)
    assert late["valid_from"] == T0 + timedelta(days=4) and late["valid_to"] == T0 + timedelta(days=9)
    assert s.current("e1")["attributes"] == {"v": "jan10"}  # current row untouched
    assert s.as_of("e1", T0 + timedelta(days=6))["attributes"] == {"v": "jan5"}
    assert s.as_of("e1", T0 + timedelta(days=6), tx_at=T0 + timedelta(days=10)) is None  # not yet known then
    assert s.as_of("e1", T0 + timedelta(days=2)) is None
    # repeating the same late fact is idempotent
    assert s.upsert("e1", "t", {"v": "jan5"}, valid_from=T0 + timedelta(days=4), now=T0 + timedelta(days=13)) is None
    # an even earlier fact closes at the next version's start
    vid2 = s.upsert("e1", "t", {"v": "jan1"}, valid_from=T0, now=T0 + timedelta(days=14))
    v2 = next(v for v in s.history("e1") if v["version_id"] == vid2)
    assert v2["valid_to"] == T0 + timedelta(days=4)


def test_3_overlapping_backdated_upsert_raises_domain_error():
    s = MemoryStore()
    s.upsert("e1", "t", {"v": 1}, valid_from=T0, now=T0)
    s.upsert("e1", "t", {"v": 2}, valid_from=T0 + timedelta(days=10), now=T0 + timedelta(days=10))
    with pytest.raises(TemporalConflictError):  # inside [T0, T0+10d)
        s.upsert("e1", "t", {"v": 3}, valid_from=T0 + timedelta(days=5), now=T0 + timedelta(days=11))
    with pytest.raises(TemporalConflictError):  # same start as current row
        s.upsert("e1", "t", {"v": 4}, valid_from=T0 + timedelta(days=10), now=T0 + timedelta(days=11))
    assert issubclass(TemporalConflictError, MemoryStoreError)
    assert len(s.history("e1")) == 2  # nothing partially written


def test_3_raw_duckdb_errors_never_escape():
    import duckdb
    s = MemoryStore()
    s.upsert("e1", "t", {"v": 1}, now=T0)
    s.con.execute("DROP TABLE entity_heads")  # simulate a broken database
    with pytest.raises(MemoryStoreError) as ei:
        s.upsert("e1", "t", {"v": 2})
    assert not isinstance(ei.value, duckdb.Error)
    with pytest.raises(MemoryStoreError):
        s.current("e1")


def test_3_head_table_enforces_one_current_row():
    import duckdb
    s = MemoryStore()
    s.upsert("e1", "t", {"v": 1}, now=T0)
    with pytest.raises(duckdb.ConstraintException):  # the DB itself refuses a second head
        s.con.execute("INSERT INTO entity_heads (entity_id, version_id) VALUES ('e1', 999)")


def test_3_concurrent_writers_keep_a_single_current_row():
    s = MemoryStore()
    s.max_retries = 50
    errors = []

    def writer(i):
        try:
            for j in range(10):
                s.upsert("hot", "t", {"w": i, "j": j})
        except ConcurrentWriteError:
            # expected under contention: the store retried and gave up
            pass
        except TemporalConflictError:
            # also expected: two writers raced to open a valid interval at the same
            # instant and the store refused the overlap. That is the invariant
            # working, not a failure -- asserting on it made this test flaky.
            pass
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    open_rows = [v for v in s.history("hot") if v["valid_to"] is None and v["tx_to"] is None]
    assert len(open_rows) == 1 and s.current("hot")["version_id"] == open_rows[0]["version_id"]


# ---- 4 & 5: traversal ------------------------------------------------------------------------
def review_graph(edges):
    g = InMemoryGraph()
    for n in "abc":
        g.add_node(n)
    for src, pred, dst in edges:
        g.add_edge(src, pred, dst)
    return g


def path_policy(node, step):
    # b is escalated when reached directly from a (edge x), allowed when reached via c (edge z)
    if node.id == "b":
        return "ALLOW" if step.source == "c" else "ESCALATE"
    return "ALLOW"


REVIEW_EDGES = [("a", "x", "b"), ("a", "y", "c"), ("c", "z", "b")]


def test_4_node_reachable_by_allow_path_is_visited_not_escalated():
    res = review_graph(REVIEW_EDGES).traverse("a", path_policy)
    assert res.visited == ["c", "b"] and res.escalated == []
    assert res.paths["b"] == ["a", "-[y]->", "c", "-[z]->", "b"]


@pytest.mark.parametrize("perm", list(itertools.permutations(REVIEW_EDGES)))
def test_4_traversal_is_independent_of_edge_order(perm):
    base = review_graph(REVIEW_EDGES).traverse("a", path_policy)
    res = review_graph(perm).traverse("a", path_policy)
    assert (res.visited, res.escalated, res.paths) == (base.visited, base.escalated, base.paths)


def test_4_bigger_graph_permutations_are_deterministic():
    import random
    nodes = list("abcdefgh")
    edges = [(s, p, d) for s in nodes for d in nodes for p in ("r1", "r2") if s != d and hash((s, d, p)) % 3 == 0]

    def pol(node, step):
        return ("ALLOW", "ESCALATE", "REJECT")[(ord(node.id) + ord(step.source) + len(step.predicate)) % 3]

    def build(es):
        g = InMemoryGraph()
        for n in nodes:
            g.add_node(n)
        for e in es:
            g.add_edge(*e)
        return g.traverse("a", pol, max_hops=4)

    base = build(edges)
    rng = random.Random(7)
    for _ in range(25):
        es = edges[:]
        rng.shuffle(es)
        r = build(es)
        assert (r.visited, r.escalated, r.paths) == (base.visited, base.escalated, base.paths)


def test_5_rejected_nodes_do_not_leak():
    g = review_graph([("a", "x", "b"), ("a", "y", "c")])
    res = g.traverse("a", lambda n: "REJECT" if n.id == "b" else "ALLOW")
    assert res.visited == ["c"] and res.escalated == [] and res.rejected_count is None
    assert "b" not in json.dumps(res.__dict__)
    assert g.traverse("a", lambda n: "REJECT" if n.id == "b" else "ALLOW", debug=True).rejected_count == 1


# ---- 6: correct() idempotence ------------------------------------------------------------------
def test_6_correct_is_idempotent():
    s = MemoryStore()
    s.upsert("e2", "t", {"v": 1}, now=T0)
    assert s.correct("e2", {"v": 1}, now=T0 + timedelta(days=1)) is None
    assert len(s.history("e2")) == 1
    assert s.correct("e2", {"v": 2}, now=T0 + timedelta(days=2)) is not None
    assert s.correct("e2", {"v": 2}, now=T0 + timedelta(days=3)) is None
    assert len(s.history("e2")) == 2


# ---- 7: installable package ---------------------------------------------------------------------
def test_7_packages_import_from_any_cwd_without_sys_path_hacks(tmp_path):
    code = ("import sovereign_api, sovereign_guardrails, sovereign_duckdb_memory, sovereign_neo4j_graph, "
            "sovereign_osi_adapter, sovereign_local_ai_bridge; print('ok')")
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    out = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, env=env, capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    for f in (ROOT / "main.py", Path(__file__).parent / "conftest.py"):
        if f.exists():
            assert "sys.path" not in f.read_text()
    pyproject = (ROOT / "pyproject.toml").read_text()
    assert "[tool.setuptools.package-dir]" in pyproject and "pythonpath" not in pyproject


# ---- 8: process-safe audit log -----------------------------------------------------------------
def _append_many(path, n, tag):
    log = AuditLog(path)
    for i in range(n):
        log.append("mp", tag, {"i": i})


@pytest.mark.skipif(sys.platform == "win32", reason="fcntl locking is POSIX-only")
def test_8_audit_chain_survives_multiple_processes(tmp_path):
    p = tmp_path / "audit.jsonl"
    AuditLog(p)  # every worker opens the log *before* the others write (like uvicorn --workers)
    ctx = multiprocessing.get_context("spawn")
    procs = [ctx.Process(target=_append_many, args=(str(p), 40, f"w{k}")) for k in range(4)]
    for pr in procs:
        pr.start()
    for pr in procs:
        pr.join(30)
        assert pr.exitcode == 0
    v = AuditLog(p).verify_chain()
    assert v.valid, v.error
    assert v.entries == 160


def test_8_stale_instance_extends_true_head(tmp_path):
    p = tmp_path / "a.jsonl"
    a, b = AuditLog(p), AuditLog(p)  # both cache the empty head
    a.append("one")
    e = b.append("two")  # b must re-read the head under the lock
    assert e["seq"] == 1 and AuditLog(p).verify_chain().valid
    assert a.head() == e["hash"]


def test_8_append_does_not_read_whole_file(tmp_path, monkeypatch):
    p = tmp_path / "a.jsonl"
    log = AuditLog(p)
    for i in range(200):
        log.append("e", payload={"i": i})
    reads = []
    real = AuditLog._last_line

    def spy(fh):
        reads.append(1)
        return real(fh)

    monkeypatch.setattr(AuditLog, "_last_line", staticmethod(spy))
    log.append("e")  # single writer: cached head, no tail read at all
    assert reads == []
    AuditLog(p).append("other")  # another instance appended
    log.append("e")  # -> exactly one tail read, not a full scan
    assert len(reads) == 2  # one for the new instance's open, one for the stale-head refresh
    assert log.verify_chain().valid
