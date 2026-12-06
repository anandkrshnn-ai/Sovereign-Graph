"""Integration tests for sovereign_neo4j_graph.GraphClient against a real Neo4j 5 server."""
import json
from datetime import datetime, timedelta, timezone

import pytest

pytestmark = pytest.mark.neo4j

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


def iso(dt):
    return dt.isoformat()


def test_schema_is_idempotent(neo4j_client):
    assert neo4j_client.apply_schema() == neo4j_client.apply_schema()
    names = {r["name"] for r in neo4j_client.run("SHOW CONSTRAINTS YIELD name RETURN name")}
    assert {"entity_id_unique", "version_id_unique"} <= names


def test_upsert_version_is_idempotent_and_supersedes(neo4j_client, ns):
    eid = ns + "acct"
    v1 = neo4j_client.upsert_version(eid, "account", json.dumps({"limit": 100}), "h1", iso(T0), iso(T0))
    assert v1 is not None
    assert neo4j_client.upsert_version(eid, "account", json.dumps({"limit": 100}), "h1",
                                       iso(T0 + timedelta(days=1)), iso(T0 + timedelta(days=1))) is None
    v2 = neo4j_client.upsert_version(eid, "account", json.dumps({"limit": 200}), "h2",
                                     iso(T0 + timedelta(days=10)), iso(T0 + timedelta(days=10)))
    assert v2 is not None and v2 != v1
    rows = neo4j_client.run(
        "MATCH (:Entity {entity_id: $e})-[:HAS_VERSION]->(v) "
        "RETURN v.version_id AS id, v.valid_to IS NULL AS open, v.tx_to IS NULL AS believed ORDER BY v.valid_from",
        e=eid)
    assert [r["id"] for r in rows] == [v1, v2]
    assert rows[0]["open"] is False and rows[1]["open"] is True
    assert all(r["believed"] for r in rows)  # a change in the world does not retire beliefs
    cur = neo4j_client.run("MATCH (:Entity {entity_id: $e})-[:CURRENT]->(v) RETURN v.version_id AS id", e=eid)
    assert [r["id"] for r in cur] == [v2]


def test_fresh_neighbors_ranked_and_floored(neo4j_client, ns):
    now = T0 + timedelta(days=3)
    for name, age_days in (("hub", 0), ("fresh", 0), ("old", 3), ("ancient", 30)):
        ts = iso(now - timedelta(days=age_days))
        neo4j_client.upsert_version(ns + name, "thing", "{}", f"h-{name}", ts, ts, half_life_seconds=86400.0)
    for name in ("fresh", "old", "ancient"):
        assert neo4j_client.relate(ns + "hub", "LINKS", ns + name)
    assert not neo4j_client.relate(ns + "hub", "LINKS", ns + "missing")
    res = neo4j_client.fresh_neighbors(ns + "hub", iso(now), min_score=0.1)
    assert [r["entity_id"] for r in res] == [ns + "fresh", ns + "old"]
    assert res[0]["freshness"] == pytest.approx(1.0) and res[1]["freshness"] == pytest.approx(0.125)
    assert res[0]["predicate"] == "LINKS"
