"""Live-Neo4j fixtures. Tests marked ``@pytest.mark.neo4j`` skip cleanly unless NEO4J_URI is reachable.

Set ``SOVEREIGN_REQUIRE_NEO4J=1`` (as CI's neo4j job does) to turn a skip into a failure, so the
integration job can never pass by silently skipping.
"""
import os
import uuid

import pytest


def _unavailable(reason: str):
    if os.getenv("SOVEREIGN_REQUIRE_NEO4J") == "1":
        pytest.fail(f"Neo4j required but unavailable: {reason}")
    pytest.skip(f"Neo4j not available: {reason}")


@pytest.fixture(scope="session")
def neo4j_client():
    uri = os.getenv("NEO4J_URI")
    if not uri:
        _unavailable("NEO4J_URI is not set")
    try:
        from neo4j import GraphDatabase

        driver = GraphDatabase.driver(uri, auth=(os.getenv("NEO4J_USER", "neo4j"), os.getenv("NEO4J_PASSWORD", "")),
                                      connection_timeout=3)
        driver.verify_connectivity()
    except Exception as e:  # noqa: BLE001 - any connection problem means "skip"
        _unavailable(f"{uri} unreachable ({type(e).__name__})")
    from sovereign_neo4j_graph import GraphClient

    client = GraphClient(driver=driver)
    client.apply_schema()
    yield client
    client.close()


@pytest.fixture()
def ns(neo4j_client):
    """Unique entity-id prefix per test; everything created under it is deleted afterwards."""
    prefix = f"t{uuid.uuid4().hex[:10]}:"
    yield prefix
    neo4j_client.run(
        "MATCH (e:Entity) WHERE e.entity_id STARTS WITH $p "
        "OPTIONAL MATCH (e)-[:HAS_VERSION]->(v:EntityVersion) DETACH DELETE e, v", p=prefix)
