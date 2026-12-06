"""Thin Neo4j client. The driver is imported lazily so the package imports without a server."""
from __future__ import annotations

import os
import uuid
from typing import Any, Optional

from .schema import CLOSE_CURRENT, CREATE_VERSION, FRESH_NEIGHBORS, RELATE, SCHEMA_STATEMENTS


class GraphClient:
    def __init__(self, uri: Optional[str] = None, user: Optional[str] = None, password: Optional[str] = None,
                 database: Optional[str] = None, driver: Any = None):
        self.database = database or os.getenv("NEO4J_DATABASE", "neo4j")
        if driver is not None:
            self._driver = driver
        else:
            from neo4j import GraphDatabase  # lazy import

            self._driver = GraphDatabase.driver(
                uri or os.getenv("NEO4J_URI", "bolt://localhost:7687"),
                auth=(user or os.getenv("NEO4J_USER", "neo4j"), password or os.getenv("NEO4J_PASSWORD", "")),
            )

    def close(self) -> None:
        self._driver.close()

    def run(self, cypher: str, **params: Any) -> list[dict]:
        with self._driver.session(database=self.database) as s:
            return [r.data() for r in s.run(cypher, **params)]

    def apply_schema(self) -> int:
        for stmt in SCHEMA_STATEMENTS:
            self.run(stmt)
        return len(SCHEMA_STATEMENTS)

    def fresh_neighbors(self, entity_id: str, now_iso: str, min_score: float = 0.1) -> list[dict]:
        return self.run(FRESH_NEIGHBORS, entity_id=entity_id, now=now_iso, min_score=min_score)

    def relate(self, src: str, predicate: str, dst: str) -> bool:
        """Create (idempotently) ``(src)-[:RELATES {predicate}]->(dst)``; False if either entity is missing."""
        return bool(self.run(RELATE, src=src, dst=dst, predicate=predicate))

    def upsert_version(self, entity_id: str, entity_type: str, attributes_json: str, content_hash: str,
                       valid_from: str, tx_from: str, tags: Optional[list[str]] = None,
                       half_life_seconds: float = 259200.0) -> Optional[str]:
        """Idempotently add a new entity version (closing the previous one) in a single transaction.

        Returns the new version_id, or None when the current version already has this content hash.
        Exercised against a live Neo4j by tests/integration/test_neo4j_live.py (CI neo4j job).
        """
        version_id = uuid.uuid4().hex
        with self._driver.session(database=self.database) as s:
            def work(tx):
                tx.run(CLOSE_CURRENT, entity_id=entity_id, content_hash=content_hash,
                       valid_from=valid_from, tx_from=tx_from).consume()
                rec = tx.run(CREATE_VERSION, entity_id=entity_id, entity_type=entity_type, tags=tags or [],
                             version_id=version_id, attributes_json=attributes_json, content_hash=content_hash,
                             valid_from=valid_from, tx_from=tx_from, half_life_seconds=half_life_seconds).single()
                return rec["version_id"] if rec else None
            return s.execute_write(work)
