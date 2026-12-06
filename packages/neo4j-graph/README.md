# sovereign_neo4j_graph

Neo4j schema + client + policy-governed traversal.

* `SCHEMA_STATEMENTS`, `CLOSE_CURRENT`, `CREATE_VERSION`, `FRESH_NEIGHBORS` — Cypher (see phase-1 doc).
* `GraphClient` — lazy-imports the `neo4j` driver; reads `NEO4J_URI/USER/PASSWORD/DATABASE`; `apply_schema()`,
  `upsert_version()`, `relate()`, `fresh_neighbors()`. Exercised against a real `neo4j:5` by
  `tests/integration/test_neo4j_live.py` (CI job; locally: `docker compose up -d neo4j`, then
  `NEO4J_URI=bolt://localhost:7687 NEO4J_PASSWORD=sovereign-dev pytest -m neo4j`; skipped when unreachable).
* `InMemoryGraph.traverse(start, authorize, max_hops, debug=False)` — reference semantics for governed traversal,
  authorised **per path step** and independent of edge order: ALLOW continues; ESCALATE is reported only if no
  authorised path reaches the node; REJECT is pruned with no trace (`rejected_count` is `None` unless `debug=True`).
  `authorize` takes `(node)` or `(node, step)`; `step` carries the source, predicate, hop and provenance path.

```python
from sovereign_guardrails import PolicyEngine, AccessRequest
from sovereign_neo4j_graph import InMemoryGraph
eng = PolicyEngine(); g = InMemoryGraph()
g.add_node("a"); g.add_node("b", ["public"]); g.add_edge("a", "KNOWS", "b")
g.traverse("a", lambda n: eng.evaluate(AccessRequest(roles=["analyst"], action="traverse", resource_tags=n.tags)).decision)
```
**Status:** Cypher is not yet exercised against a live Neo4j in CI.
