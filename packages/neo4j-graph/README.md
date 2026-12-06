# sovereign_neo4j_graph

Neo4j schema + client + policy-governed traversal.

* `SCHEMA_STATEMENTS`, `CLOSE_CURRENT`, `CREATE_VERSION`, `FRESH_NEIGHBORS` — Cypher (see phase-1 doc).
* `GraphClient` — lazy-imports the `neo4j` driver; reads `NEO4J_URI/USER/PASSWORD/DATABASE`; `apply_schema()`,
  `upsert_version()`, `fresh_neighbors()`.
* `InMemoryGraph.traverse(start, authorize, max_hops)` — reference semantics for governed traversal:
  ALLOW continues, ESCALATE is reported but not traversed through, REJECT is pruned (existence not leaked).

```python
from sovereign_guardrails import PolicyEngine, AccessRequest
from sovereign_neo4j_graph import InMemoryGraph
eng = PolicyEngine(); g = InMemoryGraph()
g.add_node("a"); g.add_node("b", ["public"]); g.add_edge("a", "KNOWS", "b")
g.traverse("a", lambda n: eng.evaluate(AccessRequest(roles=["analyst"], action="traverse", resource_tags=n.tags)).decision)
```
**Status:** Cypher is not yet exercised against a live Neo4j in CI.
