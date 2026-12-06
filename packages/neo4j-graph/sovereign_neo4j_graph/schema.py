"""Neo4j schema (constraints/indexes) and parameterised Cypher (see docs/phase1-temporal-freshness.md)."""

SCHEMA_STATEMENTS = [
    "CREATE CONSTRAINT entity_id_unique IF NOT EXISTS FOR (e:Entity) REQUIRE e.entity_id IS UNIQUE",
    "CREATE CONSTRAINT version_id_unique IF NOT EXISTS FOR (v:EntityVersion) REQUIRE v.version_id IS UNIQUE",
    "CREATE INDEX version_valid_from IF NOT EXISTS FOR (v:EntityVersion) ON (v.valid_from)",
    "CREATE INDEX version_tx_to IF NOT EXISTS FOR (v:EntityVersion) ON (v.tx_to)",
    "CREATE INDEX entity_tags IF NOT EXISTS FOR (e:Entity) ON (e.tags)",
]

# Version upsert is two statements run in ONE transaction (see GraphClient.upsert_version).
# 1) Close the current version (in VALID time only) if its content differs. A change in the world does not
#    retire the old row in transaction time -- it stays believed for its interval (same semantics as the
#    DuckDB store). Params: entity_id, content_hash, valid_from, tx_from (tx_from kept for API stability).
CLOSE_CURRENT = """
MATCH (:Entity {entity_id: $entity_id})-[c:CURRENT]->(old:EntityVersion)
WHERE old.content_hash <> $content_hash
DELETE c
SET old.valid_to = datetime($valid_from)
RETURN old.version_id AS closed_version
"""

# 2) Create the new version unless an identical current one exists (idempotent).
#    Params: entity_id, entity_type, tags, version_id, attributes_json, content_hash, valid_from, tx_from,
#    half_life_seconds.
CREATE_VERSION = """
MERGE (e:Entity {entity_id: $entity_id})
  ON CREATE SET e.entity_type = $entity_type
SET e.tags = $tags
WITH e
WHERE NOT EXISTS { MATCH (e)-[:CURRENT]->(:EntityVersion) }
CREATE (v:EntityVersion {version_id: $version_id, attributes: $attributes_json, content_hash: $content_hash,
        valid_from: datetime($valid_from), tx_from: datetime($tx_from),
        half_life_seconds: $half_life_seconds})
CREATE (e)-[:HAS_VERSION]->(v)
CREATE (e)-[:CURRENT]->(v)
RETURN v.version_id AS version_id
"""

# Directed, typed relationship between two existing entities (idempotent). Params: src, dst, predicate.
RELATE = """
MATCH (a:Entity {entity_id: $src}), (b:Entity {entity_id: $dst})
MERGE (a)-[r:RELATES {predicate: $predicate}]->(b)
RETURN type(r) AS rel
"""

# Freshness-ranked neighbours with a freshness floor. Parameters: entity_id, min_score, now.
FRESH_NEIGHBORS = """
MATCH (e:Entity {entity_id: $entity_id})-[r:RELATES]->(n:Entity)-[:CURRENT]->(v:EntityVersion)
WITH n, r, v, 0.5 ^ (duration.inSeconds(v.tx_from, datetime($now)).seconds / v.half_life_seconds) AS freshness
WHERE freshness >= $min_score
RETURN n.entity_id AS entity_id, n.tags AS tags, type(r) AS rel, r.predicate AS predicate, freshness
ORDER BY freshness DESC
"""
