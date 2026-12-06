# Phase 1 — Temporal Versioning & Freshness Decay

Goal: every fact in Sovereign Graph knows **when it was true**, **when we learned it**, and **how much to trust it now**.
Reference code: `packages/duckdb-memory`, `packages/neo4j-graph`, `packages/guardrails/sovereign_guardrails/freshness.py`.

## 1. Time model

| Axis | Columns | Meaning |
|---|---|---|
| Valid time | `valid_from`, `valid_to` | Interval in which the fact holds in the real world. `valid_to IS NULL` = open-ended |
| Transaction time | `tx_from`, `tx_to` | Interval in which the database believed the row. `tx_to IS NULL` = current belief |

Rules:
1. **World change** (`upsert`): set old row `valid_to = new.valid_from`; insert new row. Old row stays believed.
2. **Correction** (`correct`): set wrong row `tx_to = now`; insert replacement with the *same* `valid_from`, `tx_from = now`.
3. **Idempotence**: if the current row's `content_hash` equals the incoming hash, do nothing (both `upsert` and
   `correct`).
4. **Late-arriving facts**: an `upsert` whose `valid_from` precedes every believed version is inserted as a closed
   interval `[valid_from, next_version.valid_from)`. A `valid_from` that falls inside an existing believed interval, or
   equals the current row's start, is a genuine overlap and raises `TemporalConflictError` (HTTP 409): revising what
   was true in an interval is a correction, not a world change.
5. **One current row per entity** (`tx_to IS NULL AND valid_to IS NULL`). DuckDB has no partial unique indexes, so the
   invariant is enforced by `entity_heads(entity_id PRIMARY KEY, version_id)`: creating the first version inserts the
   head (the primary key stops two writers both doing so), every supersede or correction is a compare-and-swap on
   `version_id` inside the same transaction, and losing writers retry or get `ConcurrentWriteError`.
6. Rows are never updated in place except to close `valid_to` / `tx_to`; nothing is deleted.
7. All timestamps are UTC (`TIMESTAMPTZ`). Raw DuckDB errors are mapped to `MemoryStoreError`.

## 2. DuckDB schema

```sql
CREATE SEQUENCE IF NOT EXISTS sg_version_seq START 1;

CREATE TABLE IF NOT EXISTS entity_versions (
    version_id        BIGINT PRIMARY KEY DEFAULT nextval('sg_version_seq'),
    entity_id         VARCHAR NOT NULL,
    entity_type       VARCHAR NOT NULL,
    attributes        JSON NOT NULL,
    tags              VARCHAR[] DEFAULT [],
    source            VARCHAR,
    content_hash      VARCHAR NOT NULL,            -- sha256(canonical(type, attributes))
    valid_from        TIMESTAMPTZ NOT NULL,
    valid_to          TIMESTAMPTZ,
    tx_from           TIMESTAMPTZ NOT NULL,
    tx_to             TIMESTAMPTZ,
    half_life_seconds DOUBLE DEFAULT 259200,       -- 3 days
    CHECK (valid_to IS NULL OR valid_to >= valid_from),
    CHECK (tx_to IS NULL OR tx_to >= tx_from)
);
CREATE INDEX IF NOT EXISTS idx_ev_entity ON entity_versions(entity_id, tx_to, valid_to);

-- One current row per entity (see rule 5)
CREATE TABLE IF NOT EXISTS entity_heads (
    entity_id   VARCHAR PRIMARY KEY,
    version_id  BIGINT NOT NULL
);
```

### Queries

```sql
-- Current belief about now (via the head pointer)
SELECT v.* FROM entity_versions v JOIN entity_heads h ON h.version_id = v.version_id WHERE h.entity_id = ?;

-- Bitemporal as-of: what did we believe at :tx about the state at :valid?
SELECT * FROM entity_versions
WHERE entity_id = ? AND valid_from <= :valid AND (valid_to IS NULL OR valid_to > :valid)
  AND tx_from <= :tx AND (tx_to IS NULL OR tx_to > :tx)
ORDER BY version_id DESC LIMIT 1;

-- Freshness score of current rows (age measured from tx_from)
SELECT entity_id,
       pow(0.5, greatest(epoch(now()) - epoch(tx_from), 0) / half_life_seconds) AS freshness
FROM entity_versions WHERE tx_to IS NULL AND valid_to IS NULL
ORDER BY freshness ASC;                               -- stalest first (steward review queue)

-- Full audit of what changed
SELECT entity_id, version_id, valid_from, valid_to, tx_from, tx_to
FROM entity_versions WHERE entity_id = ? ORDER BY version_id;
```

## 3. Neo4j schema

Model: `(:Entity)-[:HAS_VERSION]->(:EntityVersion)` for full history and `(:Entity)-[:CURRENT]->(:EntityVersion)`
as a fast pointer to the current version. Domain edges between entities: `(:Entity)-[:RELATES {predicate}]->(:Entity)`.

```cypher
CREATE CONSTRAINT entity_id_unique IF NOT EXISTS FOR (e:Entity) REQUIRE e.entity_id IS UNIQUE;
CREATE CONSTRAINT version_id_unique IF NOT EXISTS FOR (v:EntityVersion) REQUIRE v.version_id IS UNIQUE;
CREATE INDEX version_valid_from IF NOT EXISTS FOR (v:EntityVersion) ON (v.valid_from);
CREATE INDEX version_tx_to IF NOT EXISTS FOR (v:EntityVersion) ON (v.tx_to);
CREATE INDEX entity_tags IF NOT EXISTS FOR (e:Entity) ON (e.tags);
```

Version upsert (two statements, one transaction — `GraphClient.upsert_version`):

```cypher
// 1. close current (valid time only; the old row stays believed) if content changed
MATCH (:Entity {entity_id: $entity_id})-[c:CURRENT]->(old:EntityVersion)
WHERE old.content_hash <> $content_hash
DELETE c
SET old.valid_to = datetime($valid_from)

// 2. create the new version unless an identical current one exists
MERGE (e:Entity {entity_id: $entity_id}) ON CREATE SET e.entity_type = $entity_type
SET e.tags = $tags
WITH e WHERE NOT EXISTS { MATCH (e)-[:CURRENT]->(:EntityVersion) }
CREATE (v:EntityVersion {version_id: $version_id, attributes: $attributes_json, content_hash: $content_hash,
        valid_from: datetime($valid_from), tx_from: datetime($tx_from), half_life_seconds: $half_life_seconds})
CREATE (e)-[:HAS_VERSION]->(v), (e)-[:CURRENT]->(v)
```

Freshness-floor neighbour query:

```cypher
MATCH (e:Entity {entity_id: $entity_id})-[r:RELATES]->(n:Entity)-[:CURRENT]->(v:EntityVersion)
WITH n, r, 0.5 ^ (duration.inSeconds(v.tx_from, datetime($now)).seconds / v.half_life_seconds) AS freshness
WHERE freshness >= $min_score
RETURN n.entity_id, n.tags, r.predicate, freshness ORDER BY freshness DESC
```

> Status: the Cypher targets Neo4j 5.x and is exercised against a real `neo4j:5` by `tests/integration/test_neo4j_live.py`
> in CI. Correction semantics (`tx_to`) and late-arriving facts are implemented in DuckDB only, not yet in `GraphClient`.

## 4. Freshness decay

```
age    = max(now - last_updated, 0)
score  = 0.5 ^ (age / half_life)          # 1.0 fresh → 0.5 at one half-life → 0.25 at two …
status = STALE   if age > max_age or score < min_score
         AGING   if score < warn_score
         FRESH   otherwise
         UNKNOWN (treated stale) if last_updated is missing
```

Defaults (`FreshnessConfig`): `max_age = 7d`, `half_life = 3d`, `min_score = 0.1`, `warn_score = 0.5`.
Note that `min_score = 0.1` with a 3-day half-life trips at ≈ 10 days, so `max_age` is the binding limit by default;
tighten either per resource class (e.g. market data: `half_life = 1h`).

### How freshness is used
1. **Guardrails**: `stale = true` ⇒ `escalate-stale` rule ⇒ ESCALATE to a steward.
2. **Ranking**: multiply retrieval relevance by `score`; traversal drops neighbours under `min_score`.
3. **Review queue**: stalest-first query above.
4. **Answerability** (planned): `check_answerable` abstains when a required metric's inputs are stale.

### Implementation notes
- Compute scores at **read time**; never store a decayed score (it would itself go stale).
- Age is measured from `tx_from` in DuckDB (when we last learned/confirmed it). Provide a `touch`/re-verify operation
  (planned) that records a confirmation without changing content, resetting decay.
- Use per-type `half_life_seconds`; store it on the row so past scores stay reproducible.
- Pass `now` explicitly in tests and replay for determinism.

## 5. Migration path
1. Run `MemoryStore(path)` (creates DDL idempotently).
2. Backfill: insert existing rows with `valid_from = created_at`, `tx_from = import time`.
3. Run `GraphClient.apply_schema()` for Neo4j constraints.
4. Dual-write through the same `content_hash` so both stores agree.

## 6. Test coverage
`tests/test_packages.py::test_bitemporal_versions_and_asof`, `::test_duckdb_freshness_decay`,
`tests/test_review_regressions.py` (backdated upserts, overlaps, idempotent corrections, concurrent writers),
`tests/test_api_entities.py` (as-of / history / correct over HTTP), `tests/test_guardrails_freshness_audit.py`,
`tests/integration/test_neo4j_live.py` (live Neo4j).
