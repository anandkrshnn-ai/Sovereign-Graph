"""DuckDB DDL for bitemporal entity memory (see docs/phase1-temporal-freshness.md)."""

DDL = """
CREATE SEQUENCE IF NOT EXISTS sg_version_seq START 1;

CREATE TABLE IF NOT EXISTS entity_versions (
    version_id      BIGINT PRIMARY KEY DEFAULT nextval('sg_version_seq'),
    tenant_id       VARCHAR NOT NULL DEFAULT 'default',
    entity_id       VARCHAR NOT NULL,
    entity_type     VARCHAR NOT NULL,
    attributes      JSON NOT NULL,
    tags            VARCHAR[] DEFAULT [],
    source          VARCHAR,
    content_hash    VARCHAR NOT NULL,
    valid_from      TIMESTAMPTZ NOT NULL,          -- valid time: when the fact became true
    valid_to        TIMESTAMPTZ,                   -- NULL = still valid
    tx_from         TIMESTAMPTZ NOT NULL,          -- transaction time: when we learned it
    tx_to           TIMESTAMPTZ,                   -- NULL = current belief
    half_life_seconds DOUBLE DEFAULT 259200,       -- freshness decay half-life (3 days)
    CHECK (valid_to IS NULL OR valid_to >= valid_from),
    CHECK (tx_to IS NULL OR tx_to >= tx_from)
);

CREATE INDEX IF NOT EXISTS idx_ev_entity ON entity_versions(tenant_id, entity_id, tx_to, valid_to);

-- Exactly one *current* row (tx_to IS NULL AND valid_to IS NULL) per (tenant, entity).
-- DuckDB has no partial unique indexes, so the invariant is enforced by this head-pointer table:
-- its composite PRIMARY KEY stops two writers from both creating a first version, and every supersede is a
-- compare-and-swap on version_id inside the writer's transaction, so racing writers conflict
-- instead of both inserting a current row.
CREATE TABLE IF NOT EXISTS entity_heads (
    tenant_id       VARCHAR NOT NULL DEFAULT 'default',
    entity_id       VARCHAR NOT NULL,
    version_id      BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, entity_id)
);
"""
