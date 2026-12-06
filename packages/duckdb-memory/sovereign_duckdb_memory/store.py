"""Bitemporal, local-first memory store on DuckDB.

Semantics
---------
* ``valid_from/valid_to``: when the fact is true in the world. A *change in the world* (``upsert``)
  closes the old version's ``valid_to``; the old row stays believed (``tx_to`` NULL).
* ``tx_from/tx_to``: when the database believed it. A *correction* (``correct``) retires the wrong
  row by setting its ``tx_to`` and inserts a replacement with the same valid interval, so history is
  never destroyed and "what did we believe on day X" stays answerable.
* ``upsert`` is idempotent: if the current version has the same content hash, nothing changes.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Optional

import duckdb

from .schema import DDL


def _utc(dt: Optional[datetime]) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def content_hash(entity_type: str, attributes: dict) -> str:
    blob = json.dumps({"t": entity_type, "a": attributes}, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


class MemoryStore:
    def __init__(self, path: str = ":memory:"):
        self.con = duckdb.connect(path)
        self.con.execute("SET TimeZone='UTC'")
        self.con.execute(DDL)

    def close(self) -> None:
        self.con.close()

    def upsert(self, entity_id: str, entity_type: str, attributes: dict[str, Any], *,
               valid_from: Optional[datetime] = None, tags: Optional[list[str]] = None,
               source: Optional[str] = None, half_life_seconds: float = 259200.0,
               now: Optional[datetime] = None) -> Optional[int]:
        """Insert a new version; supersede the current one. Returns version_id, or None if unchanged."""
        now_ts = _utc(now)
        vf = _utc(valid_from) if valid_from else now_ts
        h = content_hash(entity_type, attributes)
        cur = self.con.execute(
            "SELECT version_id, content_hash FROM entity_versions WHERE entity_id=? AND tx_to IS NULL AND valid_to IS NULL",
            [entity_id]).fetchone()
        if cur and cur[1] == h:
            return None
        if cur:
            self.con.execute("UPDATE entity_versions SET valid_to=? WHERE version_id=?", [vf, cur[0]])
        row = self.con.execute(
            """INSERT INTO entity_versions (entity_id, entity_type, attributes, tags, source, content_hash,
                   valid_from, tx_from, half_life_seconds)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING version_id""",
            [entity_id, entity_type, json.dumps(attributes, default=str), tags or [], source, h, vf, now_ts,
             half_life_seconds]).fetchone()
        return int(row[0])

    def correct(self, entity_id: str, attributes: dict[str, Any], *, now: Optional[datetime] = None,
                source: Optional[str] = None) -> Optional[int]:
        """Correct the *current* version (we were wrong): retire it in transaction time, keep its valid interval."""
        now_ts = _utc(now)
        cur = self.con.execute(
            "SELECT version_id, entity_type, valid_from, tags, half_life_seconds FROM entity_versions "
            "WHERE entity_id=? AND tx_to IS NULL AND valid_to IS NULL", [entity_id]).fetchone()
        if not cur:
            return None
        h = content_hash(cur[1], attributes)
        self.con.execute("UPDATE entity_versions SET tx_to=? WHERE version_id=?", [now_ts, cur[0]])
        row = self.con.execute(
            """INSERT INTO entity_versions (entity_id, entity_type, attributes, tags, source, content_hash,
                   valid_from, tx_from, half_life_seconds)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING version_id""",
            [entity_id, cur[1], json.dumps(attributes, default=str), cur[3], source, h, cur[2], now_ts, cur[4]]).fetchone()
        return int(row[0])

    def _row(self, r) -> dict:
        cols = ["version_id", "entity_id", "entity_type", "attributes", "tags", "source", "valid_from",
                "valid_to", "tx_from", "tx_to"]
        d = dict(zip(cols, r))
        d["attributes"] = json.loads(d["attributes"]) if isinstance(d["attributes"], str) else d["attributes"]
        return d

    _SELECT = ("SELECT version_id, entity_id, entity_type, attributes::VARCHAR, tags, source, valid_from, valid_to, "
               "tx_from, tx_to FROM entity_versions")

    def current(self, entity_id: str) -> Optional[dict]:
        r = self.con.execute(self._SELECT + " WHERE entity_id=? AND tx_to IS NULL AND valid_to IS NULL", [entity_id]).fetchone()
        return self._row(r) if r else None

    def as_of(self, entity_id: str, valid_at: datetime, tx_at: Optional[datetime] = None) -> Optional[dict]:
        """What did we believe at ``tx_at`` (default: now) was true at ``valid_at``?"""
        v = _utc(valid_at)
        tx = _utc(tx_at)
        r = self.con.execute(
            self._SELECT + """ WHERE entity_id=? AND valid_from <= ? AND (valid_to IS NULL OR valid_to > ?)
                 AND tx_from <= ? AND (tx_to IS NULL OR tx_to > ?) ORDER BY version_id DESC LIMIT 1""",
            [entity_id, v, v, tx, tx]).fetchone()
        return self._row(r) if r else None

    def history(self, entity_id: str) -> list[dict]:
        rows = self.con.execute(self._SELECT + " WHERE entity_id=? ORDER BY version_id", [entity_id]).fetchall()
        return [self._row(r) for r in rows]

    def freshness(self, entity_id: str, now: Optional[datetime] = None) -> Optional[float]:
        """Decay score 0.5 ** (age/half_life) of the current version, computed in SQL (age from tx_from)."""
        r = self.con.execute(
            """SELECT pow(0.5, greatest(epoch(?::TIMESTAMPTZ) - epoch(tx_from), 0) / half_life_seconds)
               FROM entity_versions WHERE entity_id=? AND tx_to IS NULL AND valid_to IS NULL""",
            [_utc(now), entity_id]).fetchone()
        return float(r[0]) if r else None
