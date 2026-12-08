"""Bitemporal, local-first memory store on DuckDB.

Semantics
---------
* ``valid_from/valid_to``: when the fact is true in the world. A *change in the world* (``upsert``)
  closes the old version's ``valid_to``; the old row stays believed (``tx_to`` NULL).
* ``tx_from/tx_to``: when the database believed it. A *correction* (``correct``) retires the wrong
  row by setting its ``tx_to`` and inserts a replacement with the same valid interval, so history is
  never destroyed and "what did we believe on day X" stays answerable.
* ``upsert`` and ``correct`` are idempotent: identical content (same content hash) changes nothing
  and returns ``None``.
* Late-arriving facts: an ``upsert`` whose ``valid_from`` is *before* every believed version is
  stored as a closed interval ``[valid_from, next_version.valid_from)``. A ``valid_from`` that falls
  inside an existing believed interval (or equals the current row's start) is a genuine overlap and
  raises :class:`TemporalConflictError`; use ``correct`` to change what was true in that interval.

Errors
------
Raw DuckDB exceptions never escape: they are mapped to :class:`MemoryStoreError` subclasses
(:class:`TemporalConflictError`, :class:`ConcurrentWriteError`), which the API maps to 4xx.

Concurrency
-----------
Each call runs in its own DuckDB cursor and explicit transaction. The ``entity_heads`` table
(PRIMARY KEY on ``entity_id``) plus a compare-and-swap on the head's ``version_id`` guarantee one
current row per entity even with concurrent writers; a losing writer is retried a few times and
then gets :class:`ConcurrentWriteError`. (A DuckDB file can only be opened read-write by one
process, so cross-process writers are excluded by DuckDB itself.)
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Callable, Optional, TypeVar

import duckdb

from .schema import DDL

T = TypeVar("T")


class MemoryStoreError(Exception):
    """Base class for domain errors raised by :class:`MemoryStore`."""


class TemporalConflictError(MemoryStoreError):
    """The requested valid interval overlaps an existing believed version."""


class ConcurrentWriteError(MemoryStoreError):
    """Another writer changed the entity concurrently; the write was not applied (retry it)."""


def _utc(dt: Optional[datetime]) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def content_hash(entity_type: str, attributes: dict) -> str:
    blob = json.dumps({"t": entity_type, "a": attributes}, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


_INSERT = """INSERT INTO entity_versions (tenant_id, entity_id, entity_type, attributes, tags, source, content_hash,
                 valid_from, valid_to, tx_from, half_life_seconds)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING version_id"""


class MemoryStore:
    #: How many times a write that lost a race is retried before ConcurrentWriteError.
    max_retries = 5

    def __init__(self, path: str = ":memory:"):
        try:
            self.con = duckdb.connect(path)
            self.con.execute("SET TimeZone='UTC'")
            self.con.execute(DDL)
        except duckdb.Error as e:
            raise MemoryStoreError(f"cannot open memory store: {type(e).__name__}") from e

    def close(self) -> None:
        self.con.close()

    # -- transaction plumbing --------------------------------------------------------------
    def _write(self, fn: Callable[[Any], T]) -> T:
        last: Optional[Exception] = None
        for _ in range(self.max_retries):
            cur = self.con.cursor()
            try:
                cur.execute("SET TimeZone='UTC'")
                cur.execute("BEGIN TRANSACTION")
                try:
                    result = fn(cur)
                    cur.execute("COMMIT")
                    return result
                except BaseException:
                    try:
                        cur.execute("ROLLBACK")
                    except duckdb.Error:
                        pass
                    raise
            except _Retry as e:
                last = e
            except (duckdb.TransactionException, duckdb.ConstraintException) as e:
                last = e  # write-write conflict or head PK race: retry with fresh state
            except MemoryStoreError:
                raise
            except duckdb.Error as e:
                raise MemoryStoreError(f"storage error: {type(e).__name__}") from e
            finally:
                cur.close()
        raise ConcurrentWriteError("entity was modified concurrently; retry the write") from last

    def _read(self, sql: str, params: list, many: bool = False):
        cur = self.con.cursor()
        try:
            cur.execute("SET TimeZone='UTC'")
            r = cur.execute(sql, params)
            return r.fetchall() if many else r.fetchone()
        except duckdb.Error as e:
            raise MemoryStoreError(f"storage error: {type(e).__name__}") from e
        finally:
            cur.close()

    @staticmethod
    def _head(cur, entity_id: str, tenant_id: str = "default") -> Optional[tuple]:
        return cur.execute(
            """SELECT v.version_id, v.content_hash, v.valid_from, v.entity_type, v.tags, v.half_life_seconds
               FROM entity_heads h JOIN entity_versions v ON v.version_id = h.version_id
               WHERE h.tenant_id = ? AND h.entity_id = ?""", [tenant_id, entity_id]).fetchone()

    @staticmethod
    def _move_head(cur, entity_id: str, old_vid: int, new_vid: int, tenant_id: str = "default") -> None:
        n = cur.execute(
            "UPDATE entity_heads SET version_id=? WHERE tenant_id=? AND entity_id=? AND version_id=?",
            [new_vid, tenant_id, entity_id, old_vid],
        ).fetchone()
        if not n or n[0] != 1:
            raise _Retry()

    # -- writes ----------------------------------------------------------------------------
    def upsert(self, entity_id: str, entity_type: str, attributes: dict[str, Any], *,
               valid_from: Optional[datetime] = None, tags: Optional[list[str]] = None,
               source: Optional[str] = None, half_life_seconds: float = 259200.0,
               now: Optional[datetime] = None, tenant_id: str = "default") -> Optional[int]:
        """Record that the world changed at ``valid_from`` (default: now).

        Returns the new version_id, or ``None`` if nothing changed (idempotent).
        Raises :class:`TemporalConflictError` for overlapping backdated writes.
        """
        h = content_hash(entity_type, attributes)
        attrs_json = json.dumps(attributes, default=str)

        def work(cur) -> Optional[int]:
            # Timestamps are taken inside the transaction so a retried write gets a fresh "now".
            now_ts = _utc(now)
            vf = _utc(valid_from) if valid_from else now_ts
            head = self._head(cur, entity_id, tenant_id)
            if head is None:
                vid = cur.execute(_INSERT, [tenant_id, entity_id, entity_type, attrs_json, tags or [], source, h, vf,
                                            None, now_ts, half_life_seconds]).fetchone()[0]
                cur.execute("INSERT INTO entity_heads (tenant_id, entity_id, version_id) VALUES (?, ?, ?)",
                            [tenant_id, entity_id, vid])  # PK guards the race
                return int(vid)
            head_vid, head_hash, head_vf = head[0], head[1], _utc(head[2])
            if vf >= head_vf and head_hash == h:
                return None  # unchanged
            if vf > head_vf:
                cur.execute("UPDATE entity_versions SET valid_to=? WHERE version_id=?", [vf, head_vid])
                vid = cur.execute(_INSERT, [tenant_id, entity_id, entity_type, attrs_json, tags or [], source, h, vf,
                                            None, now_ts, half_life_seconds]).fetchone()[0]
                self._move_head(cur, entity_id, head_vid, int(vid), tenant_id)
                return int(vid)
            if vf == head_vf:
                raise TemporalConflictError(
                    f"a current version of '{entity_id}' already starts at {vf.isoformat()}; "
                    "use correct() to change what was true in that interval")
            # Backdated (late-arriving) fact: valid_from is before the current row's start.
            covering = cur.execute(
                """SELECT version_id, content_hash, valid_from FROM entity_versions
                   WHERE tenant_id=? AND entity_id=? AND tx_to IS NULL
                     AND valid_from <= ? AND (valid_to IS NULL OR valid_to > ?)""",
                [tenant_id, entity_id, vf, vf]).fetchone()
            if covering is not None:
                if _utc(covering[2]) == vf and covering[1] == h:
                    return None  # identical late fact already recorded
                raise TemporalConflictError(
                    f"valid_from {vf.isoformat()} overlaps believed version {covering[0]} of '{entity_id}'; "
                    "use correct() to revise an existing interval")
            nxt = cur.execute(
                """SELECT min(valid_from) FROM entity_versions
                   WHERE tenant_id=? AND entity_id=? AND tx_to IS NULL AND valid_from > ?""",
                [tenant_id, entity_id, vf]).fetchone()
            vid = cur.execute(_INSERT, [tenant_id, entity_id, entity_type, attrs_json, tags or [], source, h, vf,
                                        nxt[0], now_ts, half_life_seconds]).fetchone()[0]
            self._move_head(cur, entity_id, head_vid, head_vid, tenant_id)  # touch head: conflicts with racing writers
            return int(vid)

        return self._write(work)

    def correct(self, entity_id: str, attributes: dict[str, Any], *, now: Optional[datetime] = None,
                source: Optional[str] = None, tenant_id: str = "default") -> Optional[int]:
        """Correct the *current* version (we were wrong): retire it in transaction time, keep its valid interval.

        Returns the replacement version_id, or ``None`` if the entity does not exist or the content is
        unchanged (idempotent: correcting a fact to the value it already holds is a no-op).
        """
        def work(cur) -> Optional[int]:
            now_ts = _utc(now)
            head = self._head(cur, entity_id, tenant_id)
            if head is None:
                return None
            head_vid, head_hash, head_vf, etype, tags, half_life = head
            h = content_hash(etype, attributes)
            if h == head_hash:
                return None
            cur.execute("UPDATE entity_versions SET tx_to=? WHERE version_id=?", [now_ts, head_vid])
            vid = cur.execute(_INSERT, [tenant_id, entity_id, etype, json.dumps(attributes, default=str), tags, source,
                                        h, head_vf, None, now_ts, half_life]).fetchone()[0]
            self._move_head(cur, entity_id, head_vid, int(vid), tenant_id)
            return int(vid)

        return self._write(work)

    # -- reads -----------------------------------------------------------------------------
    _COLS = ["version_id", "tenant_id", "entity_id", "entity_type", "attributes", "tags", "source", "valid_from",
             "valid_to", "tx_from", "tx_to", "content_hash", "half_life_seconds"]
    _SELECT = ("SELECT v.version_id, v.tenant_id, v.entity_id, v.entity_type, v.attributes::VARCHAR, v.tags, "
               "v.source, v.valid_from, v.valid_to, v.tx_from, v.tx_to, v.content_hash, v.half_life_seconds "
               "FROM entity_versions v")

    def _row(self, r) -> dict:
        d = dict(zip(self._COLS, r))
        d["attributes"] = json.loads(d["attributes"]) if isinstance(d["attributes"], str) else d["attributes"]
        d["tags"] = list(d["tags"] or [])
        return d

    def exists(self, entity_id: str, *, tenant_id: str = "default") -> bool:
        return self._read(
            "SELECT 1 FROM entity_heads WHERE tenant_id=? AND entity_id=?", [tenant_id, entity_id]
        ) is not None

    def current(self, entity_id: str, *, tenant_id: str = "default") -> Optional[dict]:
        r = self._read(
            self._SELECT + " JOIN entity_heads h ON h.version_id = v.version_id WHERE h.tenant_id=? AND h.entity_id=?",
            [tenant_id, entity_id],
        )
        return self._row(r) if r else None

    def as_of(self, entity_id: str, valid_at: datetime, tx_at: Optional[datetime] = None, *,
              tenant_id: str = "default") -> Optional[dict]:
        """What did we believe at ``tx_at`` (default: now) was true at ``valid_at``?"""
        v = _utc(valid_at)
        tx = _utc(tx_at)
        r = self._read(
            self._SELECT + """ WHERE v.tenant_id=? AND v.entity_id=? AND v.valid_from <= ?
                 AND (v.valid_to IS NULL OR v.valid_to > ?)
                 AND v.tx_from <= ? AND (v.tx_to IS NULL OR v.tx_to > ?) ORDER BY v.version_id DESC LIMIT 1""",
            [tenant_id, entity_id, v, v, tx, tx])
        return self._row(r) if r else None

    def history(self, entity_id: str, *, tenant_id: str = "default") -> list[dict]:
        rows = self._read(
            self._SELECT + " WHERE v.tenant_id=? AND v.entity_id=? ORDER BY v.version_id",
            [tenant_id, entity_id],
            many=True,
        )
        return [self._row(r) for r in rows]

    def freshness(self, entity_id: str, now: Optional[datetime] = None, *, tenant_id: str = "default") -> Optional[float]:
        """Decay score 0.5 ** (age/half_life) of the current version, computed in SQL (age from tx_from)."""
        r = self._read(
            """SELECT pow(0.5, greatest(epoch(?::TIMESTAMPTZ) - epoch(v.tx_from), 0) / v.half_life_seconds)
               FROM entity_versions v JOIN entity_heads h ON h.version_id = v.version_id
               WHERE h.tenant_id=? AND h.entity_id=?""",
            [_utc(now), tenant_id, entity_id])
        return float(r[0]) if r else None


class TenantEntityRepository:
    """Single tenant-isolation boundary over :class:`MemoryStore`.

    Every API read and write binds a repository to the caller's verified ``tenant_id`` so
    cross-tenant queries are structurally impossible at the endpoint layer.
    """

    def __init__(self, store: MemoryStore, tenant_id: str) -> None:
        if not tenant_id or not tenant_id.strip():
            raise ValueError("tenant_id must be non-empty")
        self._store = store
        self.tenant_id = tenant_id.strip()

    def upsert(self, entity_id: str, entity_type: str, attributes: dict[str, Any], *,
               valid_from: Optional[datetime] = None, tags: Optional[list[str]] = None,
               source: Optional[str] = None, half_life_seconds: float = 259200.0,
               now: Optional[datetime] = None) -> Optional[int]:
        return self._store.upsert(
            entity_id, entity_type, attributes, valid_from=valid_from, tags=tags, source=source,
            half_life_seconds=half_life_seconds, now=now, tenant_id=self.tenant_id,
        )

    def correct(self, entity_id: str, attributes: dict[str, Any], *, now: Optional[datetime] = None,
                source: Optional[str] = None) -> Optional[int]:
        return self._store.correct(entity_id, attributes, now=now, source=source, tenant_id=self.tenant_id)

    def exists(self, entity_id: str) -> bool:
        return self._store.exists(entity_id, tenant_id=self.tenant_id)

    def current(self, entity_id: str) -> Optional[dict]:
        return self._store.current(entity_id, tenant_id=self.tenant_id)

    def as_of(self, entity_id: str, valid_at: datetime, tx_at: Optional[datetime] = None) -> Optional[dict]:
        return self._store.as_of(entity_id, valid_at, tx_at, tenant_id=self.tenant_id)

    def history(self, entity_id: str) -> list[dict]:
        return self._store.history(entity_id, tenant_id=self.tenant_id)

    def freshness(self, entity_id: str, now: Optional[datetime] = None) -> Optional[float]:
        return self._store.freshness(entity_id, now=now, tenant_id=self.tenant_id)


class _Retry(Exception):
    """Internal: a compare-and-swap on the head lost a race."""
