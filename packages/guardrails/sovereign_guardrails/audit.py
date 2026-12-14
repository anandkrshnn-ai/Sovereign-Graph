"""Hash-chained, append-only audit log (JSONL, SHA-256).

Each line is a JSON object::

    {"seq": 0, "ts": "...", "event_type": "...", "actor": "...", "payload": {...},
     "prev_hash": "<64 hex>", "hash": "<64 hex>"}

``hash = sha256(canonical_json(entry without "hash"))`` and ``prev_hash`` is the
previous entry's ``hash`` (genesis = 64 zeros). Editing, deleting, reordering or
inserting any entry breaks the chain and is reported by :meth:`AuditLog.verify_chain`.

Note: a hash chain proves *internal consistency*. Truncating the tail of the file
is only detectable if the head hash was anchored elsewhere (see ``head()`` and the
attestation roadmap in docs/unique-features.md).
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Union

try:  # POSIX advisory locks for cross-process appends
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

GENESIS_HASH = "0" * 64


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def compute_hash(entry_without_hash: dict) -> str:
    return hashlib.sha256(canonical_json(entry_without_hash).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class VerifyResult:
    valid: bool
    entries: int
    head_hash: str
    first_invalid_seq: Optional[int] = None
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "valid": self.valid,
            "entries": self.entries,
            "head_hash": self.head_hash,
            "first_invalid_seq": self.first_invalid_seq,
            "error": self.error,
        }


class AuditLog:
    """Append-only audit log, safe across threads *and* processes.

    Appends take an exclusive ``fcntl.flock`` on the log file, re-read the chain head from the
    file's last line while holding the lock (so a second process, e.g. another uvicorn worker,
    always extends the true head), write + fsync, then release. The head is cached together with
    the file size so the common single-writer case reads only the tail line, never the whole file.
    On platforms without ``fcntl`` (Windows) it falls back to a process-local lock.
    """

    def __init__(self, path: Union[str, Path]):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.path.touch(exist_ok=True)
        with self.path.open("rb") as fh:
            self._lock_file(fh, exclusive=False)
            try:
                self._next_seq, self._head, self._size = self._read_head(fh)
            finally:
                self._unlock_file(fh)

    # -- locking helpers -------------------------------------------------------------------
    @staticmethod
    def _lock_file(fh, exclusive: bool) -> None:
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)

    @staticmethod
    def _unlock_file(fh) -> None:
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    @staticmethod
    def _last_line(fh) -> tuple[Optional[bytes], int]:
        """Return (last non-empty line, file size) by reading backwards from the end."""
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        if size == 0:
            return None, 0
        block = 4096
        buf = b""
        pos = size
        while pos > 0:
            step = min(block, pos)
            pos -= step
            fh.seek(pos)
            buf = fh.read(step) + buf
            stripped = buf.rstrip()
            if stripped and (b"\n" in stripped or pos == 0):
                return stripped.rsplit(b"\n", 1)[-1], size
        return None, size

    def _read_head(self, fh) -> tuple[int, str, int]:
        last, size = self._last_line(fh)
        if last is None:
            return 0, GENESIS_HASH, size
        try:
            e = json.loads(last)
            return int(e["seq"]) + 1, str(e["hash"]), size
        except (ValueError, KeyError, TypeError):
            # Corrupt tail: refuse to silently extend; verify_chain will report it.
            raise ValueError(f"audit log {self.path} has a corrupt last entry; run verify_chain()")

    def head(self) -> str:
        """Hash of the latest entry, re-read from disk (anchor it externally to detect tail truncation)."""
        with self._lock, self.path.open("rb") as fh:
            self._lock_file(fh, exclusive=False)
            try:
                fh.seek(0, os.SEEK_END)
                if fh.tell() != self._size:
                    self._next_seq, self._head, self._size = self._read_head(fh)
            finally:
                self._unlock_file(fh)
            return self._head

    def append(
        self,
        event_type: str,
        actor: str = "system",
        payload: Optional[dict] = None,
        *,
        tenant: Optional[str] = None,
    ) -> dict:
        with self._lock, self.path.open("a+b") as fh:
            self._lock_file(fh, exclusive=True)
            try:
                fh.seek(0, os.SEEK_END)
                if fh.tell() != self._size:
                    # Another process (or another AuditLog instance) appended since our last write.
                    self._next_seq, self._head, self._size = self._read_head(fh)
                entry: dict[str, Any] = {
                    "seq": self._next_seq,
                    "ts": datetime.now(timezone.utc).isoformat(),
                    "event_type": event_type,
                    "actor": actor,
                    "payload": payload or {},
                    "prev_hash": self._head,
                }
                if tenant is not None:
                    entry["tenant"] = tenant
                entry["hash"] = compute_hash(entry)
                data = (canonical_json(entry) + "\n").encode("utf-8")
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
                self._size = fh.tell()
                self._next_seq += 1
                self._head = entry["hash"]
                return entry
            finally:
                self._unlock_file(fh)

    def read(self, limit: Optional[int] = None, *, tenant: Optional[str] = None) -> list[dict]:
        """Return entries (most recent ``limit`` if given), oldest first."""
        out: Union[list, deque] = deque(maxlen=limit) if limit else []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    entry = json.loads(line)
                    if tenant is None or entry.get("tenant") == tenant:
                        out.append(entry)
        return list(out)

    def verify_chain(self) -> VerifyResult:
        prev = GENESIS_HASH
        count = 0
        with self.path.open("r", encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, 1):
                if not line.strip():
                    continue
                try:
                    e = json.loads(line)
                    stored = e.pop("hash")
                    seq = e["seq"]
                except (ValueError, KeyError, TypeError, AttributeError):
                    return VerifyResult(False, count, prev, count, f"line {lineno}: malformed entry")
                if seq != count:
                    return VerifyResult(False, count, prev, count, f"line {lineno}: expected seq {count}, found {seq}")
                if e.get("prev_hash") != prev:
                    return VerifyResult(False, count, prev, seq, f"seq {seq}: prev_hash does not match previous entry")
                if compute_hash(e) != stored:
                    return VerifyResult(False, count, prev, seq, f"seq {seq}: entry hash mismatch (content altered)")
                prev = stored
                count += 1
        return VerifyResult(True, count, prev)
