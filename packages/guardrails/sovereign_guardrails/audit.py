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
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Union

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
    """Append-only audit log. Thread-safe within a process."""

    def __init__(self, path: Union[str, Path]):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.path.touch(exist_ok=True)
        self._next_seq, self._head = self._load_state()

    def _load_state(self) -> tuple[int, str]:
        last = None
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = line
        if last is None:
            return 0, GENESIS_HASH
        try:
            e = json.loads(last)
            return int(e["seq"]) + 1, str(e["hash"])
        except (ValueError, KeyError, TypeError):
            # Corrupt tail: refuse to silently extend; verify_chain will report it.
            raise ValueError(f"audit log {self.path} has a corrupt last entry; run verify_chain()")

    def head(self) -> str:
        """Hash of the latest entry (anchor this externally for tail-truncation detection)."""
        return self._head

    def append(self, event_type: str, actor: str = "system", payload: Optional[dict] = None) -> dict:
        with self._lock:
            entry = {
                "seq": self._next_seq,
                "ts": datetime.now(timezone.utc).isoformat(),
                "event_type": event_type,
                "actor": actor,
                "payload": payload or {},
                "prev_hash": self._head,
            }
            entry["hash"] = compute_hash(entry)
            line = canonical_json(entry)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            self._next_seq += 1
            self._head = entry["hash"]
            return entry

    def read(self, limit: Optional[int] = None) -> list[dict]:
        """Return entries (most recent ``limit`` if given), oldest first."""
        out = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    out.append(json.loads(line))
        return out[-limit:] if limit else out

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
