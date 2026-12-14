"""Hash-chained, append-only audit log (JSONL, SHA-256), optionally HMAC-signed.

Each line is a JSON object::

    {"seq": 0, "ts": "...", "event_type": "...", "actor": "...", "payload": {...},
     "prev_hash": "<64 hex>", "hash": "<64 hex>", "signature": "<64 hex>"}

``hash = sha256(canonical_json(entry without "hash" and "signature"))`` and ``prev_hash``
is the previous entry's ``hash`` (genesis = 64 zeros). Editing, deleting, reordering or
inserting any entry breaks the chain and is reported by :meth:`AuditLog.verify_chain`.

With a key, ``signature = hmac_sha256(key, hash)``. The hash chain alone can be rebuilt
by anyone with write access to the file; the signature cannot be recomputed without the
key, which the caller supplies and which must be held outside the log volume.

A keyed log refuses to open over existing unsigned entries; it never signs them itself,
because signing an entry now would vouch for content nobody can attest to.

Note: neither the chain nor the signatures detect truncation of the tail. That needs the
head hash anchored elsewhere (see ``head()`` and docs/unique-features.md).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional, Union

try:  # POSIX advisory locks for cross-process appends
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

try:  # Windows byte-range locks, used on a sidecar lock file
    import msvcrt
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None  # type: ignore[assignment]

GENESIS_HASH = "0" * 64
MIN_KEY_BYTES = 32
LOCK_TIMEOUT_SECONDS = 30
_HEX = frozenset("0123456789abcdef")


class AuditConfigError(ValueError):
    """The audit log cannot be opened safely with the given configuration."""


class AuditLockTimeout(TimeoutError):
    """The audit lock was not acquired in time; nothing was written."""


def _well_formed_signature(sig: object) -> bool:
    return isinstance(sig, str) and len(sig) == 64 and set(sig) <= _HEX


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def compute_hash(entry_without_hash: dict) -> str:
    return hashlib.sha256(canonical_json(entry_without_hash).encode("utf-8")).hexdigest()


def compute_signature(entry_hash: str, key: bytes) -> str:
    """HMAC-SHA256 over the entry hash, hex-encoded."""
    return hmac.new(key, entry_hash.encode("utf-8"), hashlib.sha256).hexdigest()


def _normalize_key(key: Union[str, bytes, None]) -> Optional[bytes]:
    if key is None:
        return None
    raw = key.encode("utf-8") if isinstance(key, str) else bytes(key)
    if len(raw) < MIN_KEY_BYTES:
        raise AuditConfigError(f"audit signing key must be at least {MIN_KEY_BYTES} bytes (got {len(raw)})")
    return raw


@dataclass(frozen=True)
class VerifyResult:
    valid: bool
    entries: int
    head_hash: str
    first_invalid_seq: Optional[int] = None
    error: Optional[str] = None
    signed: bool = False  # True when every entry's signature was checked against a key

    def to_dict(self) -> dict:
        return {
            "valid": self.valid,
            "entries": self.entries,
            "head_hash": self.head_hash,
            "first_invalid_seq": self.first_invalid_seq,
            "error": self.error,
            "signed": self.signed,
        }


class AuditLog:
    """Append-only audit log, safe across threads *and* processes.

    Appends take an exclusive ``fcntl.flock`` on the log file, re-read the chain head from the
    file's last line while holding the lock (so a second process, e.g. another uvicorn worker,
    always extends the true head), write + fsync, then release. The head is cached together with
    the file size so the common single-writer case reads only the tail line, never the whole file.
    On Windows, where ``fcntl`` does not exist, the same exclusion comes from an ``msvcrt``
    lock on a sidecar ``<log>.lock`` file. Windows locks are mandatory, so locking the log
    itself would make unlocked readers fail; the sidecar avoids that.

    ``key`` (at least 32 bytes) turns on HMAC-SHA256 signing. It is taken as an argument,
    never read from the environment: deciding whether a key is required is the caller's job.
    """

    def __init__(self, path: Union[str, Path], *, key: Union[str, bytes, None] = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._key = _normalize_key(key)
        self._lock_path = self.path.with_name(self.path.name + ".lock")
        self.path.touch(exist_ok=True)
        with self.path.open("rb") as fh, self._file_lock(fh, exclusive=False):
            if self._key is not None:
                # Read-only checks under the lock, so a concurrent writer's half-written line
                # is never mistaken for damage. Nothing here modifies the file.
                self._refuse_unsigned_entries(fh)
                result = self.verify_chain()
                if not result.valid:
                    raise AuditConfigError(
                        f"audit log {self.path} failed verification ({result.error}); refusing to open "
                        "it with a signing key. Investigate the log; do not append to it."
                    )
            self._next_seq, self._head, self._size = self._read_head(fh)

    @property
    def signed(self) -> bool:
        return self._key is not None

    def _refuse_unsigned_entries(self, fh) -> None:
        """Opening a keyed log over unsigned history would hide which entries are attested."""
        fh.seek(0)
        for line in fh:
            if not line.strip():
                continue
            try:
                e = json.loads(line)
            except ValueError:
                continue  # malformed lines are reported by verify_chain()
            if isinstance(e, dict) and "signature" not in e:
                raise AuditConfigError(
                    f"audit log {self.path} contains unsigned entries (first at seq {e.get('seq')}); "
                    "refusing to start with a signing key. Archive the log and start a new one, "
                    "or start without a key."
                )

    # -- locking helpers -------------------------------------------------------------------
    @contextmanager
    def _file_lock(self, fh, exclusive: bool) -> Iterator[None]:
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        elif msvcrt is not None:  # pragma: no cover - exercised on Windows only
            # msvcrt has no shared mode, so readers take the exclusive lock too.
            with self._lock_path.open("a+b") as lk:
                lk.seek(0)
                deadline = time.monotonic() + LOCK_TIMEOUT_SECONDS
                while True:
                    try:
                        msvcrt.locking(lk.fileno(), msvcrt.LK_NBLCK, 1)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            # Raised before the caller's body runs, so no entry is written.
                            raise AuditLockTimeout(
                                f"could not lock {self._lock_path} within {LOCK_TIMEOUT_SECONDS}s"
                            ) from None
                        time.sleep(0.002)
                try:
                    yield
                finally:
                    lk.seek(0)
                    msvcrt.locking(lk.fileno(), msvcrt.LK_UNLCK, 1)
        else:  # pragma: no cover - no known platform
            raise AuditConfigError("no file-locking primitive available for the audit log")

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
        with self._lock, self.path.open("rb") as fh, self._file_lock(fh, exclusive=False):
            fh.seek(0, os.SEEK_END)
            if fh.tell() != self._size:
                self._next_seq, self._head, self._size = self._read_head(fh)
            return self._head

    def append(
        self,
        event_type: str,
        actor: str = "system",
        payload: Optional[dict] = None,
        *,
        tenant: Optional[str] = None,
    ) -> dict:
        with self._lock, self.path.open("a+b") as fh, self._file_lock(fh, exclusive=True):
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
            if self._key is not None:
                entry["signature"] = compute_signature(entry["hash"], self._key)
            data = (canonical_json(entry) + "\n").encode("utf-8")
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
            self._size = fh.tell()
            self._next_seq += 1
            self._head = entry["hash"]
            return entry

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
        """Check sequence, links and hashes; with a key, also every entry's signature.

        Without a key, signatures are not checked and ``signed`` is False: the result then
        only proves internal consistency, which anyone with file access can rebuild.
        """
        prev = GENESIS_HASH
        count = 0
        with self.path.open("r", encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, 1):
                if not line.strip():
                    continue
                try:
                    e = json.loads(line)
                    stored = e.pop("hash")
                    signature = e.pop("signature", None)
                    seq = e["seq"]
                except (ValueError, KeyError, TypeError, AttributeError):
                    return VerifyResult(False, count, prev, count, f"line {lineno}: malformed entry")
                if seq != count:
                    return VerifyResult(False, count, prev, count, f"line {lineno}: expected seq {count}, found {seq}")
                if e.get("prev_hash") != prev:
                    return VerifyResult(False, count, prev, seq, f"seq {seq}: prev_hash does not match previous entry")
                if compute_hash(e) != stored:
                    return VerifyResult(False, count, prev, seq, f"seq {seq}: entry hash mismatch (content altered)")
                if self._key is not None:
                    if signature is None:
                        return VerifyResult(False, count, prev, seq, f"seq {seq}: missing signature")
                    # compare_digest raises TypeError on non-ASCII str, so check the shape first.
                    if not _well_formed_signature(signature):
                        return VerifyResult(False, count, prev, seq, f"seq {seq}: malformed signature")
                    if not hmac.compare_digest(signature, compute_signature(stored, self._key)):
                        return VerifyResult(
                            False, count, prev, seq, f"seq {seq}: signature mismatch (forged entry or wrong key)"
                        )
                prev = stored
                count += 1
        return VerifyResult(True, count, prev, signed=self._key is not None)
