"""HMAC-signed audit entries (production-hardening task 1, requirement 1).

The key is supplied by the caller (create_app reads it from Settings); audit.py never
reads the environment. A configured key is never used to sign pre-existing entries.
"""
import hashlib
import hmac
import json
import multiprocessing
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from sovereign_api import create_app
from sovereign_auth import ConfigurationError, Settings, TokenVerifier
from sovereign_guardrails import AuditConfigError, AuditLog
from sovereign_guardrails.audit import canonical_json, compute_hash

KEY = "k" * 32
OTHER_KEY = "x" * 32
ISSUER = "https://idp.example.test/realms/sovereign"


@pytest.fixture(autouse=True)
def _no_key_in_env(monkeypatch):
    monkeypatch.delenv("SOVEREIGN_AUDIT_KEY", raising=False)


def _lines(p: Path) -> list[dict]:
    return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]


def _write(p: Path, entries: list[dict]) -> None:
    p.write_text("".join(canonical_json(e) + "\n" for e in entries), encoding="utf-8")


def _unsigned_log(p: Path) -> None:
    AuditLog(p).append("old.event", "old_actor")


# ---- signing and verification -------------------------------------------------------------
def test_append_signs_the_entry_hash(tmp_path):
    e = AuditLog(tmp_path / "a.jsonl", key=KEY).append("ev", "alice", {"x": 1})
    expected = hmac.new(KEY.encode(), e["hash"].encode(), hashlib.sha256).hexdigest()
    assert e["signature"] == expected


def test_valid_signed_chain_verifies(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl", key=KEY)
    log.append("a")
    log.append("b")
    r = log.verify_chain()
    assert (r.valid, r.entries, r.signed) == (True, 2, True)


def test_edited_entry_fails(tmp_path):
    p = tmp_path / "a.jsonl"
    log = AuditLog(p, key=KEY)
    log.append("ev", "alice", {"amount": 100})
    p.write_text(p.read_text(encoding="utf-8").replace('"amount":100', '"amount":999'), encoding="utf-8")
    r = log.verify_chain()
    assert r.valid is False and r.first_invalid_seq == 0


def test_removed_signature_fails(tmp_path):
    p = tmp_path / "a.jsonl"
    log = AuditLog(p, key=KEY)
    log.append("a")
    log.append("b")
    entries = _lines(p)
    del entries[1]["signature"]
    _write(p, entries)
    r = log.verify_chain()
    assert r.valid is False and r.first_invalid_seq == 1 and "signature" in r.error


def test_wrong_key_fails(tmp_path):
    p = tmp_path / "a.jsonl"
    checker = AuditLog(p, key=OTHER_KEY)  # opened while the log is still empty
    AuditLog(p, key=KEY).append("a")
    r = checker.verify_chain()
    assert r.valid is False and "signature" in r.error


@pytest.mark.parametrize("bad", ["é" * 64, "zz", 123, None, ["a"], "a" * 63])
def test_malformed_signature_is_invalid_not_an_exception(tmp_path, bad):
    p = tmp_path / "a.jsonl"
    log = AuditLog(p, key=KEY)
    log.append("a")
    entries = _lines(p)
    entries[0]["signature"] = bad
    _write(p, entries)
    r = log.verify_chain()
    assert r.valid is False and r.first_invalid_seq == 0 and "signature" in r.error


def test_chain_rebuilt_without_key_fails(tmp_path):
    """Attacker edits content, recomputes every hash and prev_hash, keeps the old signatures."""
    p = tmp_path / "a.jsonl"
    log = AuditLog(p, key=KEY)
    log.append("ev", "alice", {"amount": 100})
    log.append("ev", "bob", {"amount": 5})
    checker = AuditLog(p, key=KEY)  # opened while the log is still genuine
    entries = _lines(p)
    entries[0]["payload"]["amount"] = 999
    prev = "0" * 64
    for e in entries:
        e["prev_hash"] = prev
        body = {k: v for k, v in e.items() if k not in ("hash", "signature")}
        e["hash"] = prev = compute_hash(body)
    _write(p, entries)
    # Without the key the rebuilt chain is internally consistent ...
    assert AuditLog(p).verify_chain().valid is True
    # ... but the stale signatures expose it.
    r = checker.verify_chain()
    assert r.valid is False and r.first_invalid_seq == 0 and "signature" in r.error


# ---- startup verification -----------------------------------------------------------------
def _tamper(p: Path) -> None:
    p.write_text(p.read_text(encoding="utf-8").replace('"actor":"alice"', '"actor":"mallory"'),
                 encoding="utf-8")


@pytest.mark.parametrize("damage", ["edit", "wrong_key", "bad_signature"])
def test_keyed_open_refuses_a_log_that_fails_verification(tmp_path, damage):
    p = tmp_path / "a.jsonl"
    log = AuditLog(p, key=KEY)
    log.append("ev", "alice")
    log.append("ev", "bob")
    if damage == "edit":
        _tamper(p)
    elif damage == "bad_signature":
        entries = _lines(p)
        entries[1]["signature"] = "é" * 64
        _write(p, entries)
    before = p.read_bytes()
    with pytest.raises(AuditConfigError, match="verification"):
        AuditLog(p, key=OTHER_KEY if damage == "wrong_key" else KEY)
    assert p.read_bytes() == before


def test_create_app_refuses_a_tampered_log(tmp_path):
    p = tmp_path / "audit.jsonl"
    AuditLog(p, key=KEY).append("ev", "alice")
    _tamper(p)
    before = p.read_bytes()
    with pytest.raises(AuditConfigError, match="verification"):
        create_app(settings=_dev(tmp_path, SOVEREIGN_AUDIT_KEY=KEY), db_path=":memory:")
    assert p.read_bytes() == before


def test_no_key_writes_unsigned_and_reports_it(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    assert "signature" not in log.append("a")
    r = log.verify_chain()
    assert (r.valid, r.signed) == (True, False)


def test_audit_module_does_not_read_environment(tmp_path, monkeypatch):
    """Production policy lives in Settings; AuditLog only does what it is told."""
    monkeypatch.setenv("SOVEREIGN_ENV", "production")
    monkeypatch.setenv("SOVEREIGN_AUDIT_KEY", KEY)
    assert "signature" not in AuditLog(tmp_path / "a.jsonl").append("a")


# ---- key validation -----------------------------------------------------------------------
@pytest.mark.parametrize("bad", ["", "short", "k" * 31])
def test_audit_log_rejects_empty_or_short_keys(tmp_path, bad):
    with pytest.raises(AuditConfigError, match="32 bytes"):
        AuditLog(tmp_path / "a.jsonl", key=bad)


def test_key_length_is_measured_in_bytes(tmp_path):
    AuditLog(tmp_path / "a.jsonl", key="é" * 16)  # 16 chars, 32 UTF-8 bytes


@pytest.mark.parametrize("bad", ["", "k" * 31])
def test_settings_rejects_empty_or_short_keys(tmp_path, bad):
    with pytest.raises(ValidationError, match="SOVEREIGN_AUDIT_KEY"):
        Settings(SOVEREIGN_ENV="dev", SOVEREIGN_AUDIT_KEY=bad)


def test_short_key_never_appears_in_the_validation_error():
    secret = "hunter2-not-long-enough"
    with pytest.raises(ValidationError) as exc:
        Settings(SOVEREIGN_ENV="dev", SOVEREIGN_AUDIT_KEY=secret)
    assert secret not in str(exc.value) and secret not in repr(exc.value)


def test_settings_key_is_not_exposed_in_repr():
    assert KEY not in repr(Settings(SOVEREIGN_ENV="dev", SOVEREIGN_AUDIT_KEY=KEY))


# ---- existing unsigned logs ---------------------------------------------------------------
def test_key_with_unsigned_log_refuses_to_start_and_leaves_file_alone(tmp_path):
    p = tmp_path / "a.jsonl"
    _unsigned_log(p)
    before = p.read_bytes()
    with pytest.raises(AuditConfigError, match="unsigned"):
        AuditLog(p, key=KEY)
    assert p.read_bytes() == before  # never auto-signed


def test_key_with_mixed_log_refuses_to_start(tmp_path):
    p = tmp_path / "a.jsonl"
    AuditLog(p, key=KEY).append("signed")
    AuditLog(p).append("unsigned")
    with pytest.raises(AuditConfigError, match="seq 1"):
        AuditLog(p, key=KEY)


# ---- concurrency --------------------------------------------------------------------------
def test_concurrent_threads_with_separate_instances(tmp_path):
    p = tmp_path / "a.jsonl"

    def write(i):
        AuditLog(p, key=KEY).append(f"t.{i}")

    with ThreadPoolExecutor(max_workers=10) as ex:
        list(ex.map(write, range(50)))
    r = AuditLog(p, key=KEY).verify_chain()
    assert (r.valid, r.entries) == (True, 50), r.error


@pytest.mark.skipif(sys.platform != "win32", reason="msvcrt sidecar lock is Windows-only")
def test_windows_lock_times_out_without_writing(tmp_path, monkeypatch):
    import msvcrt

    from sovereign_guardrails import AuditLockTimeout
    from sovereign_guardrails import audit as audit_mod

    p = tmp_path / "a.jsonl"
    log = AuditLog(p, key=KEY)
    log.append("before")
    before = p.read_bytes()
    monkeypatch.setattr(audit_mod, "LOCK_TIMEOUT_SECONDS", 0.3)
    with (tmp_path / "a.jsonl.lock").open("a+b") as holder:  # another handle holds the lock
        holder.seek(0)
        msvcrt.locking(holder.fileno(), msvcrt.LK_NBLCK, 1)
        try:
            start = time.monotonic()
            with pytest.raises(AuditLockTimeout):
                log.append("blocked")
            assert time.monotonic() - start < 5
        finally:
            holder.seek(0)
            msvcrt.locking(holder.fileno(), msvcrt.LK_UNLCK, 1)
    assert p.read_bytes() == before
    assert log.append("after")["seq"] == 1  # the lock is usable again


def test_lock_timeout_default_is_30_seconds():
    from sovereign_guardrails import audit as audit_mod

    assert audit_mod.LOCK_TIMEOUT_SECONDS == 30


def _process_writer(path: str, key: str, n: int) -> None:
    log = AuditLog(path, key=key)
    for i in range(n):
        log.append("p.event", f"worker.{i}")


def test_concurrent_processes(tmp_path):
    p = tmp_path / "a.jsonl"
    ctx = multiprocessing.get_context("spawn")
    procs = [ctx.Process(target=_process_writer, args=(str(p), KEY, 25)) for _ in range(4)]
    for proc in procs:
        proc.start()
    for proc in procs:
        proc.join(timeout=60)
    assert all(proc.exitcode == 0 for proc in procs)
    r = AuditLog(p, key=KEY).verify_chain()
    assert (r.valid, r.entries) == (True, 100), r.error


# ---- create_app wiring --------------------------------------------------------------------
def _dev(tmp_path, **kw) -> Settings:
    return Settings(SOVEREIGN_ENV="dev", SOVEREIGN_ALLOW_DEV_HEADERS=True,
                    SOVEREIGN_AUDIT_LOG=str(tmp_path / "audit.jsonl"), **kw)


def _prod(tmp_path, **kw) -> Settings:
    return Settings(SOVEREIGN_ENV="production", SOVEREIGN_OIDC_ISSUER=ISSUER,
                    SOVEREIGN_OIDC_AUDIENCE="sovereign-api",
                    SOVEREIGN_AUDIT_LOG=str(tmp_path / "audit.jsonl"), **kw)


def test_create_app_signs_entries(tmp_path):
    app = create_app(settings=_dev(tmp_path, SOVEREIGN_AUDIT_KEY=KEY), db_path=":memory:")
    with TestClient(app) as c:
        admin = {"X-Subject": "alice", "X-Roles": "admin"}
        e = c.post("/audit/log", json={"event_type": "note"}, headers=admin).json()
        assert e["signature"] == hmac.new(KEY.encode(), e["hash"].encode(), hashlib.sha256).hexdigest()
        v = c.get("/audit/verify", headers=admin).json()
        assert v["valid"] is True and v["signed"] is True


def test_create_app_production_without_key_fails(tmp_path):
    with pytest.raises(ConfigurationError, match="SOVEREIGN_AUDIT_KEY"):
        create_app(settings=_prod(tmp_path), db_path=":memory:", repo_root=tmp_path / "repo")


def test_create_app_production_with_key_starts(tmp_path):
    verifier = TokenVerifier(ISSUER, audience="sovereign-api", jwks_fetcher=lambda _: {"keys": []})
    app = create_app(settings=_prod(tmp_path, SOVEREIGN_AUDIT_KEY=KEY), db_path=":memory:",
                     token_verifier=verifier, repo_root=tmp_path / "repo")
    with TestClient(app) as c:
        assert c.get("/health").status_code == 200


def test_create_app_refuses_key_with_unsigned_log(tmp_path):
    _unsigned_log(tmp_path / "audit.jsonl")
    with pytest.raises(AuditConfigError, match="unsigned"):
        create_app(settings=_dev(tmp_path, SOVEREIGN_AUDIT_KEY=KEY), db_path=":memory:")
