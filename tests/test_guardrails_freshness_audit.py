import json
from datetime import datetime, timedelta, timezone

import pytest

from sovereign_guardrails import (
    AccessRequest,
    AuditLog,
    FreshnessConfig,
    FreshnessStatus,
    GuardrailEngine,
    check_freshness,
    decay_score,
)

NOW = datetime(2026, 1, 10, tzinfo=timezone.utc)
CFG = FreshnessConfig(max_age_seconds=10 * 86400, half_life_seconds=2 * 86400, min_score=0.05, warn_score=0.5)


def test_decay_score_half_life():
    assert decay_score(0, 100) == 1.0
    assert decay_score(100, 100) == pytest.approx(0.5)
    assert decay_score(200, 100) == pytest.approx(0.25)


def test_freshness_statuses():
    assert check_freshness(NOW - timedelta(hours=1), CFG, NOW).status == FreshnessStatus.FRESH
    r = check_freshness(NOW - timedelta(days=3), CFG, NOW)
    assert r.status == FreshnessStatus.AGING and not r.stale
    r = check_freshness(NOW - timedelta(days=11), CFG, NOW)
    assert r.status == FreshnessStatus.STALE and r.stale
    unknown = check_freshness(None, CFG, NOW)
    assert unknown.status == FreshnessStatus.UNKNOWN and unknown.stale


def test_min_score_triggers_stale_before_max_age():
    cfg = FreshnessConfig(max_age_seconds=100 * 86400, half_life_seconds=86400, min_score=0.1)
    assert check_freshness(NOW - timedelta(days=5), cfg, NOW).stale  # 0.5**5 = 0.031


def test_naive_datetime_assumed_utc_and_future_clamped():
    assert check_freshness(datetime(2026, 1, 9), CFG, NOW).age_seconds == 86400
    assert check_freshness(NOW + timedelta(days=1), CFG, NOW).score == 1.0


def test_invalid_config():
    with pytest.raises(ValueError):
        FreshnessConfig(max_age_seconds=0)


def test_audit_chain_valid_and_persistent(tmp_path):
    p = tmp_path / "a.jsonl"
    log = AuditLog(p)
    e0 = log.append("t", "me", {"k": 1})
    e1 = log.append("t2", "me")
    assert e1["prev_hash"] == e0["hash"] and e0["seq"] == 0 and e1["seq"] == 1
    assert log.verify_chain().valid
    log2 = AuditLog(p)  # reopen continues chain
    e2 = log2.append("t3")
    assert e2["prev_hash"] == e1["hash"]
    v = log2.verify_chain()
    assert v.valid and v.entries == 3 and v.head_hash == log2.head()


def test_audit_detects_content_tampering(tmp_path):
    p = tmp_path / "a.jsonl"
    log = AuditLog(p)
    for i in range(3):
        log.append("e", "me", {"i": i})
    lines = p.read_text().splitlines()
    e = json.loads(lines[1])
    e["payload"]["i"] = 999
    lines[1] = json.dumps(e)
    p.write_text("\n".join(lines) + "\n")
    v = log.verify_chain()
    assert not v.valid and v.first_invalid_seq == 1


def test_audit_detects_deletion_and_reorder(tmp_path):
    p = tmp_path / "a.jsonl"
    log = AuditLog(p)
    for i in range(4):
        log.append("e", "me", {"i": i})
    lines = p.read_text().splitlines()
    p.write_text("\n".join(lines[:1] + lines[2:]) + "\n")  # drop middle entry
    assert not log.verify_chain().valid
    p.write_text("\n".join([lines[0], lines[2], lines[1], lines[3]]) + "\n")  # reorder
    assert not log.verify_chain().valid


def test_audit_detects_malformed(tmp_path):
    p = tmp_path / "a.jsonl"
    log = AuditLog(p)
    log.append("e")
    with p.open("a") as fh:
        fh.write("not json\n")
    assert not log.verify_chain().valid


def test_engine_audits_without_raw_pii(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    eng = GuardrailEngine(audit=log)
    res = eng.evaluate(AccessRequest(subject="u", roles=["analyst"], resource="r"),
                       content="ssn 123-45-6789", last_updated=datetime.now(timezone.utc))
    assert res.decision.decision.value == "REJECT"
    assert res.audit_hash == log.head()
    assert "123-45-6789" not in (tmp_path / "a.jsonl").read_text()
    assert log.verify_chain().valid
