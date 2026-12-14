import pytest
from fastapi.testclient import TestClient

from sovereign_api import create_app


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("SOVEREIGN_ENV", "dev")
    monkeypatch.delenv("SOVEREIGN_API_KEY", raising=False)
    monkeypatch.setenv("SOVEREIGN_ALLOW_DEV_HEADERS", "1")
    with TestClient(create_app(audit_path=str(tmp_path / "audit.jsonl"), db_path=":memory:")) as client:
        client.headers.update({"X-Subject": "alice", "X-Roles": "admin"})
        yield client


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"


def test_pii_scan_and_redact(client):
    r = client.post("/guardrails/pii/scan", json={"text": "mail a@b.com ssn 123-45-6789"})
    body = r.json()
    assert r.status_code == 200 and body["count"] == 2 and body["has_pii"]
    assert "123-45-6789" not in r.text
    r = client.post("/guardrails/pii/redact", json={"text": "mail a@b.com"})
    assert r.json()["redacted"] == "mail [REDACTED:EMAIL]"


def test_policy_evaluate(client):
    r = client.post("/guardrails/policy/evaluate", json={
        "subject": "alice", "roles": ["analyst"], "resource": "ledger", "resource_tags": ["finance.sensitive"]})
    assert r.status_code == 200
    body = r.json()
    assert body["decision"]["decision"] == "ESCALATE" and body["audit_hash"]
    r = client.post("/guardrails/policy/evaluate", json={"roles": ["analyst"], "content": "card 4111111111111111"})
    assert r.json()["decision"]["decision"] == "REJECT"
    assert r.json()["pii"][0]["type"] == "credit_card"


def test_policy_rules_listed(client):
    assert client.get("/guardrails/policy/rules").json()["default_decision"] == "REJECT"


def test_freshness_check(client):
    r = client.post("/guardrails/freshness/check", json={"last_updated": "2000-01-01T00:00:00Z"})
    assert r.status_code == 200 and r.json()["stale"] is True
    r = client.post("/guardrails/freshness/check", json={})
    assert r.json()["status"] == "unknown"
    assert client.post("/guardrails/freshness/check", json={"max_age_seconds": 0}).status_code == 422


def test_audit_log_and_verify(client):
    assert client.get("/audit/verify").json() == {
        "valid": True, "entries": 0, "head_hash": "0" * 64, "first_invalid_seq": None, "error": None,
        "signed": False}
    e = client.post("/audit/log", json={"event_type": "note", "payload": {"x": 1}}).json()
    assert e["seq"] == 0
    client.post("/guardrails/policy/evaluate", json={"roles": ["admin"]})
    v = client.get("/audit/verify").json()
    assert v["valid"] and v["entries"] == 2
    assert client.get("/audit/entries?limit=1").json()["count"] == 1


def test_audit_tamper_detected_via_api(client, tmp_path):
    client.post("/audit/log", json={"event_type": "a"})
    client.post("/audit/log", json={"event_type": "b"})
    p = tmp_path / "audit.jsonl"
    p.write_text(p.read_text().replace('"event_type":"external.a"', '"event_type":"external.z"'))
    v = client.get("/audit/verify").json()
    assert v["valid"] is False and v["first_invalid_seq"] == 0


def test_api_key_enforced(tmp_path, monkeypatch):
    monkeypatch.setenv("SOVEREIGN_API_KEY", "s3cret")
    with TestClient(create_app(audit_path=str(tmp_path / "a.jsonl"), db_path=":memory:")) as c:
        assert c.get("/health").status_code == 200
        assert c.get("/audit/verify").status_code == 401
        assert c.get("/audit/verify", headers={"X-API-Key": "s3cret"}).status_code == 200


def test_many_app_instances_do_not_leak_threads(tmp_path):
    """Regression: an unclosed TestClient leaves a portal thread behind.

    Before the lifespan hook and the `with TestClient(...)` fixtures, a full run
    exhausted the process thread budget and failed with `RuntimeError: can't
    start new thread` in whichever test happened to run next.
    """
    import threading

    before = threading.active_count()
    for i in range(30):
        with TestClient(create_app(audit_path=str(tmp_path / f"a{i}.jsonl"), db_path=":memory:")) as c:
            assert c.get("/health").status_code == 200
    assert threading.active_count() <= before + 2, f"threads grew from {before} to {threading.active_count()}"
