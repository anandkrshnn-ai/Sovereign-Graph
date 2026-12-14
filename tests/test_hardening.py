"""Regression tests: audit access, PII policy on reads, key redaction, as-of restrictions."""
import pytest
from fastapi.testclient import TestClient

from sovereign_api import create_app

ADMIN = {"X-Subject": "alice", "X-Roles": "admin"}
ANALYST = {"X-Subject": "bob", "X-Roles": "analyst"}
NOBODY = {"X-Subject": "mallory"}


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.delenv("SOVEREIGN_API_KEY", raising=False)
    monkeypatch.delenv("SOVEREIGN_PII_PACKS", raising=False)
    monkeypatch.setenv("SOVEREIGN_ENV", "dev")
    monkeypatch.setenv("SOVEREIGN_ALLOW_DEV_HEADERS", "1")
    with TestClient(create_app(audit_path=str(tmp_path / "a.jsonl"), db_path=":memory:")) as c:
        yield c


def put(c, attributes, tags=()):
    body = {"entity_id": "e:1", "entity_type": "p", "attributes": attributes, "tags": list(tags)}
    assert c.post("/entities", json=body, headers=ADMIN).status_code == 201


@pytest.mark.parametrize("headers", [NOBODY, ANALYST])
def test_audit_log_is_closed_to_unprivileged(client, headers):
    assert client.post("/audit/log", json={"event_type": "x"}, headers=headers).status_code == 403
    assert client.get("/audit/entries", headers=headers).status_code == 403


def test_external_audit_events_cannot_impersonate(client):
    body = {"event_type": "entity.write", "actor": "root"}
    e = client.post("/audit/log", json=body, headers=ADMIN).json()
    assert (e["actor"], e["event_type"]) == ("alice", "external.entity.write")


def test_policy_evaluate_cannot_spoof_actor_or_tenant(client):
    client.post("/guardrails/policy/evaluate", json={"subject": "root", "tenant": "other"}, headers=NOBODY)
    e = client.get("/audit/entries", headers=ADMIN).json()["entries"][-1]
    assert e["actor"] == "mallory" and e["tenant"] != "other"


def test_high_risk_pii_is_rejected_for_analyst(client):
    put(client, {"ssn": "123-45-6789"})
    assert client.get("/entities/e:1", headers=ANALYST).status_code == 404
    assert client.get("/entities/e:1", headers=ADMIN).status_code == 200


def test_pii_in_keys_is_masked(client):
    put(client, {"john@example.com": 1, "jane@example.com": 2})
    r = client.get("/entities/e:1", headers=ANALYST)
    assert "@example.com" not in r.text
    assert len(r.json()["entity"]["attributes"]) == 2


def test_as_of_respects_current_restrictions(client):
    put(client, {"salary": 100})
    then = client.get("/entities/e:1", headers=ADMIN).json()["entity"]["valid_from"]
    put(client, {"salary": 200}, ["hr.sensitive"])
    r = client.get("/entities/e:1/as-of", headers=ANALYST, params={"valid_at": then})
    assert r.status_code == 403
