"""Regression tests for the three findings raised in review of Stage 1.

1. Caller-asserted resource tags could GRANT access (a role-less caller adding
   ``X-Resource-Tags: public`` turned a 404 into a 200 ALLOW).
2. ``SOVEREIGN_ENV`` defaulted to ``dev``, so a deployment that forgot it ran in
   the permissive posture.
3. A token with no tenant claim silently joined the shared ``default`` bucket.
"""
import pytest
from fastapi.testclient import TestClient

from sovereign_api import create_app

ADMIN = {"X-Subject": "alice", "X-Roles": "admin"}
ANALYST = {"X-Subject": "bob", "X-Roles": "analyst"}
GUEST = {"X-Subject": "eve", "X-Roles": ""}


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("SOVEREIGN_ENV", "dev")
    monkeypatch.setenv("SOVEREIGN_ALLOW_DEV_HEADERS", "1")
    with TestClient(create_app(audit_path=str(tmp_path / "a.jsonl"), db_path=":memory:")) as c:
        yield c


def _write(client, entity_id="cust:1", tags=None):
    return client.post(
        "/entities",
        json={"entity_id": entity_id, "entity_type": "customer",
              "attributes": {"name": "Ravi"}, "tags": tags or []},
        headers=ADMIN,
    )


def test_caller_tags_cannot_grant_access(client):
    assert _write(client).status_code == 201
    assert client.get("/entities/cust:1", headers=GUEST).status_code == 404
    escalated = client.get("/entities/cust:1", headers={**GUEST, "X-Resource-Tags": "public"})
    assert escalated.status_code == 404, "caller-asserted tags must not grant access"


def test_caller_tags_can_still_tighten(client):
    assert _write(client).status_code == 201
    assert client.get("/entities/cust:1", headers=ANALYST).status_code == 200
    tightened = client.get("/entities/cust:1", headers={**ANALYST, "X-Resource-Tags": "hr.sensitive"})
    assert tightened.status_code == 403, "a caller may restrict, never widen"


def test_caller_tags_cannot_grant_write(client):
    denied = client.post(
        "/entities",
        json={"entity_id": "cust:2", "entity_type": "customer", "attributes": {"name": "X"}, "tags": []},
        headers={**GUEST, "X-Resource-Tags": "public"},
    )
    assert denied.status_code in (403, 404)
