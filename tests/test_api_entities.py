"""End-to-end tests for the governed entity slice: write -> store -> read (policy + redaction) -> audit."""
import pytest
from fastapi.testclient import TestClient

from sovereign_api import create_app
from sovereign_guardrails import verhoeff_check_digit

ADMIN = {"X-Subject": "alice", "X-Roles": "admin"}
ANALYST = {"X-Subject": "bob", "X-Roles": "analyst"}
GUEST = {"X-Subject": "eve", "X-Roles": "guest"}
AADHAAR = "49183750264" + str(verhoeff_check_digit("49183750264"))


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.delenv("SOVEREIGN_API_KEY", raising=False)
    monkeypatch.delenv("SOVEREIGN_PII_PACKS", raising=False)
    monkeypatch.setenv("SOVEREIGN_ENV", "dev")
    monkeypatch.setenv("SOVEREIGN_ALLOW_DEV_HEADERS", "1")
    with TestClient(create_app(audit_path=str(tmp_path / "audit.jsonl"), db_path=":memory:")) as client:
        yield client


def put(client, headers=ADMIN, **kw):
    body = {"entity_id": "cust:1", "entity_type": "customer",
            "attributes": {"name": "Ravi", "note": f"aadhaar {AADHAAR}", "email": "ravi@example.com"}, **kw}
    return client.post("/entities", json=body, headers=headers)


def audit_events(client):
    return [e["event_type"] for e in client.get("/audit/entries?limit=1000", headers=ADMIN).json()["entries"]]


def test_write_then_read_current_with_redaction_for_non_privileged(client):
    r = put(client, valid_from="2026-01-01T00:00:00Z")
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["changed"] and body["version_id"] and set(body["pii_types"]) == {"aadhaar", "email"}
    assert AADHAAR not in r.text

    assert client.get("/entities/cust:1", headers=ANALYST).status_code == 404  # government ID
    assert put(client, entity_id="cust:3",
               attributes={"name": "Ravi", "email": "ravi@example.com"}).status_code == 201
    a = client.get("/entities/cust:3", headers=ANALYST)
    assert a.status_code == 200, a.text
    ent = a.json()["entity"]
    assert AADHAAR not in a.text and "ravi@example.com" not in a.text
    assert ent["attributes"]["email"] == "[REDACTED:EMAIL]" and a.json()["redactions"] == 1
    assert ent["attributes"]["name"] == "Ravi"

    adm = client.get("/entities/cust:1", headers=ADMIN)  # privileged role sees raw values
    assert adm.json()["entity"]["attributes"]["note"] == f"aadhaar {AADHAAR}" and adm.json()["redactions"] == 0

    v = client.get("/audit/verify").json()
    assert v["valid"] and v["entries"] == 5
    events = audit_events(client)
    assert events == ["entity.write", "entity.read.current", "entity.write",
                      "entity.read.current", "entity.read.current"]
    log_text = str(client.get("/audit/entries", headers=ADMIN).json())
    assert AADHAAR not in log_text  # audit records types/counts, never raw values


def test_write_requires_privileged_role_and_is_audited(client):
    r = put(client, headers=ANALYST)
    assert r.status_code == 403 and r.json()["detail"]["decision"] == "REJECT"
    assert client.get("/entities/cust:1", headers=ADMIN).status_code == 404
    entries = client.get("/audit/entries", headers=ADMIN).json()["entries"]
    assert entries[0]["event_type"] == "entity.write" and entries[0]["payload"]["applied"] is False


def test_idempotent_write(client):
    assert put(client).json()["changed"] is True
    again = put(client).json()
    assert again["changed"] is False and again["version_id"] is None


def test_as_of_history_and_correct(client):
    put(client, attributes={"limit": 100}, valid_from="2026-01-01T00:00:00Z")
    put(client, attributes={"limit": 200}, valid_from="2026-01-10T00:00:00Z")
    r = client.get("/entities/cust:1/as-of", params={"valid_at": "2026-01-05T00:00:00Z"}, headers=ANALYST)
    assert r.status_code == 200 and r.json()["entity"]["attributes"] == {"limit": 100}
    r = client.get("/entities/cust:1/as-of", params={"valid_at": "2026-01-11T00:00:00Z"}, headers=ANALYST)
    assert r.json()["entity"]["attributes"] == {"limit": 200}

    c = client.post("/entities/cust:1/correct", json={"attributes": {"limit": 250}}, headers=ADMIN)
    assert c.status_code == 200 and c.json()["changed"]
    noop = client.post("/entities/cust:1/correct", json={"attributes": {"limit": 250}}, headers=ADMIN)
    assert noop.json()["changed"] is False  # idempotent correction
    assert client.post("/entities/cust:1/correct", json={"attributes": {"limit": 1}},
                       headers=ANALYST).status_code == 403

    h = client.get("/entities/cust:1/history", headers=ANALYST)
    assert h.status_code == 200 and len(h.json()["versions"]) == 3
    assert sum(1 for v in h.json()["versions"] if v["tx_to"] is not None) == 1  # the retired belief

    r = client.get("/entities/cust:1/as-of", params={"valid_at": "2026-01-01T00:00:00Z"}, headers=ANALYST)
    assert r.json()["entity"]["attributes"] == {"limit": 100}
    missing = client.get("/entities/cust:1/as-of", params={"valid_at": "2025-01-01T00:00:00Z"}, headers=ANALYST)
    assert missing.status_code == 404
    assert client.get("/audit/verify").json()["valid"]


def test_backdated_write_and_overlap_conflict_are_4xx_not_500(client):
    put(client, attributes={"v": 2}, valid_from="2026-01-10T00:00:00Z")
    late = put(client, attributes={"v": 1}, valid_from="2026-01-05T00:00:00Z")
    assert late.status_code == 201 and late.json()["changed"]
    conflict = put(client, attributes={"v": 3}, valid_from="2026-01-07T00:00:00Z")
    assert conflict.status_code == 409 and conflict.json()["error"] == "temporal_conflict"
    entries = client.get("/audit/entries", headers=ADMIN).json()["entries"]
    assert entries[-1]["payload"]["applied"] is False


def test_sensitive_tags_escalate_and_unknown_roles_get_404(client):
    put(client, entity_id="acct:9", attributes={"balance": 10}, tags=["finance.sensitive"])
    assert client.get("/entities/acct:9", headers=ADMIN).status_code == 200
    esc = client.get("/entities/acct:9", headers=ANALYST)
    assert esc.status_code == 403 and esc.json()["detail"]["decision"] == "ESCALATE"
    hidden = client.get("/entities/acct:9", headers=GUEST)
    missing = client.get("/entities/acct:nope", headers=GUEST)
    assert hidden.status_code == missing.status_code == 404
    assert hidden.json() == missing.json()  # rejection is indistinguishable from absence
    # header-supplied resource tags can only add restrictions
    put(client, entity_id="pub:1", attributes={"x": 1}, tags=["public"])
    assert client.get("/entities/pub:1", headers=GUEST).status_code == 200
    assert client.get("/entities/pub:1", headers={**ANALYST, "X-Resource-Tags": "hr.sensitive"}).status_code == 403
    decisions = [e["payload"].get("decision") for e in client.get("/audit/entries?limit=1000", headers=ADMIN).json()["entries"]
                 if e["event_type"].startswith("entity.read")]
    assert "REJECT" in decisions and "ESCALATE" in decisions


def test_numeric_identifiers_are_redacted(client):
    put(client, entity_id="cust:2", attributes={"aadhaar": int(AADHAAR)})
    r = client.get("/entities/cust:2", headers=ANALYST)
    assert r.status_code == 404


def test_validation_errors(client):
    assert put(client, entity_id="bad id with spaces").status_code == 422
    assert client.get("/entities/cust:1/as-of", headers=ANALYST).status_code == 422  # valid_at required


def test_pii_packs_env_toggle(tmp_path, monkeypatch):
    monkeypatch.setenv("SOVEREIGN_PII_PACKS", "US")
    with TestClient(create_app(audit_path=str(tmp_path / "a.jsonl"), db_path=":memory:")) as c:
        r = c.post("/guardrails/pii/scan", json={"text": f"id {AADHAAR}"})
        assert all(f["type"] != "aadhaar" for f in r.json()["findings"])
        r = c.post("/guardrails/pii/scan", json={"text": f"id {AADHAAR}", "packs": ["IN"]})
        assert [f["type"] for f in r.json()["findings"]] == ["aadhaar"]
        assert c.post("/guardrails/pii/scan", json={"text": "x", "packs": ["EU"]}).status_code == 422


def test_semantic_check_answerable(client):
    model = {
        "name": "sales",
        "datasets": [
            {"name": "orders", "fields": [{"name": "cust_id", "type": "int"}, {"name": "amount", "type": "float"}]},
            {"name": "customers", "fields": [{"name": "id", "type": "int"}, {"name": "city"}]},
            {"name": "regions", "fields": [{"name": "city"}, {"name": "zone"}]},
        ],
        "metrics": [{"name": "revenue", "expression": "SUM(amount)", "dataset": "orders", "certified": True}],
        "relationships": [
            {"name": "o_c", "from_dataset": "orders", "from_field": "cust_id", "to_dataset": "customers",
             "to_field": "id"},
            {"name": "c_r", "from_dataset": "customers", "from_field": "city", "to_dataset": "regions",
             "to_field": "city"},
            {"name": "broken", "from_dataset": "orders", "from_field": "nope", "to_dataset": "regions",
             "to_field": "zone"},
        ],
    }
    r = client.post("/semantic/check-answerable", json={"model": model, "metrics": ["revenue"],
                                                        "dimensions": ["regions.zone"]})
    assert r.status_code == 200 and r.json()["answerable"], r.text
    assert r.json()["join_paths"]["revenue"]["regions.zone"] == ["o_c", "c_r"]
    strict = client.post("/semantic/check-answerable", json={"model": model, "metrics": ["revenue"],
                                                             "strict_joins": True})
    assert strict.status_code == 422 and strict.json()["detail"]["error"] == "invalid_joins"
    assert "semantic.check_answerable" in audit_events(client)
