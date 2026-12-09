"""PII-free telemetry & audit payload verification.

Written in Stage 1 against the audit log payload so Stage 2 (structured JSON logs + OpenTelemetry
spans) can import :func:`assert_no_pii_in_mapping` and enforce the exact same guarantee on logs
and span attributes.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Sequence

import pytest
from fastapi.testclient import TestClient

from sovereign_api import create_app
from sovereign_guardrails import scan_text

SAMPLE_PII_ATTRIBUTES = {
    "name": "Priya Sharma",
    "email": "priya.sharma@example.com",
    "ssn": "123-45-6789",
    "credit_card": "4111-1111-1111-1111",
    "aadhaar": "2345 6789 0123",
    "pan": "ABCDE1234F",
    "gstin": "29ABCDE1234F1Z5",
    "phone": "+91 98765 43210",
}


def _iter_strings(obj: Any, path: str = "$"):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield f"{path}.{k}", str(k)
            yield from _iter_strings(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            yield from _iter_strings(item, f"{path}[{idx}]")
    elif isinstance(obj, str):
        yield path, obj


def assert_no_pii_in_mapping(data: Any, *, packs: Sequence[str] = ("US", "IN")) -> None:
    """Assert that no string anywhere in ``data`` contains detectable PII."""
    leaks: list[str] = []
    for path, text in _iter_strings(data):
        findings = scan_text(text, packs=list(packs))
        if findings:
            types = sorted({f.type.value for f in findings})
            leaks.append(f"{path}: {types}")
    assert not leaks, f"PII leaked into telemetry/audit payload: {leaks}"


def test_pii_free_helper_detects_real_pii():
    with pytest.raises(AssertionError, match="PII leaked"):
        assert_no_pii_in_mapping({"payload": {"raw": "ssn 123-45-6789 pan ABCDE1234F"}})


def test_audit_entries_contain_zero_pii_across_full_api_flow(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("SOVEREIGN_ENV", "dev")
    monkeypatch.setenv("SOVEREIGN_ALLOW_DEV_HEADERS", "1")
    monkeypatch.delenv("SOVEREIGN_API_KEY", raising=False)
    monkeypatch.delenv("SOVEREIGN_OIDC_ISSUER", raising=False)

    audit_file = tmp_path / "audit.jsonl"
    admin = {"X-Subject": "alice", "X-Roles": "admin"}
    analyst = {"X-Subject": "bob", "X-Roles": "analyst"}
    guest = {"X-Subject": "eve", "X-Roles": "guest"}

    with TestClient(create_app(audit_path=str(audit_file), db_path=":memory:")) as c:
        # Write entity with full US + IN PII payload
        w = c.post(
            "/entities",
            headers=admin,
            json={
                "entity_id": "cust:pii-1",
                "entity_type": "customer",
                "attributes": SAMPLE_PII_ATTRIBUTES,
                "tags": ["customer.profile"],
                "valid_from": "2026-01-01T00:00:00Z",
            },
        )
        assert w.status_code == 201

        # Privileged read, analyst redacted read, as-of, history, correction, rejected write
        assert c.get("/entities/cust:pii-1", headers=admin).status_code == 200
        assert c.get("/entities/cust:pii-1", headers=analyst).status_code == 200
        assert c.get(
            "/entities/cust:pii-1/as-of",
            params={"valid_at": "2026-06-01T00:00:00Z"},
            headers=analyst,
        ).status_code == 200
        assert c.get("/entities/cust:pii-1/history", headers=admin).status_code == 200
        assert c.post(
            "/entities/cust:pii-1/correct",
            headers=admin,
            json={"attributes": {**SAMPLE_PII_ATTRIBUTES, "name": "Priya S."}},
        ).status_code == 200
        assert c.post(
            "/entities",
            headers=guest,
            json={"entity_id": "cust:pii-2", "entity_type": "customer", "attributes": SAMPLE_PII_ATTRIBUTES},
        ).status_code == 403

        # Policy evaluation with raw PII content
        assert c.post(
            "/guardrails/policy/evaluate",
            headers=analyst,
            json={
                "subject": "bob",
                "roles": ["analyst"],
                "content": "SSN 123-45-6789 PAN ABCDE1234F card 4111-1111-1111-1111",
            },
        ).status_code == 200

        entries = c.get("/audit/entries", params={"limit": 100}, headers=admin).json()["entries"]
        assert len(entries) >= 8

        # Every audit entry must pass the PII-free invariant.
        for entry in entries:
            assert_no_pii_in_mapping(entry)

        # Raw audit file on disk must also contain none of the raw secret values.
        raw_disk = audit_file.read_text(encoding="utf-8")
        for forbidden in ("123-45-6789", "4111-1111-1111-1111", "ABCDE1234F", "priya.sharma@example.com"):
            assert forbidden not in raw_disk
