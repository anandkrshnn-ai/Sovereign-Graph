"""Live OIDC integration tests against a local Keycloak instance.

Start Keycloak with the bundled realm import::

    docker compose --profile oidc up -d
    SOVEREIGN_OIDC_ISSUER=http://localhost:8080/realms/sovereign pytest -q -m oidc

Skipped cleanly when ``SOVEREIGN_OIDC_ISSUER`` is unset or unreachable, unless
``SOVEREIGN_REQUIRE_OIDC=1`` (in which case a missing provider fails the test).
"""
from __future__ import annotations

import os
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from sovereign_api import create_app
from sovereign_auth import Settings

pytestmark = pytest.mark.oidc


def _issuer_or_skip() -> str:
    issuer = os.getenv("SOVEREIGN_OIDC_ISSUER", "").strip().rstrip("/")
    require = os.getenv("SOVEREIGN_REQUIRE_OIDC") == "1"
    if not issuer:
        if require:
            pytest.fail("SOVEREIGN_REQUIRE_OIDC=1 but SOVEREIGN_OIDC_ISSUER is unset")
        pytest.skip("SOVEREIGN_OIDC_ISSUER not set; start Keycloak via `docker compose --profile oidc up -d`")
    try:
        r = httpx.get(f"{issuer}/.well-known/openid-configuration", timeout=3.0)
        r.raise_for_status()
    except Exception as exc:
        if require:
            pytest.fail(f"OIDC issuer unreachable at {issuer}: {exc}")
        pytest.skip(f"OIDC issuer unreachable at {issuer}: {exc}")
    return issuer


def _password_grant_token(issuer: str, username: str, password: str = "sovereign-dev") -> str:
    token_url = f"{issuer}/protocol/openid-connect/token"
    resp = httpx.post(
        token_url,
        data={
            "grant_type": "password",
            "client_id": os.getenv("SOVEREIGN_OIDC_CLIENT_ID", "sovereign-api"),
            "username": username,
            "password": password,
        },
        timeout=5.0,
    )
    resp.raise_for_status()
    return resp.json()["access_token"]


def test_keycloak_oidc_end_to_end_and_cross_tenant_404(tmp_path: Path):
    issuer = _issuer_or_skip()
    alice_tok = _password_grant_token(issuer, "alice")   # admin, tenant=acme
    bob_tok = _password_grant_token(issuer, "bob")       # analyst, tenant=acme
    carol_tok = _password_grant_token(issuer, "carol")   # admin, tenant=globex

    cfg = Settings(
        SOVEREIGN_ENV="production",
        SOVEREIGN_OIDC_ISSUER=issuer,
        SOVEREIGN_OIDC_AUDIENCE=os.getenv("SOVEREIGN_OIDC_AUDIENCE", "sovereign-api"),
        SOVEREIGN_AUDIT_LOG=str(tmp_path / "audit.jsonl"),
        SOVEREIGN_AUDIT_KEY="k" * 32,
    )
    app = create_app(settings=cfg, db_path=":memory:", repo_root=tmp_path / "repo")

    with TestClient(app) as c:
        assert c.get("/audit/verify").status_code == 401

        # Alice (acme admin) writes cust:kc-1
        w = c.post(
            "/entities",
            headers={"Authorization": f"Bearer {alice_tok}"},
            json={"entity_id": "cust:kc-1", "entity_type": "customer", "attributes": {"email": "a@acme.local"}},
        )
        assert w.status_code == 201

        # Bob (acme analyst) reads cust:kc-1 with PII redacted
        r_bob = c.get("/entities/cust:kc-1", headers={"Authorization": f"Bearer {bob_tok}"})
        assert r_bob.status_code == 200
        assert r_bob.json()["redacted"] is True

        # Carol (globex admin) sees 404 (never 403)
        r_carol = c.get("/entities/cust:kc-1", headers={"Authorization": f"Bearer {carol_tok}"})
        assert r_carol.status_code == 404
