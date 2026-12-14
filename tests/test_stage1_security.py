"""Stage 1 security tests: route-coverage guardrail, double-locked dev headers, OIDC API auth, cross-tenant 404."""
from __future__ import annotations

import json
import time
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from sovereign_api import PUBLIC_ROUTES, create_app, find_unguarded_routes
from sovereign_auth import ConfigurationError, Settings, TokenVerifier
from sovereign_guardrails import AccessRequest, Decision, PolicyEngine, PolicyRule
from sovereign_okf import RdfLibStore, load_bundle
from sovereign_okf import sync as okf_sync

ISSUER = "https://idp.example.local/realms/sovereign"
JWKS_URI = f"{ISSUER}/protocol/openid-connect/certs"
AUDIENCE = "sovereign-api"


@pytest.fixture(scope="module")
def idp_keys():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
    jwk["kid"] = "stage1-k1"
    jwk["use"] = "sig"
    jwk["alg"] = "RS256"
    return priv, {"keys": [jwk]}


def _bearer(priv, *, sub: str, roles: list[str], tenant: str, claim_style: str = "roles") -> dict[str, str]:
    now = int(time.time())
    payload: dict = {
        "iss": ISSUER,
        "sub": sub,
        "aud": AUDIENCE,
        "iat": now,
        "nbf": now,
        "exp": now + 300,
        "tenant": tenant,
    }
    if claim_style == "roles":
        payload["roles"] = roles
    elif claim_style == "groups":
        payload["groups"] = roles
    elif claim_style == "keycloak":
        payload["realm_access"] = {"roles": roles}
    tok = jwt.encode(payload, priv, algorithm="RS256", headers={"kid": "stage1-k1"})
    return {"Authorization": f"Bearer {tok}"}


# ---- 1. Route-enumeration guardrail (and proof that it fails on an unguarded route) ---------

def test_all_non_public_routes_are_guarded(tmp_path: Path):
    app = create_app(audit_path=str(tmp_path / "audit.jsonl"), db_path=":memory:")
    assert "/health" in PUBLIC_ROUTES and "/healthz" in PUBLIC_ROUTES
    assert find_unguarded_routes(app) == []


def test_route_guardrail_fails_when_unguarded_endpoint_is_added(tmp_path: Path):
    app = create_app(audit_path=str(tmp_path / "audit.jsonl"), db_path=":memory:")

    @app.get("/_test_unguarded")
    def _leaked():
        return {"oops": True}

    unguarded = find_unguarded_routes(app)
    assert unguarded == ["GET /_test_unguarded"]


# ---- 2. Double-locked dev headers (SOVEREIGN_ENV=dev AND SOVEREIGN_ALLOW_DEV_HEADERS=1) -----

def test_dev_headers_ignored_without_second_lock(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("SOVEREIGN_ENV", "dev")
    monkeypatch.delenv("SOVEREIGN_ALLOW_DEV_HEADERS", raising=False)
    monkeypatch.delenv("SOVEREIGN_API_KEY", raising=False)
    monkeypatch.delenv("SOVEREIGN_OIDC_ISSUER", raising=False)

    with TestClient(create_app(audit_path=str(tmp_path / "audit.jsonl"), db_path=":memory:")) as c:
        r = c.post(
            "/entities",
            headers={"X-Subject": "alice", "X-Roles": "admin"},
            json={"entity_id": "cust:1", "entity_type": "customer", "attributes": {"name": "A"}},
        )
        # X-Subject / X-Roles are ignored, so caller is anonymous with roles=[] -> 403 on write!
        assert r.status_code == 403


def test_dev_headers_work_when_double_locked(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("SOVEREIGN_ENV", "dev")
    monkeypatch.setenv("SOVEREIGN_ALLOW_DEV_HEADERS", "1")
    monkeypatch.delenv("SOVEREIGN_API_KEY", raising=False)
    monkeypatch.delenv("SOVEREIGN_OIDC_ISSUER", raising=False)

    with TestClient(create_app(audit_path=str(tmp_path / "audit.jsonl"), db_path=":memory:")) as c:
        r = c.post(
            "/entities",
            headers={"X-Subject": "alice", "X-Roles": "admin"},
            json={"entity_id": "cust:1", "entity_type": "customer", "attributes": {"name": "A"}},
        )
        assert r.status_code == 201


def test_production_refuses_startup_without_oidc(tmp_path: Path):
    cfg = Settings(
        SOVEREIGN_ENV="production",
        SOVEREIGN_OIDC_ISSUER=None,
        SOVEREIGN_AUDIT_LOG=str(tmp_path / "audit.jsonl"),
    )
    with pytest.raises(ConfigurationError):
        create_app(settings=cfg, db_path=":memory:", repo_root=tmp_path / "repo")


# ---- 3. OIDC enforcement & 401 contract (no detail leakage) ---------------------------------

def test_oidc_auth_401_contract_and_header_spoof_ignored(tmp_path: Path, idp_keys):
    priv, jwks = idp_keys
    verifier = TokenVerifier(ISSUER, jwks_uri=JWKS_URI, audience=AUDIENCE, jwks_fetcher=lambda _: jwks)
    cfg = Settings(
        SOVEREIGN_ENV="production",
        SOVEREIGN_OIDC_ISSUER=ISSUER,
        SOVEREIGN_OIDC_AUDIENCE=AUDIENCE,
        SOVEREIGN_AUDIT_LOG=str(tmp_path / "audit.jsonl"),
        SOVEREIGN_AUDIT_KEY="k" * 32,
    )
    app = create_app(settings=cfg, db_path=":memory:", token_verifier=verifier, repo_root=tmp_path / "repo")

    with TestClient(app) as c:
        # Public liveness endpoints remain accessible without auth.
        assert c.get("/health").status_code == 200
        assert c.get("/healthz").status_code == 200

        # Missing token -> exact 401 {"error": "unauthenticated"}
        r = c.get("/audit/verify")
        assert r.status_code == 401
        assert r.json() == {"error": "unauthenticated"}

        # Forged/invalid token -> exact 401 {"error": "unauthenticated"}
        r = c.get("/audit/verify", headers={"Authorization": "Bearer not.a.jwt"})
        assert r.status_code == 401
        assert r.json() == {"error": "unauthenticated"}

        # Spoofed X-Subject / X-Roles headers are ignored completely even with valid analyst JWT.
        bob_headers = _bearer(priv, sub="bob", roles=["analyst"], tenant="acme", claim_style="keycloak")
        bob_headers.update({"X-Subject": "alice", "X-Roles": "admin"})
        r = c.post(
            "/entities",
            headers=bob_headers,
            json={"entity_id": "cust:1", "entity_type": "customer", "attributes": {"name": "A"}},
        )
        assert r.status_code == 403  # analyst cannot write; X-Roles: admin was ignored!


# ---- 4. Cross-tenant 404 isolation across DuckDB, API, audit, policy, and OKF IRIs ---------

def test_cross_tenant_isolation_returns_404_never_403(tmp_path: Path, idp_keys):
    priv, jwks = idp_keys
    verifier = TokenVerifier(ISSUER, jwks_uri=JWKS_URI, audience=AUDIENCE, jwks_fetcher=lambda _: jwks)
    cfg = Settings(
        SOVEREIGN_ENV="production",
        SOVEREIGN_OIDC_ISSUER=ISSUER,
        SOVEREIGN_OIDC_AUDIENCE=AUDIENCE,
        SOVEREIGN_AUDIT_LOG=str(tmp_path / "audit.jsonl"),
        SOVEREIGN_AUDIT_KEY="k" * 32,
    )
    app = create_app(settings=cfg, db_path=":memory:", token_verifier=verifier, repo_root=tmp_path / "repo")

    acme_admin = _bearer(priv, sub="alice", roles=["admin"], tenant="acme", claim_style="roles")
    globex_admin = _bearer(priv, sub="carol", roles=["admin"], tenant="globex", claim_style="groups")

    with TestClient(app) as c:
        # Tenant acme creates cust:1
        w = c.post(
            "/entities",
            headers=acme_admin,
            json={
                "entity_id": "cust:1",
                "entity_type": "customer",
                "attributes": {"name": "Acme Secret", "email": "ceo@acme.example"},
                "valid_from": "2026-01-01T00:00:00Z",
            },
        )
        assert w.status_code == 201

        # Tenant globex cannot see or mutate acme's cust:1 — every route returns 404 (never 403).
        assert c.get("/entities/cust:1", headers=globex_admin).status_code == 404
        assert c.get(
            "/entities/cust:1/as-of",
            params={"valid_at": "2026-06-01T00:00:00Z"},
            headers=globex_admin,
        ).status_code == 404
        assert c.get("/entities/cust:1/history", headers=globex_admin).status_code == 404
        assert c.post(
            "/entities/cust:1/correct",
            headers=globex_admin,
            json={"attributes": {"name": "Tampered"}},
        ).status_code == 404

        # Tenant globex can write its own cust:1 with zero collision.
        w2 = c.post(
            "/entities",
            headers=globex_admin,
            json={"entity_id": "cust:1", "entity_type": "customer", "attributes": {"name": "Globex Own"}},
        )
        assert w2.status_code == 201
        assert c.get("/entities/cust:1", headers=acme_admin).json()["entity"]["attributes"]["name"] == "Acme Secret"
        assert c.get("/entities/cust:1", headers=globex_admin).json()["entity"]["attributes"]["name"] == "Globex Own"

        # Audit entries record tenant and chain remains valid.
        entries = c.get("/audit/entries", headers=acme_admin).json()["entries"]
        tenants_seen = {e.get("tenant") for e in entries}
        assert tenants_seen == {"acme"}  # no cross-tenant audit reads
        assert c.get("/audit/verify", headers=acme_admin).json()["valid"] is True


def test_okf_published_graph_iri_is_tenant_scoped():
    bundle_dir = Path(__file__).resolve().parents[1] / "demo" / "bundles" / "acme_retail"
    bundle = load_bundle(bundle_dir)
    store = RdfLibStore()

    r_acme = okf_sync(bundle, store, tenant="acme", validate=False)
    r_globex = okf_sync(bundle, store, tenant="globex", validate=False)

    assert r_acme.graph == "urn:sg:acme:acme_retail"
    assert r_globex.graph == "urn:sg:globex:acme_retail"
    assert r_acme.published is True and r_globex.published is True


def test_policy_rule_can_scope_by_tenant():
    pe = PolicyEngine(
        rules=[
            PolicyRule(id="allow-acme-read", effect=Decision.ALLOW, tenants=["acme"], actions=["read"]),
        ],
        default_decision=Decision.REJECT,
    )
    assert pe.evaluate(AccessRequest(subject="alice", tenant="acme", action="read")).decision == Decision.ALLOW
    assert pe.evaluate(AccessRequest(subject="carol", tenant="globex", action="read")).decision == Decision.REJECT
