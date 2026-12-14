"""Unit tests for sovereign_auth: OIDC TokenVerifier, claim extraction, JWKS rotation, and Settings."""
from __future__ import annotations

import json
import logging
import time
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from sovereign_auth import (
    AuthError,
    ConfigurationError,
    JWKSClient,
    Settings,
    TokenVerifier,
    extract_roles,
    extract_tenant,
)

ISSUER = "https://idp.example.local/realms/sovereign"
JWKS_URI = f"{ISSUER}/protocol/openid-connect/certs"
AUDIENCE = "sovereign-api"


def _rsa_jwk_pair(kid: str):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
    jwk["kid"] = kid
    jwk["use"] = "sig"
    jwk["alg"] = "RS256"
    return priv, jwk


def _ec_jwk_pair(kid: str):
    priv = ec.generate_private_key(ec.SECP256R1())
    jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(priv.public_key()))
    jwk["kid"] = kid
    jwk["use"] = "sig"
    jwk["alg"] = "ES256"
    return priv, jwk


def _mint(priv, *, kid: str, alg: str = "RS256", extra_claims: dict | None = None, headers: dict | None = None) -> str:
    now = int(time.time())
    payload = {
        "iss": ISSUER,
        "sub": "alice",
        "aud": AUDIENCE,
        "iat": now,
        "nbf": now,
        "exp": now + 300,
    }
    if extra_claims:
        payload.update(extra_claims)
    # A tenant claim is mandatory now; inject one unless the test sets its own.
    if not any(k in payload for k in ("tenant", "org_id", "tid")):
        payload["tenant"] = "acme"
    hdr = {"kid": kid}
    if headers is not None:
        hdr = headers
    return jwt.encode(payload, priv, algorithm=alg, headers=hdr)


# ---- 1. Role & tenant claim extraction (flat, groups, nested Keycloak) ----------------------

def test_roles_claim_flat_roles():
    claims = {"roles": ["admin", "steward"]}
    assert extract_roles(claims) == ["admin", "steward"]


def test_roles_claim_groups():
    claims = {"groups": ["analyst", "finance"]}
    assert extract_roles(claims) == ["analyst", "finance"]


def test_roles_claim_nested_keycloak_realm_access():
    claims = {"realm_access": {"roles": ["compliance", "admin"]}}
    assert extract_roles(claims) == ["compliance", "admin"]


def test_roles_claim_ordered_first_non_empty_wins():
    claims = {"roles": [], "groups": ["analyst"], "realm_access": {"roles": ["admin"]}}
    assert extract_roles(claims, ("roles", "groups", "realm_access.roles")) == ["analyst"]
    # Custom order puts realm_access.roles first.
    assert extract_roles(claims, ("realm_access.roles", "groups", "roles")) == ["admin"]


def test_tenant_claim_ordered_paths_and_validation():
    assert extract_tenant({"tenant": "acme"}) == "acme"
    assert extract_tenant({"tenant": "", "org_id": "globex"}) == "globex"
    assert extract_tenant({"tid": "tenant-123"}) == "tenant-123"
    assert extract_tenant({}, default="default") == "default"
    with pytest.raises(AuthError):
        extract_tenant({"tenant": "../etc/passwd"})


# ---- 2. TokenVerifier: RS256, ES256, JWKS caching & rotation, security rejections -----------

def test_verifier_rs256_and_es256_with_claim_paths():
    rsa_priv, rsa_jwk = _rsa_jwk_pair("rsa-1")
    ec_priv, ec_jwk = _ec_jwk_pair("ec-1")
    jwks = {"keys": [rsa_jwk, ec_jwk]}

    verifier = TokenVerifier(
        ISSUER,
        jwks_uri=JWKS_URI,
        audience=AUDIENCE,
        jwks_fetcher=lambda _uri: jwks,
    )

    tok_rsa = _mint(
        rsa_priv,
        kid="rsa-1",
        alg="RS256",
        extra_claims={"realm_access": {"roles": ["admin"]}, "tenant": "acme"},
    )
    p1 = verifier.verify(tok_rsa)
    assert p1.subject == "alice"
    assert p1.roles == ["admin"]
    assert p1.tenant == "acme"
    assert p1.auth_method == "oidc"

    tok_ec = _mint(
        ec_priv,
        kid="ec-1",
        alg="ES256",
        extra_claims={"sub": "bob", "groups": ["analyst"], "org_id": "globex"},
    )
    p2 = verifier.verify(tok_ec)
    assert p2.subject == "bob"
    assert p2.roles == ["analyst"]
    assert p2.tenant == "globex"


def test_jwks_caching_and_key_rotation():
    priv1, jwk1 = _rsa_jwk_pair("k1")
    priv2, jwk2 = _rsa_jwk_pair("k2")
    state = {"keys": [jwk1], "fetches": 0}

    def fetch(_uri: str) -> dict:
        state["fetches"] += 1
        return {"keys": list(state["keys"])}

    client = JWKSClient(JWKS_URI, ttl_seconds=300, min_refresh_interval=0.0, fetcher=fetch)
    verifier = TokenVerifier(ISSUER, audience=AUDIENCE, jwks_client=client)

    # First verify fetches JWKS once and caches it.
    assert verifier.verify(_mint(priv1, kid="k1")).subject == "alice"
    assert verifier.verify(_mint(priv1, kid="k1")).subject == "alice"
    assert state["fetches"] == 1

    # Rotate keys: k2 replaces k1; unknown kid triggers a single refresh and succeeds.
    state["keys"] = [jwk2]
    assert verifier.verify(_mint(priv2, kid="k2")).subject == "alice"
    assert state["fetches"] == 2

    # Truly unknown kid fails even after refresh.
    with pytest.raises(AuthError):
        verifier.verify(_mint(priv1, kid="unknown-kid"))


def test_verifier_rejects_alg_none_and_disallowed_alg():
    priv, jwk = _rsa_jwk_pair("k1")
    verifier = TokenVerifier(ISSUER, jwks_uri=JWKS_URI, audience=AUDIENCE, jwks_fetcher=lambda _: {"keys": [jwk]})

    # alg: none forged token
    none_tok = jwt.encode(
        {"iss": ISSUER, "sub": "alice", "aud": AUDIENCE, "exp": int(time.time()) + 300},
        key=None,
        algorithm="none",
        headers={"kid": "k1"},
    )
    with pytest.raises(AuthError):
        verifier.verify(none_tok)

    # HS256 symmetric token not in allowlist
    hs_tok = jwt.encode(
        {"iss": ISSUER, "sub": "alice", "aud": AUDIENCE, "exp": int(time.time()) + 300},
        key="s" * 32,
        algorithm="HS256",
        headers={"kid": "k1"},
    )
    with pytest.raises(AuthError):
        verifier.verify(hs_tok)

    # Reject 'none' in allowed_algorithms constructor
    with pytest.raises(ValueError):
        TokenVerifier(ISSUER, allowed_algorithms=("RS256", "none"))


def test_verifier_rejects_missing_kid_oversized_wrong_iss_aud_exp_nbf():
    priv, jwk = _rsa_jwk_pair("k1")
    verifier = TokenVerifier(
        ISSUER,
        jwks_uri=JWKS_URI,
        audience=AUDIENCE,
        leeway_seconds=10,
        max_token_bytes=2048,
        jwks_fetcher=lambda _: {"keys": [jwk]},
    )

    # Missing kid
    with pytest.raises(AuthError):
        verifier.verify(_mint(priv, kid="k1", headers={}))

    # Oversized token
    huge = _mint(priv, kid="k1", extra_claims={"pad": "x" * 3000})
    with pytest.raises(AuthError):
        verifier.verify(huge)

    # Wrong issuer
    with pytest.raises(AuthError):
        verifier.verify(_mint(priv, kid="k1", extra_claims={"iss": "https://evil.example"}))

    # Wrong audience
    with pytest.raises(AuthError):
        verifier.verify(_mint(priv, kid="k1", extra_claims={"aud": "other-api"}))

    # Expired beyond leeway
    with pytest.raises(AuthError):
        verifier.verify(_mint(priv, kid="k1", extra_claims={"exp": int(time.time()) - 60}))

    # Expired within leeway (accepted)
    assert verifier.verify(_mint(priv, kid="k1", extra_claims={"exp": int(time.time()) - 5})).subject == "alice"

    # Future nbf beyond leeway
    with pytest.raises(AuthError):
        verifier.verify(_mint(priv, kid="k1", extra_claims={"nbf": int(time.time()) + 60}))

    # Empty sub
    with pytest.raises(AuthError):
        verifier.verify(_mint(priv, kid="k1", extra_claims={"sub": ""}))


# ---- 3. Settings startup-refusal matrix & audience warning ----------------------------------

def test_production_startup_refusal_matrix(tmp_path: Path):
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    outside_audit = tmp_path / "var_log" / "audit.jsonl"

    # Every single production violation collected and refused
    bad = Settings(
        SOVEREIGN_ENV="production",
        SOVEREIGN_API_KEY="change-me",
        SOVEREIGN_OIDC_ISSUER=None,
        SOVEREIGN_ALLOW_DEV_HEADERS=True,
        SOVEREIGN_AUDIT_LOG=str(repo_root / "data" / "audit.jsonl"),
        LOCAL_AI_BASE_URL="https://api.openai.com/v1",
        SOVEREIGN_ALLOW_REMOTE_LLM=False,
    )
    with pytest.raises(ConfigurationError) as exc_info:
        bad.validate_startup(repo_root=repo_root)
    msg = str(exc_info.value)
    assert "change-me" in msg
    assert "SOVEREIGN_OIDC_ISSUER" in msg
    assert "SOVEREIGN_ALLOW_DEV_HEADERS" in msg
    assert "SOVEREIGN_AUDIT_LOG" in msg
    assert "LOCAL_AI_BASE_URL" in msg
    assert "SOVEREIGN_AUDIT_KEY" in msg

    # Valid production config passes
    good = Settings(
        SOVEREIGN_ENV="production",
        SOVEREIGN_AUDIT_KEY="k" * 32,
        SOVEREIGN_OIDC_ISSUER=ISSUER,
        SOVEREIGN_OIDC_AUDIENCE=AUDIENCE,
        SOVEREIGN_ALLOW_DEV_HEADERS=False,
        SOVEREIGN_AUDIT_LOG=str(outside_audit),
        LOCAL_AI_BASE_URL="http://localhost:11434/v1",
        SOVEREIGN_ALLOW_REMOTE_LLM=False,
    )
    good.validate_startup(repo_root=repo_root)

    # Remote LLM allowed only when explicitly opted in
    good_remote = good.model_copy(
        update={"local_ai_base_url": "https://api.openai.com/v1", "allow_remote_llm": True}
    )
    good_remote.validate_startup(repo_root=repo_root)


def test_oidc_unset_audience_logs_startup_warning(caplog, tmp_path: Path):
    cfg = Settings(
        SOVEREIGN_ENV="dev",
        SOVEREIGN_OIDC_ISSUER=ISSUER,
        SOVEREIGN_OIDC_AUDIENCE=None,
        SOVEREIGN_AUDIT_LOG=str(tmp_path / "audit.jsonl"),
    )
    with caplog.at_level(logging.WARNING, logger="sovereign_auth.settings"):
        cfg.validate_startup(repo_root=tmp_path / "other")
    assert any("SOVEREIGN_OIDC_AUDIENCE is unset" in rec.message for rec in caplog.records)


def test_api_key_constant_time_comparison():
    cfg = Settings(SOVEREIGN_ENV="dev", SOVEREIGN_API_KEY="top-secret-key")
    assert cfg.api_key_matches("top-secret-key") is True
    assert cfg.api_key_matches("wrong-key") is False
    assert cfg.api_key_matches(None) is False


# ---- Stage 1 review fixes: fail-closed tenancy and fail-safe environment defaults -----------

def test_token_without_a_tenant_claim_is_rejected():
    """A token with no tenant claim must not silently join a shared bucket."""
    priv, jwk = _rsa_jwk_pair("rsa-1")
    verifier = TokenVerifier(ISSUER, jwks_uri=JWKS_URI, audience=AUDIENCE,
                             jwks_fetcher=lambda _uri: {"keys": [jwk]})
    token = _mint(priv, kid="rsa-1", extra_claims={"tenant": "", "org_id": "", "tid": ""})
    with pytest.raises(AuthError, match="tenant"):
        verifier.verify(token)


def test_tenant_default_is_honoured_when_configured_explicitly():
    """Single-tenant deployments may opt in to a default; it must be deliberate."""
    priv, jwk = _rsa_jwk_pair("rsa-1")
    verifier = TokenVerifier(ISSUER, jwks_uri=JWKS_URI, audience=AUDIENCE,
                             jwks_fetcher=lambda _uri: {"keys": [jwk]},
                             default_tenant="solo")
    token = _mint(priv, kid="rsa-1", extra_claims={"tenant": ""})
    assert verifier.verify(token).tenant == "solo"


def test_environment_defaults_to_production(monkeypatch):
    """Forgetting SOVEREIGN_ENV must not leave a deployment in the dev posture."""
    monkeypatch.delenv("SOVEREIGN_ENV", raising=False)
    assert Settings().env == "production"


def test_default_tenant_is_unset_by_default(monkeypatch):
    monkeypatch.delenv("SOVEREIGN_DEFAULT_TENANT", raising=False)
    assert Settings().default_tenant is None
