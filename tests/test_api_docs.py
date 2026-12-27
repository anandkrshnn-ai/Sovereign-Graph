"""FastAPI's interactive docs and schema routes are development tools, not production surface.

In SOVEREIGN_ENV=production they would be served without credentials (they sit outside the route guard), so the
app is built without them. In dev they stay available. /health is unaffected either way.
"""
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sovereign_api import create_app
from sovereign_auth import Settings, TokenVerifier

ISSUER = "https://idp.example.test/realms/sovereign"
AUDIENCE = "sovereign-api"
DOC_PATHS = ["/docs", "/redoc", "/openapi.json"]


def _production(tmp_path: Path):
    cfg = Settings(
        SOVEREIGN_ENV="production",
        SOVEREIGN_OIDC_ISSUER=ISSUER,
        SOVEREIGN_OIDC_AUDIENCE=AUDIENCE,
        SOVEREIGN_AUDIT_LOG=str(tmp_path / "audit.jsonl"),
    )
    verifier = TokenVerifier(ISSUER, audience=AUDIENCE, jwks_fetcher=lambda _: {"keys": []})
    return create_app(settings=cfg, db_path=":memory:", token_verifier=verifier, repo_root=tmp_path / "repo")


def _dev(tmp_path: Path):
    cfg = Settings(
        SOVEREIGN_ENV="dev",
        SOVEREIGN_ALLOW_DEV_HEADERS=True,
        SOVEREIGN_AUDIT_LOG=str(tmp_path / "audit.jsonl"),
    )
    return create_app(settings=cfg, db_path=":memory:")


@pytest.mark.parametrize("path", DOC_PATHS + ["/docs/oauth2-redirect"])
def test_production_serves_no_docs_or_schema(tmp_path, path):
    with TestClient(_production(tmp_path)) as client:
        assert client.get(path).status_code == 404


def test_production_app_is_built_without_the_doc_urls(tmp_path):
    app = _production(tmp_path)
    assert (app.docs_url, app.redoc_url, app.openapi_url) == (None, None, None)
    registered = {getattr(r, "path", None) for r in app.routes}
    assert not registered & set(DOC_PATHS)


@pytest.mark.parametrize("path", DOC_PATHS)
def test_dev_still_serves_docs_and_schema(tmp_path, path):
    with TestClient(_dev(tmp_path)) as client:
        assert client.get(path).status_code == 200


def test_health_is_unchanged_in_both_environments(tmp_path):
    with TestClient(_production(tmp_path)) as prod, TestClient(_dev(tmp_path / "dev")) as dev:
        p, d = prod.get("/health"), dev.get("/health")
    assert p.status_code == d.status_code == 200
    assert p.json() == d.json() and p.json()["status"] == "ok"


def test_production_still_requires_authentication_elsewhere(tmp_path):
    with TestClient(_production(tmp_path)) as client:
        assert client.get("/audit/verify").status_code == 401  # unchanged: 401, not 404
