"""Issue #14: production refuses to start against a triple store whose query endpoint is left open.

The store's own SPARQL endpoint bypasses every application control, so in production the operator must declare
how it is fenced (SOVEREIGN_STORE_QUERY_ACCESS=authenticated|network), and ``authenticated`` is verified at
startup with an anonymous probe instead of being taken on trust.
"""
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from sovereign_api.app import create_app
from sovereign_auth import ConfigurationError, Settings
from sovereign_okf.sparql_gate import query_endpoint_requires_auth

ISSUER = "https://issuer.example.com/realms/sg"


def prod(tmp_path, **extra):
    base = dict(SOVEREIGN_ENV="production", SOVEREIGN_OIDC_ISSUER=ISSUER, SOVEREIGN_OIDC_AUDIENCE="sg",
                SOVEREIGN_STORE_URL=None, SOVEREIGN_STORE_QUERY_URL=None, SOVEREIGN_STORE_QUERY_ACCESS=None,
                LOCAL_AI_BASE_URL="http://localhost:11434/v1")
    base.update(extra)
    return Settings(**base)


@contextmanager
def fake_store(status: int):
    seen: list[str] = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            seen.append(self.headers.get("Authorization") or "")
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self.send_response(status)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

    server = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/ds/data", seen
    finally:
        server.shutdown()
        server.server_close()


# ---- configuration gate (pure settings) -------------------------------------------------------------
def test_production_with_a_store_url_and_no_declaration_refuses_to_start(tmp_path):
    cfg = prod(tmp_path, SOVEREIGN_STORE_URL="http://store.internal:3030/ds/data")
    with pytest.raises(ConfigurationError) as exc:
        cfg.validate_startup(audit_path=str(tmp_path / "audit.jsonl"), repo_root=tmp_path / "elsewhere")
    assert "SOVEREIGN_STORE_QUERY_ACCESS" in str(exc.value)


@pytest.mark.parametrize("access", ["authenticated", "network"])
def test_production_with_a_declaration_passes_the_settings_gate(tmp_path, access):
    cfg = prod(tmp_path, SOVEREIGN_STORE_URL="http://store.internal:3030/ds/data", SOVEREIGN_STORE_QUERY_ACCESS=access)
    cfg.validate_startup(audit_path=str(tmp_path / "audit.jsonl"), repo_root=tmp_path / "elsewhere")


def test_unknown_declaration_value_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        prod(tmp_path, SOVEREIGN_STORE_URL="http://x/ds/data", SOVEREIGN_STORE_QUERY_ACCESS="open")


def test_production_without_a_store_is_unaffected(tmp_path):
    prod(tmp_path).validate_startup(audit_path=str(tmp_path / "audit.jsonl"), repo_root=tmp_path / "elsewhere")


def test_dev_with_an_open_store_does_not_refuse(tmp_path):
    cfg = prod(tmp_path, SOVEREIGN_ENV="dev", SOVEREIGN_STORE_URL="http://localhost:3030/ds/data")
    cfg.validate_startup(audit_path=str(tmp_path / "audit.jsonl"), repo_root=tmp_path / "elsewhere")


# ---- the anonymous probe ----------------------------------------------------------------------------
@pytest.mark.parametrize("status", [401, 403])
def test_probe_passes_only_when_the_endpoint_refuses_anonymous_queries(status):
    with fake_store(status) as (url, seen):
        ok, detail = query_endpoint_requires_auth(url)
    assert ok is True and str(status) in detail
    assert seen == [""]  # the probe sent no credentials


@pytest.mark.parametrize("status", [200, 204, 302, 400, 404, 500])
def test_probe_fails_for_anything_but_401_or_403(status):
    with fake_store(status) as (url, _):
        ok, _ = query_endpoint_requires_auth(url)
    assert ok is False


def test_probe_fails_closed_when_the_store_is_unreachable():
    ok, detail = query_endpoint_requires_auth("http://127.0.0.1:9/ds/data", timeout=1.0)
    assert ok is False and "could not" in detail


def test_probe_never_sends_store_credentials(monkeypatch):
    monkeypatch.setenv("SOVEREIGN_STORE_USER", "admin")
    monkeypatch.setenv("SOVEREIGN_STORE_PASSWORD", "hunter2")
    with fake_store(401) as (url, seen):
        query_endpoint_requires_auth(url)
    assert seen == [""]


# ---- create_app wiring -------------------------------------------------------------------------------
def test_create_app_refuses_when_authenticated_is_declared_but_the_endpoint_answers(tmp_path):
    with fake_store(200) as (url, _):
        cfg = prod(tmp_path, SOVEREIGN_STORE_URL=url, SOVEREIGN_STORE_QUERY_ACCESS="authenticated")
        with pytest.raises(ConfigurationError) as exc:
            create_app(audit_path=str(tmp_path / "a.jsonl"), db_path=":memory:", settings=cfg,
                       repo_root=tmp_path / "elsewhere")
    assert "answers anonymous" in str(exc.value) or "not verified" in str(exc.value)


def test_create_app_starts_when_the_endpoint_demands_credentials(tmp_path):
    with fake_store(401) as (url, _):
        cfg = prod(tmp_path, SOVEREIGN_STORE_URL=url, SOVEREIGN_STORE_QUERY_ACCESS="authenticated")
        create_app(audit_path=str(tmp_path / "a.jsonl"), db_path=":memory:", settings=cfg,
                   repo_root=tmp_path / "elsewhere")


def test_create_app_trusts_a_network_declaration_without_probing(tmp_path):
    with fake_store(200) as (url, seen):
        cfg = prod(tmp_path, SOVEREIGN_STORE_URL=url, SOVEREIGN_STORE_QUERY_ACCESS="network")
        create_app(audit_path=str(tmp_path / "a.jsonl"), db_path=":memory:", settings=cfg,
                   repo_root=tmp_path / "elsewhere")
    assert seen == []  # declared, not verified: documented in docs/limitations.md


def test_the_api_exposes_no_sparql_route(tmp_path):
    """The gate is a library path. No HTTP route serves SPARQL, so there is nothing to bypass in the API."""
    cfg = Settings(SOVEREIGN_ENV="dev", SOVEREIGN_STORE_URL=None, SOVEREIGN_STORE_QUERY_ACCESS=None)
    app = create_app(audit_path=str(tmp_path / "a.jsonl"), db_path=":memory:", settings=cfg)
    paths = [getattr(r, "path", "") for r in app.routes]
    assert not [p for p in paths if "sparql" in p.lower() or p.rstrip("/").endswith("/query")]