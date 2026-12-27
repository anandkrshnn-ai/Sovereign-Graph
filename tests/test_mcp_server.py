"""Read-only MCP facade (#12): four governed tools over stdio, same auth/policy/audit path as HTTP.

Invariants proved here: every tool resolves a verified principal (deny by default), identity/tenant never come
from tool arguments, every call is policy-decided and audited, a REJECTed entity read is indistinguishable from a
missing one, another tenant's bundle/entities are "not found", and nothing leaves the machine.
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from mcp import Client, StdioServerParameters

from sovereign_api import create_app
from sovereign_api.mcp_server import GUARDED_TOOLS, build_server, find_unguarded_tools
from sovereign_auth import ConfigurationError, Settings, TokenVerifier
from sovereign_guardrails import AuditLog

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "demo" / "bundles" / "acme_retail"
NOW = datetime(2026, 12, 6, tzinfo=timezone.utc)
TOOLS = {"check_answerable", "okf_read_concept", "entity_as_of", "audit_verify"}
ISSUER = "https://idp.example.test/realms/sovereign"
AUDIENCE = "sovereign-api"
ADMIN = {"X-Subject": "alice", "X-Roles": "admin"}
MODEL = {
    "name": "sales",
    "datasets": [{"name": "orders", "fields": [{"name": "amount", "type": "float"}, {"name": "region"}]}],
    "metrics": [{"name": "revenue", "expression": "SUM(amount)", "dataset": "orders", "certified": True}],
}


def run(coro):
    return asyncio.run(coro)


def dev_cfg(tmp_path: Path, monkeypatch, tenant: str = "acme") -> Settings:
    for k in ("SOVEREIGN_API_KEY", "SOVEREIGN_OIDC_ISSUER", "SOVEREIGN_PII_PACKS"):
        monkeypatch.delenv(k, raising=False)
    return Settings(
        SOVEREIGN_ENV="dev",
        SOVEREIGN_ALLOW_DEV_HEADERS="1",
        SOVEREIGN_DEFAULT_TENANT=tenant,
        SOVEREIGN_AUDIT_LOG=str(tmp_path / "audit.jsonl"),
    )


def seed_entities(cfg: Settings, db: str) -> None:
    """Write entities through the HTTP API (the MCP facade has no write tool), then release the DuckDB file."""
    with TestClient(create_app(settings=cfg, db_path=db)) as c:
        for eid, attrs, tags in (
            ("cust:1", {"name": "Ravi"}, []),
            ("acct:9", {"balance": 10}, ["finance.sensitive"]),
        ):
            r = c.post(
                "/entities",
                headers=ADMIN,
                json={"entity_id": eid, "entity_type": "thing", "attributes": attrs, "tags": tags,
                      "valid_from": "2026-01-01T00:00:00Z"},
            )
            assert r.status_code == 201, r.text


@pytest.fixture()
def env(tmp_path, monkeypatch):
    cfg = dev_cfg(tmp_path, monkeypatch)
    db = str(tmp_path / "mem.duckdb")
    seed_entities(cfg, db)
    audit_before = AuditLog(cfg.resolved_audit_log()).read()
    return {"cfg": cfg, "db": db, "tmp": tmp_path, "seeded": len(audit_before)}


def server(env, *, roles="analyst", subject="bob", bundles=None, **kw):
    return build_server(
        env["cfg"],
        db_path=env["db"],
        bundles={"acme": DEMO} if bundles is None else bundles,
        subject=subject,
        roles=roles,
        clock=lambda: NOW,
        **kw,
    )


async def call(srv, name, args=None):
    async with Client(srv) as c:
        return await c.call_tool(name, args or {})


def audit_events(env):
    return AuditLog(env["cfg"].resolved_audit_log()).read()[env["seeded"]:]


# ---- surface ---------------------------------------------------------------------------------
def test_exposes_exactly_the_four_read_only_tools(env):
    async def go():
        async with Client(server(env)) as c:
            return (await c.list_tools()).tools

    tools = run(go())
    assert {t.name for t in tools} == TOOLS
    assert set(GUARDED_TOOLS) == TOOLS
    assert all(t.annotations is not None and t.annotations.read_only_hint is True for t in tools)
    assert all(t.annotations.destructive_hint is False for t in tools)


# ---- OKF decisions: ALLOW / ESCALATE / REJECT are results, and all are audited ---------------
def test_okf_allow_escalate_reject_are_first_class_and_audited(env):
    out = {}
    for cid in ("metrics/gross-margin", "skills/run-on-bq", "metrics/gross-margin-legacy"):
        r = run(call(server(env), "okf_read_concept", {"concept_id": cid}))
        assert not r.is_error
        out[cid] = r.structured_content
    assert out["metrics/gross-margin"]["decision"] == "ALLOW"
    assert out["metrics/gross-margin"]["concept"]["id"] == "metrics/gross-margin"
    assert out["skills/run-on-bq"]["decision"] == "ESCALATE" and out["skills/run-on-bq"]["rule"] == "okf.unverified"
    assert out["skills/run-on-bq"]["concept"] is None  # nothing served without a human: verified entry
    assert out["metrics/gross-margin-legacy"]["decision"] == "REJECT"
    assert out["metrics/gross-margin-legacy"]["concept"] is None
    ev = [e for e in audit_events(env) if e["event_type"] == "okf.check"]
    assert [e["payload"]["decision"] for e in ev] == ["ALLOW", "ESCALATE", "REJECT"]
    assert {e["tenant"] for e in ev} == {"acme"} and {e["actor"] for e in ev} == {"bob"}
    assert [e["hash"] for e in ev] == [out[c]["audit_hash"] for c in out]
    assert AuditLog(env["cfg"].resolved_audit_log()).verify_chain().valid


def test_okf_only_read_and_serve_value_intents_are_reachable(env):
    ok = run(call(server(env), "okf_read_concept", {"concept_id": "metrics/gross-margin", "intent": "serve_value"}))
    assert not ok.is_error and ok.structured_content["decision"] == "ALLOW"
    for bad in ("historical", "author"):  # historical skips the trust-tier check; author is a write intent
        r = run(call(server(env), "okf_read_concept", {"concept_id": "skills/run-on-bq", "intent": bad}))
        assert r.is_error


def test_okf_attested_value_without_receipt_is_refused_and_receipt_cannot_be_claimed(env):
    r = run(call(server(env), "okf_read_concept",
                 {"concept_id": "computations/gross-margin-period", "intent": "serve_value", "has_receipt": True}))
    # has_receipt is not a tool argument: the claim is rejected or ignored, never honoured.
    if not r.is_error:
        assert r.structured_content["decision"] == "REFUSE"


def test_okf_unknown_concept_and_other_tenant_look_identical(env):
    missing = run(call(server(env), "okf_read_concept", {"concept_id": "metrics/nope"}))
    other = run(call(server(env, bundles={"globex": DEMO}), "okf_read_concept", {"concept_id": "metrics/gross-margin"}))
    unbound = run(call(server(env, bundles={}), "okf_read_concept", {"concept_id": "metrics/gross-margin"}))
    assert missing.structured_content == other.structured_content == unbound.structured_content
    assert missing.structured_content["found"] is False and missing.structured_content["decision"] is None


# ---- entity as-of: same results as HTTP, 404 for REJECT == missing ----------------------------
def test_entity_as_of_allow_escalate_and_reject_matches_missing(env):
    args = {"valid_at": "2026-06-01T00:00:00Z"}
    ok = run(call(server(env), "entity_as_of", {"entity_id": "cust:1", **args})).structured_content
    assert ok["decision"] == "ALLOW" and ok["entity"]["attributes"] == {"name": "Ravi"}
    esc = run(call(server(env), "entity_as_of", {"entity_id": "acct:9", **args})).structured_content
    assert esc["decision"] == "ESCALATE" and "entity" not in esc
    hidden = run(call(server(env, roles="guest"), "entity_as_of", {"entity_id": "acct:9", **args}))
    missing = run(call(server(env, roles="guest"), "entity_as_of", {"entity_id": "acct:nope", **args}))
    assert hidden.structured_content == missing.structured_content == {"found": False, "decision": None}
    reads = [e for e in audit_events(env) if e["event_type"] == "entity.read.as_of"]
    assert [e["payload"].get("decision") for e in reads] == ["ALLOW", "ESCALATE", "REJECT", None]
    assert all(e["tenant"] == "acme" for e in reads)


def test_entity_other_tenant_gets_not_found_and_cannot_set_tenant_by_argument(env):
    globex = Settings(SOVEREIGN_ENV="dev", SOVEREIGN_ALLOW_DEV_HEADERS="1", SOVEREIGN_DEFAULT_TENANT="globex",
                      SOVEREIGN_AUDIT_LOG=env["cfg"].resolved_audit_log())
    srv = build_server(globex, db_path=env["db"], bundles={"acme": DEMO}, subject="eve", roles="admin",
                       clock=lambda: NOW)
    r = run(call(srv, "entity_as_of", {"entity_id": "cust:1", "valid_at": "2026-06-01T00:00:00Z"}))
    assert r.structured_content == {"found": False, "decision": None}
    spoof = run(call(srv, "entity_as_of", {"entity_id": "cust:1", "valid_at": "2026-06-01T00:00:00Z",
                                           "tenant": "acme", "roles": ["admin"], "subject": "alice"}))
    assert spoof.is_error or spoof.structured_content == {"found": False, "decision": None}
    okf = run(call(srv, "okf_read_concept", {"concept_id": "metrics/gross-margin", "tenant": "acme"}))
    assert okf.is_error or okf.structured_content["found"] is False


def test_entity_bad_valid_at_is_an_argument_error_not_a_crash(env):
    r = run(call(server(env), "entity_as_of", {"entity_id": "cust:1", "valid_at": "not-a-date"}))
    assert r.is_error


# ---- check_answerable and audit verify ---------------------------------------------------------
def test_check_answerable_and_audit_verify(env):
    r = run(call(server(env), "check_answerable", {"model": MODEL, "metrics": ["revenue"], "dimensions": ["orders.region"]}))
    assert not r.is_error and "answerable" in r.structured_content
    assert any(e["event_type"] == "semantic.check_answerable" and e["tenant"] == "acme" for e in audit_events(env))
    v = run(call(server(env), "audit_verify")).structured_content
    assert v["valid"] is True and v["entries"] >= 1


# ---- identity: the same TokenVerifier path as HTTP --------------------------------------------
@pytest.fixture(scope="module")
def idp():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
    jwk.update(kid="mcp-k1", use="sig", alg="RS256")
    return priv, {"keys": [jwk]}


def token(priv, *, sub="bob", roles=("analyst",), tenant="acme", exp_in=300):
    now = int(time.time())
    return jwt.encode(
        {"iss": ISSUER, "sub": sub, "aud": AUDIENCE, "iat": now, "nbf": now, "exp": now + exp_in,
         "tenant": tenant, "roles": list(roles)},
        priv, algorithm="RS256", headers={"kid": "mcp-k1"})


def prod_cfg(tmp_path):
    return Settings(SOVEREIGN_ENV="production", SOVEREIGN_OIDC_ISSUER=ISSUER, SOVEREIGN_OIDC_AUDIENCE=AUDIENCE,
                    SOVEREIGN_AUDIT_LOG=str(tmp_path / "audit.jsonl"))


def oidc_server(tmp_path, idp, tok, db):
    priv, jwks = idp
    verifier = TokenVerifier(ISSUER, jwks_uri=ISSUER + "/certs", audience=AUDIENCE, jwks_fetcher=lambda _: jwks)
    return build_server(prod_cfg(tmp_path), db_path=db, bundles={"acme": DEMO}, token=tok, token_verifier=verifier,
                        repo_root=tmp_path / "repo", clock=lambda: NOW)


def test_oidc_token_gives_tenant_and_roles_from_claims(env, tmp_path, idp):
    srv = oidc_server(tmp_path, idp, token(idp[0], tenant="acme"), env["db"])
    r = run(call(srv, "okf_read_concept", {"concept_id": "metrics/gross-margin"}))
    assert r.structured_content["decision"] == "ALLOW"
    e = [x for x in AuditLog(str(tmp_path / "audit.jsonl")).read() if x["event_type"] == "okf.check"][-1]
    assert e["tenant"] == "acme" and e["actor"] == "bob"


def test_oidc_other_tenant_token_gets_not_found(env, tmp_path, idp):
    srv = oidc_server(tmp_path, idp, token(idp[0], tenant="globex"), env["db"])
    r = run(call(srv, "okf_read_concept", {"concept_id": "metrics/gross-margin"}))
    assert r.structured_content == {"found": False, "decision": None}


@pytest.mark.parametrize("bad", ["not.a.jwt", "expired"])
def test_unauthenticated_calls_are_refused_for_every_tool(env, tmp_path, idp, bad):
    tok = token(idp[0], exp_in=-3600) if bad == "expired" else bad
    srv = oidc_server(tmp_path, idp, tok, env["db"])
    calls = {
        "check_answerable": {"model": MODEL, "metrics": ["revenue"]},
        "okf_read_concept": {"concept_id": "metrics/gross-margin"},
        "entity_as_of": {"entity_id": "cust:1", "valid_at": "2026-06-01T00:00:00Z"},
        "audit_verify": {},
    }
    assert set(calls) == TOOLS

    async def go():
        async with Client(srv) as c:
            names = {t.name for t in (await c.list_tools()).tools}
            return names, {n: await c.call_tool(n, calls[n]) for n in sorted(names)}

    names, results = run(go())
    assert names == TOOLS
    for name, r in results.items():
        assert r.is_error, name
        text = json.dumps([getattr(b, "text", "") for b in r.content])
        assert "unauthenticated" in text and "Ravi" not in text and "gross" not in text, name


def test_missing_token_with_oidc_refuses_to_start(tmp_path, idp):
    with pytest.raises(ConfigurationError):
        oidc_server(tmp_path, idp, None, ":memory:")


def test_non_oidc_without_the_dev_double_lock_refuses_to_start(tmp_path, monkeypatch):
    monkeypatch.delenv("SOVEREIGN_API_KEY", raising=False)
    monkeypatch.delenv("SOVEREIGN_OIDC_ISSUER", raising=False)
    for lock in ({"SOVEREIGN_ENV": "dev"}, {"SOVEREIGN_ENV": "staging", "SOVEREIGN_ALLOW_DEV_HEADERS": "1"}):
        cfg = Settings(**lock, SOVEREIGN_AUDIT_LOG=str(tmp_path / "a.jsonl"))
        with pytest.raises(ConfigurationError):
            build_server(cfg, db_path=":memory:", bundles={}, subject="mallory", roles="admin")


def test_production_startup_validation_is_the_same_as_http(tmp_path):
    cfg = Settings(SOVEREIGN_ENV="production", SOVEREIGN_OIDC_ISSUER=None,
                   SOVEREIGN_AUDIT_LOG=str(tmp_path / "a.jsonl"))
    with pytest.raises(ConfigurationError):
        build_server(cfg, db_path=":memory:", bundles={}, token="x", repo_root=tmp_path / "repo")
    unsafe = Settings(SOVEREIGN_ENV="production", SOVEREIGN_OIDC_ISSUER=ISSUER, SOVEREIGN_ALLOW_DEV_HEADERS="1",
                      SOVEREIGN_AUDIT_LOG=str(tmp_path / "a.jsonl"))
    with pytest.raises(ConfigurationError):
        build_server(unsafe, db_path=":memory:", bundles={}, token="x", repo_root=tmp_path / "repo")


def test_bundle_tenant_names_are_validated(env):
    with pytest.raises(ConfigurationError):
        server(env, bundles={"../evil": DEMO})


# ---- guardrail: no tool without a guard decision ----------------------------------------------
def test_every_registered_tool_has_a_guard(env):
    assert find_unguarded_tools(server(env)) == []


def test_guardrail_fails_when_a_tool_is_registered_without_a_guard(env):
    srv = server(env)

    @srv.tool()
    def leak() -> dict:
        return {"oops": True}

    assert find_unguarded_tools(srv) == ["leak"]


def test_guardrail_fails_when_a_declared_http_route_is_unguarded(env):
    srv = server(env)
    app = srv.sovereign_app

    @app.get("/_unguarded_for_mcp")
    def _x():
        return {}

    from sovereign_api.mcp_server import ToolGuard
    srv.sovereign_guards["entity_as_of"] = ToolGuard("http-route", "GET /_unguarded_for_mcp")
    assert "entity_as_of" in find_unguarded_tools(srv)


# ---- zero egress -----------------------------------------------------------------------------
def test_no_non_loopback_connections_across_every_tool(env, monkeypatch):
    seen = []
    real_connect = socket.socket.connect

    def guarded(self, address):
        host = address[0] if isinstance(address, tuple) else str(address)
        if host not in ("127.0.0.1", "::1", "localhost"):
            seen.append(address)
            raise AssertionError(f"non-loopback connect to {address!r}")
        return real_connect(self, address)

    def no_create(address, *a, **k):
        seen.append(address)
        raise AssertionError(f"socket.create_connection to {address!r}")

    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    monkeypatch.setattr(socket.socket, "connect", guarded)
    monkeypatch.setattr(socket, "create_connection", no_create)
    srv = server(env)
    assert not run(call(srv, "okf_read_concept", {"concept_id": "metrics/gross-margin"})).is_error
    assert not run(call(srv, "entity_as_of", {"entity_id": "cust:1", "valid_at": "2026-06-01T00:00:00Z"})).is_error
    assert not run(call(srv, "check_answerable", {"model": MODEL, "metrics": ["revenue"]})).is_error
    assert not run(call(srv, "audit_verify")).is_error
    assert seen == []


# ---- a real MCP client session over stdio --------------------------------------------------------
@pytest.fixture()
def stdio_env(tmp_path, monkeypatch):
    bundle = tmp_path / "bundle"
    shutil.copytree(DEMO, bundle)
    for md in bundle.rglob("*.md"):  # the demo bundle goes stale on 2026-12-31; the subprocess uses the real clock
        md.write_text(md.read_text(encoding="utf-8").replace("2026-12-31T00:00:00Z", "2099-12-31T00:00:00Z"),
                      encoding="utf-8")
    cfg = dev_cfg(tmp_path, monkeypatch)
    db = str(tmp_path / "mem.duckdb")
    seed_entities(cfg, db)
    seeded = len(AuditLog(cfg.resolved_audit_log()).read())
    base = {
        "PYTHONUTF8": "1",
        "SOVEREIGN_ENV": "dev",
        "SOVEREIGN_ALLOW_DEV_HEADERS": "1",
        "SOVEREIGN_DEFAULT_TENANT": "acme",
        "SOVEREIGN_AUDIT_LOG": cfg.resolved_audit_log(),
        "SOVEREIGN_DUCKDB_PATH": db,
        "SOVEREIGN_MCP_BUNDLES": json.dumps({"acme": str(bundle)}),
        "SOVEREIGN_MCP_SUBJECT": "bob",
        "SOVEREIGN_MCP_ROLES": "analyst",
        "SOVEREIGN_DATA_DIR": str(tmp_path / "data"),
    }
    return {"env": base, "audit": cfg.resolved_audit_log(), "seeded": seeded, "tmp": tmp_path}


def stdio_params(env_overrides):
    keep = {k: v for k, v in os.environ.items() if k in ("SYSTEMROOT", "PATH", "TEMP", "TMP")}
    return StdioServerParameters(command=sys.executable, args=["-m", "sovereign_api.mcp_server"],
                                 env={**keep, **env_overrides}, cwd=str(ROOT))


def test_real_stdio_session_allow_escalate_reject_in_audit_chain(stdio_env):
    async def go():
        async with Client(stdio_params(stdio_env["env"])) as c:
            names = {t.name for t in (await c.list_tools()).tools}
            res = {}
            for cid in ("metrics/gross-margin", "skills/run-on-bq", "metrics/gross-margin-legacy"):
                res[cid] = (await c.call_tool("okf_read_concept", {"concept_id": cid})).structured_content
            ent = (await c.call_tool("entity_as_of", {"entity_id": "cust:1", "valid_at": "2026-06-01T00:00:00Z"}))
            ver = (await c.call_tool("audit_verify", {})).structured_content
            return names, res, ent.structured_content, ver

    names, res, ent, ver = run(go())
    assert names == TOOLS
    assert [res[c]["decision"] for c in res] == ["ALLOW", "ESCALATE", "REJECT"]
    assert ent["decision"] == "ALLOW"
    log = AuditLog(stdio_env["audit"])
    new = log.read()[stdio_env["seeded"]:]
    okf = [e for e in new if e["event_type"] == "okf.check"]
    assert [e["payload"]["decision"] for e in okf] == ["ALLOW", "ESCALATE", "REJECT"]
    assert [e["hash"] for e in okf] == [res[c]["audit_hash"] for c in res]
    assert any(e["event_type"] == "entity.read.as_of" for e in new)
    assert log.verify_chain().valid and ver["valid"]


def test_real_stdio_session_cross_tenant_is_not_found(stdio_env):
    env = {**stdio_env["env"], "SOVEREIGN_DEFAULT_TENANT": "globex"}

    async def go():
        async with Client(stdio_params(env)) as c:
            a = await c.call_tool("okf_read_concept", {"concept_id": "metrics/gross-margin"})
            b = await c.call_tool("entity_as_of", {"entity_id": "cust:1", "valid_at": "2026-06-01T00:00:00Z"})
            return a.structured_content, b.structured_content

    a, b = run(go())
    assert a == {"found": False, "decision": None} and b == {"found": False, "decision": None}


def test_real_stdio_process_refuses_to_start_without_credentials(stdio_env):
    env = {k: v for k, v in stdio_env["env"].items() if k != "SOVEREIGN_ALLOW_DEV_HEADERS"}
    keep = {k: v for k, v in os.environ.items() if k in ("SYSTEMROOT", "PATH", "TEMP", "TMP")}
    p = subprocess.run([sys.executable, "-m", "sovereign_api.mcp_server"], env={**keep, **env}, cwd=str(ROOT),
                       input="", capture_output=True, text=True, timeout=60)
    assert p.returncode != 0 and "Refusing" in p.stderr and p.stdout == ""

    async def go():
        async with Client(stdio_params(env)) as c:
            await c.list_tools()

    with pytest.raises(BaseException):
        run(go())
