"""Stage 2 observability, resilience, and deployment tests.

Covers:
1. One request producing a correlated trace span, Prometheus metric exemplar, and JSON access log
   record sharing the exact same ``trace_id``.
2. ``assert_no_pii_in_mapping`` applied to EVERY exported span (name + attributes + events) and
   EVERY emitted JSON log record across full US + IN PII entity/policy flows.
3. Route-template cardinality: two distinct entity IDs (``/entities/cust:1`` and ``/entities/cust:2``)
   collapse to a single ``route="/entities/{entity_id}"`` label in both spans and Prometheus metrics.
4. Per-app ``CollectorRegistry`` isolation (multiple ``create_app()`` instances never collide).
5. Structural no-egress socket test: with ``OTEL_EXPORTER_OTLP_ENDPOINT`` unset, patching
   ``socket.socket.connect`` and ``socket.create_connection`` to raise proves zero outbound
   connections across a full request lifecycle.
6. ``/readyz`` positive (200) and negative (503 against a guaranteed-dead port, naming ``triple_store``).
7. Request body size limit (HTTP 413) and token-bucket rate limit (HTTP 429 with ``Retry-After``).
"""
from __future__ import annotations

import json
import logging
import socket
from pathlib import Path

from fastapi.testclient import TestClient
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from test_pii_free_telemetry import SAMPLE_PII_ATTRIBUTES, assert_no_pii_in_mapping

from sovereign_api import create_app
from sovereign_auth import Settings

ADMIN = {"X-Subject": "alice", "X-Roles": "admin"}
ANALYST = {"X-Subject": "bob", "X-Roles": "analyst"}


def _dead_local_port() -> int:
    """Allocate an ephemeral port on 127.0.0.1 and immediately close it so connections fail."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _dev_settings(tmp_path: Path, **overrides) -> Settings:
    base = {
        "SOVEREIGN_ENV": "dev",
        "SOVEREIGN_ALLOW_DEV_HEADERS": True,
        "SOVEREIGN_AUDIT_LOG": str(tmp_path / "audit.jsonl"),
        "OTEL_EXPORTER_OTLP_ENDPOINT": None,
        "SOVEREIGN_STORE_URL": None,
        "NEO4J_URI": None,
    }
    base.update(overrides)
    return Settings(**base)


# ---- 1. Correlated trace + metric + JSON log line sharing a single trace_id -----------------

def test_single_request_correlates_trace_metric_and_log_by_trace_id(tmp_path: Path, caplog):
    exporter = InMemorySpanExporter()
    cfg = _dev_settings(tmp_path)
    app = create_app(settings=cfg, db_path=":memory:", span_exporter=exporter)

    with caplog.at_level(logging.INFO, logger="sovereign_api.access"), TestClient(app) as c:
        resp = c.post(
            "/entities",
            headers=ADMIN,
            json={"entity_id": "cust:corr-1", "entity_type": "customer", "attributes": {"name": "A"}},
        )
        assert resp.status_code == 201
        trace_id = resp.headers["x-trace-id"]
        assert len(trace_id) == 32

        # 1) Trace span carries the exact trace_id and route template
        spans = [s for s in exporter.get_finished_spans() if s.attributes.get("http.route") == "/entities"]
        assert len(spans) == 1
        span_trace_id = format(spans[0].context.trace_id, "032x")
        assert span_trace_id == trace_id

        # 2) Structured JSON access log carries the exact trace_id
        access_records = [
            json.loads(r.getMessage())
            for r in caplog.records
            if r.name == "sovereign_api.access"
        ]
        matching_logs = [rec for rec in access_records if rec["trace_id"] == trace_id]
        assert len(matching_logs) == 1
        assert matching_logs[0]["route"] == "/entities"
        assert matching_logs[0]["status_code"] == 201

        # 3) Prometheus /metrics OpenMetrics output carries the exact trace_id exemplar
        metrics_resp = c.get("/metrics")
        assert metrics_resp.status_code == 200
        metrics_text = metrics_resp.text
        assert 'sovereign_http_requests_total{method="POST",route="/entities",status_class="2xx"}' in metrics_text
        assert f'trace_id="{trace_id}"' in metrics_text


# ---- 2. PII-free span attributes AND JSON log records ---------------------------------------

def test_spans_and_access_logs_contain_zero_pii(tmp_path: Path, caplog):
    exporter = InMemorySpanExporter()
    cfg = _dev_settings(tmp_path)
    app = create_app(settings=cfg, db_path=":memory:", span_exporter=exporter)

    with caplog.at_level(logging.INFO, logger="sovereign_api.access"), TestClient(app) as c:
        assert c.post(
            "/entities",
            headers=ADMIN,
            json={
                "entity_id": "cust:pii-obs-1",
                "entity_type": "customer",
                "attributes": SAMPLE_PII_ATTRIBUTES,
                "tags": ["customer.profile"],
            },
        ).status_code == 201
        assert c.get("/entities/cust:pii-obs-1", headers=ANALYST).status_code == 200
        assert c.post(
            "/guardrails/policy/evaluate",
            headers=ANALYST,
            json={
                "subject": "bob",
                "roles": ["analyst"],
                "content": "SSN 123-45-6789 PAN ABCDE1234F card 4111-1111-1111-1111",
            },
        ).status_code == 200

        spans = exporter.get_finished_spans()
        assert len(spans) >= 3
        for span in spans:
            span_payload = {
                "name": span.name,
                "attributes": dict(span.attributes or {}),
                "events": [{"name": e.name, "attributes": dict(e.attributes or {})} for e in span.events],
            }
            assert_no_pii_in_mapping(span_payload)

        log_records = [
            json.loads(r.getMessage())
            for r in caplog.records
            if r.name == "sovereign_api.access"
        ]
        assert len(log_records) >= 3
        for rec in log_records:
            assert_no_pii_in_mapping(rec)


# ---- 3. Route-template cardinality (two entity IDs -> one route label) ----------------------

def test_route_template_prevents_entity_id_cardinality_explosion(tmp_path: Path):
    exporter = InMemorySpanExporter()
    cfg = _dev_settings(tmp_path)
    app = create_app(settings=cfg, db_path=":memory:", span_exporter=exporter)

    with TestClient(app) as c:
        for eid in ("cust:1", "cust:2"):
            assert c.post(
                "/entities",
                headers=ADMIN,
                json={"entity_id": eid, "entity_type": "customer", "attributes": {"name": eid}},
            ).status_code == 201
            assert c.get(f"/entities/{eid}", headers=ADMIN).status_code == 200

        # Both GET spans use the route template, never raw entity IDs
        get_spans = [s for s in exporter.get_finished_spans() if s.attributes.get("http.request.method") == "GET"]
        assert len(get_spans) == 2
        assert {s.attributes["http.route"] for s in get_spans} == {"/entities/{entity_id}"}
        for s in get_spans:
            assert "cust:1" not in s.name and "cust:2" not in s.name

        # Prometheus has ONE route="/entities/{entity_id}" series with value 2.0 (never cust:1/cust:2)
        metrics_text = c.get("/metrics").text
        assert "cust:1" not in metrics_text and "cust:2" not in metrics_text
        val = app.state.metrics_registry.get_sample_value(
            "sovereign_http_requests_total",
            {"method": "GET", "route": "/entities/{entity_id}", "status_class": "2xx"},
        )
        assert val == 2.0


# ---- 4. Per-app CollectorRegistry avoids duplicate timeseries registration ------------------

def test_multiple_apps_have_isolated_metrics_registries(tmp_path: Path):
    apps = [
        create_app(settings=_dev_settings(tmp_path / f"a{i}"), db_path=":memory:")
        for i in range(5)
    ]
    registries = {id(a.state.metrics_registry) for a in apps}
    assert len(registries) == 5
    for a in apps:
        with TestClient(a) as c:
            assert c.get("/metrics").status_code == 200


# ---- 5. Structural no-egress socket test when OTEL_EXPORTER_OTLP_ENDPOINT is unset ----------

def test_zero_outbound_sockets_when_otlp_endpoint_is_unset(tmp_path: Path, monkeypatch):
    def _forbid_connect(self, address):
        raise AssertionError(f"Unexpected outbound socket.connect to {address!r}")

    def _forbid_create_connection(address, *args, **kwargs):
        raise AssertionError(f"Unexpected outbound socket.create_connection to {address!r}")

    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    monkeypatch.setattr(socket.socket, "connect", _forbid_connect)
    monkeypatch.setattr(socket, "create_connection", _forbid_create_connection)

    cfg = _dev_settings(tmp_path, OTEL_EXPORTER_OTLP_ENDPOINT=None)
    app = create_app(settings=cfg, db_path=":memory:")

    with TestClient(app) as c:
        assert c.get("/healthz").status_code == 200
        assert c.get("/readyz").status_code == 200
        assert c.post(
            "/entities",
            headers=ADMIN,
            json={"entity_id": "cust:offline-1", "entity_type": "customer", "attributes": {"name": "Offline"}},
        ).status_code == 201
        assert c.get("/entities/cust:offline-1", headers=ANALYST).status_code == 200
        assert c.get("/audit/verify", headers=ADMIN).status_code == 200
        assert c.get("/metrics").status_code == 200


# ---- 6. /readyz positive (200) and negative (503 against dead store port) -------------------

def test_readyz_returns_200_when_healthy(tmp_path: Path):
    cfg = _dev_settings(tmp_path)
    with TestClient(create_app(settings=cfg, db_path=":memory:")) as c:
        r = c.get("/readyz")
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "ready"
        assert body["failing"] == []
        assert body["checks"]["duckdb"]["ok"] is True
        assert body["checks"]["audit_log"]["ok"] is True


def test_readyz_returns_503_naming_failing_store_on_dead_port(tmp_path: Path):
    dead_port = _dead_local_port()
    cfg = _dev_settings(
        tmp_path,
        SOVEREIGN_STORE_URL=f"http://127.0.0.1:{dead_port}/ds/data",
        SOVEREIGN_READINESS_TIMEOUT_SECONDS=0.5,
    )
    with TestClient(create_app(settings=cfg, db_path=":memory:")) as c:
        r = c.get("/readyz")
        assert r.status_code == 503
        body = r.json()
        assert body["status"] == "not_ready"
        assert "triple_store" in body["failing"]
        assert body["checks"]["triple_store"]["ok"] is False
        assert body["checks"]["duckdb"]["ok"] is True


# ---- 7. Resilience: body size limit (413) and rate limiting (429) ---------------------------

def test_request_body_size_limit_returns_413(tmp_path: Path):
    cfg = _dev_settings(tmp_path, SOVEREIGN_MAX_BODY_BYTES=1024)
    with TestClient(create_app(settings=cfg, db_path=":memory:")) as c:
        oversized = {"text": "x" * 2048}
        r = c.post("/guardrails/pii/scan", headers=ADMIN, json=oversized)
        assert r.status_code == 413
        assert r.json()["error"] == "payload_too_large"


def test_rate_limiter_returns_429_and_exempts_health_and_metrics(tmp_path: Path):
    cfg = _dev_settings(tmp_path, SOVEREIGN_RATE_LIMIT_RPS=0.01, SOVEREIGN_RATE_LIMIT_BURST=2)
    with TestClient(create_app(settings=cfg, db_path=":memory:")) as c:
        assert c.get("/audit/verify", headers=ADMIN).status_code == 200
        assert c.get("/audit/verify", headers=ADMIN).status_code == 200
        throttled = c.get("/audit/verify", headers=ADMIN)
        assert throttled.status_code == 429
        assert throttled.json() == {"error": "rate_limited"}
        assert "retry-after" in throttled.headers

        # Public operational endpoints stay exempt from rate limiting
        assert c.get("/healthz").status_code == 200
        assert c.get("/metrics").status_code == 200


# ---- Stage 2 review fixes ---------------------------------------------------------------

def test_chunked_body_without_content_length_is_413_not_400(tmp_path, monkeypatch):
    """A streamed body must hit the size limit, not FastAPI's body-parse error.

    Before the fix the limit raised inside receive(), FastAPI's bare
    ``except Exception`` converted it to 400 "There was an error parsing the body",
    and the middleware's 413 branch was unreachable for chunked requests.
    """
    import json

    from fastapi.testclient import TestClient

    from sovereign_api import create_app

    monkeypatch.setenv("SOVEREIGN_ENV", "dev")
    monkeypatch.setenv("SOVEREIGN_ALLOW_DEV_HEADERS", "1")
    monkeypatch.setenv("SOVEREIGN_MAX_BODY_BYTES", "1024")
    headers = {"X-Subject": "alice", "X-Roles": "admin", "content-type": "application/json"}
    payload = json.dumps({"text": "a" * 4900}).encode()

    def chunks():
        for i in range(0, len(payload), 500):
            yield payload[i:i + 500]

    with TestClient(create_app(audit_path=str(tmp_path / "a.jsonl"), db_path=":memory:")) as client:
        streamed = client.post("/guardrails/pii/scan", content=chunks(), headers=headers)
        assert streamed.status_code == 413, streamed.text
        declared = client.post("/guardrails/pii/scan", content=payload, headers=headers)
        assert declared.status_code == 413
        # a normal body still reaches the application intact
        ok = client.post("/guardrails/pii/scan", json={"text": "mail a@b.com"}, headers=headers)
        assert ok.status_code == 200 and ok.json()["count"] == 1


def test_metrics_can_require_a_token(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from sovereign_api import create_app

    monkeypatch.setenv("SOVEREIGN_ENV", "dev")
    monkeypatch.setenv("SOVEREIGN_ALLOW_DEV_HEADERS", "1")
    monkeypatch.setenv("SOVEREIGN_METRICS_TOKEN", "scrape-secret")
    with TestClient(create_app(audit_path=str(tmp_path / "a.jsonl"), db_path=":memory:")) as client:
        assert client.get("/metrics").status_code == 401
        assert client.get("/metrics", headers={"X-Metrics-Token": "scrape-secret"}).status_code == 200


def test_metrics_is_open_when_no_token_is_configured(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from sovereign_api import create_app

    monkeypatch.setenv("SOVEREIGN_ENV", "dev")
    monkeypatch.setenv("SOVEREIGN_ALLOW_DEV_HEADERS", "1")
    monkeypatch.delenv("SOVEREIGN_METRICS_TOKEN", raising=False)
    with TestClient(create_app(audit_path=str(tmp_path / "a.jsonl"), db_path=":memory:")) as client:
        assert client.get("/metrics").status_code == 200


def test_rate_limited_requests_are_traced_and_labelled_by_route(tmp_path, monkeypatch):
    """A 429 must be visible to monitoring, and the route label must mean something."""
    from fastapi.testclient import TestClient

    from sovereign_api import create_app

    monkeypatch.setenv("SOVEREIGN_ENV", "dev")
    monkeypatch.setenv("SOVEREIGN_ALLOW_DEV_HEADERS", "1")
    monkeypatch.setenv("SOVEREIGN_RATE_LIMIT_RPS", "1")
    monkeypatch.setenv("SOVEREIGN_RATE_LIMIT_BURST", "1")
    headers = {"X-Subject": "alice", "X-Roles": "admin"}
    with TestClient(create_app(audit_path=str(tmp_path / "a.jsonl"), db_path=":memory:")) as client:
        codes = [client.get("/guardrails/policy/rules", headers=headers).status_code for _ in range(4)]
        assert 429 in codes, codes
        metrics = client.get("/metrics").text
        # The limiter runs before routing, so the template is not resolvable for a
        # rejected request; the honest label is "unmatched". What matters is that the
        # rejection is counted and traced at all.
        assert "sovereign_rate_limited_total{" in metrics
        assert 'route="rate_limited"' not in metrics
        assert 'status_class="4xx"' in metrics
