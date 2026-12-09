"""Observability for Sovereign Graph: per-app Prometheus metrics, OpenTelemetry tracing, and JSON access logs.

Design invariants:
- Metrics use an explicit per-app :class:`prometheus_client.CollectorRegistry` (never the
  process-global default registry), so creating many apps in tests never raises
  ``Duplicated timeseries in CollectorRegistry``.
- Spans and Prometheus ``route`` labels use FastAPI route templates (e.g. ``/entities/{entity_id}``),
  never raw URL paths, preventing high-cardinality label explosions and accidental ID leakage.
- Zero outbound network calls when ``OTEL_EXPORTER_OTLP_ENDPOINT`` is unset: no OTLP exporter
  is constructed or scheduled.
- Access logs and span attributes contain only an explicit allowlist of non-PII fields.
"""
from __future__ import annotations

import json
import logging
import re
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor, SpanExporter
from opentelemetry.trace import SpanKind, Status, StatusCode
from prometheus_client import CollectorRegistry, Counter, Histogram
from prometheus_client.openmetrics import exposition as openmetrics_exposition

from sovereign_guardrails import __version__

access_logger = logging.getLogger("sovereign_api.access")

_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._\-]{1,64}$")


@dataclass
class Metrics:
    """Container for all Prometheus collectors bound to a single :class:`CollectorRegistry`."""

    registry: CollectorRegistry
    http_requests_total: Counter
    http_request_duration_seconds: Histogram
    policy_decisions_total: Counter
    pii_redactions_total: Counter
    audit_appends_total: Counter
    rate_limited_total: Counter

    def render(self) -> tuple[bytes, str]:
        """Render metrics in OpenMetrics text format (includes trace_id exemplars)."""
        return openmetrics_exposition.generate_latest(self.registry), openmetrics_exposition.CONTENT_TYPE_LATEST


def create_metrics(registry: Optional[CollectorRegistry] = None) -> Metrics:
    """Create a self-contained :class:`Metrics` bundle on ``registry`` (default: fresh registry)."""
    reg = registry if registry is not None else CollectorRegistry()
    return Metrics(
        registry=reg,
        http_requests_total=Counter(
            "sovereign_http_requests_total",
            "Total HTTP requests handled by Sovereign Graph.",
            labelnames=("method", "route", "status_class"),
            registry=reg,
        ),
        http_request_duration_seconds=Histogram(
            "sovereign_http_request_duration_seconds",
            "HTTP request latency in seconds.",
            labelnames=("method", "route"),
            registry=reg,
        ),
        policy_decisions_total=Counter(
            "sovereign_policy_decisions_total",
            "Policy engine decisions by outcome and action.",
            labelnames=("decision", "action"),
            registry=reg,
        ),
        pii_redactions_total=Counter(
            "sovereign_pii_redactions_total",
            "PII redactions applied on outbound reads by PII type.",
            labelnames=("pii_type",),
            registry=reg,
        ),
        audit_appends_total=Counter(
            "sovereign_audit_appends_total",
            "Hash-chained audit log entries appended by event type.",
            labelnames=("event_type",),
            registry=reg,
        ),
        rate_limited_total=Counter(
            "sovereign_rate_limited_total",
            "Requests rejected by the rate limiter by route.",
            labelnames=("route",),
            registry=reg,
        ),
    )


def create_tracer_provider(
    otlp_endpoint: Optional[str] = None,
    *,
    span_exporter: Optional[SpanExporter] = None,
) -> TracerProvider:
    """Create a per-app :class:`TracerProvider`.

    When ``span_exporter`` is omitted and ``otlp_endpoint`` is unset, no exporter is
    attached at all — trace/span IDs are still generated locally with zero network egress.
    """
    resource = Resource.create(
        {
            "service.name": "sovereign-graph",
            "service.version": __version__,
        }
    )
    provider = TracerProvider(resource=resource)
    if span_exporter is not None:
        provider.add_span_processor(SimpleSpanProcessor(span_exporter))
    elif otlp_endpoint and otlp_endpoint.strip():
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=otlp_endpoint.strip())))
    return provider


def resolve_route_template(scope: dict[str, Any]) -> str:
    """Return the matched FastAPI route template (e.g. ``/entities/{entity_id}``) or ``unmatched``."""
    route = scope.get("route")
    path = getattr(route, "path", None)
    if isinstance(path, str) and path:
        return path
    return "unmatched"


def _sanitize_request_id(raw: Optional[str]) -> str:
    if raw and _SAFE_REQUEST_ID_RE.match(raw):
        return raw
    return uuid.uuid4().hex


def emit_access_log(
    *,
    method: str,
    route: str,
    status_code: int,
    duration_ms: float,
    trace_id: str,
    span_id: str,
    request_id: str,
    tenant: Optional[str] = None,
) -> dict[str, Any]:
    """Emit a single PII-free structured JSON access log record."""
    record: dict[str, Any] = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "event": "http.request",
        "method": method,
        "route": route,
        "status_code": status_code,
        "duration_ms": round(duration_ms, 3),
        "trace_id": trace_id,
        "span_id": span_id,
        "request_id": request_id,
    }
    if tenant:
        record["tenant"] = tenant
    access_logger.info(json.dumps(record, separators=(",", ":"), sort_keys=True), extra={"structured": record})
    return record


class ObservabilityMiddleware:
    """Pure ASGI middleware for correlated OTel tracing, Prometheus metrics, and JSON access logs."""

    def __init__(self, app: Any, *, metrics: Metrics, tracer_provider: TracerProvider) -> None:
        self.app = app
        self.metrics = metrics
        self.tracer = tracer_provider.get_tracer("sovereign_api", __version__)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method", "GET")).upper()
        headers_raw = {k.lower(): v for k, v in (scope.get("headers") or [])}
        req_id_bytes = headers_raw.get(b"x-request-id")
        request_id = _sanitize_request_id(req_id_bytes.decode("ascii", errors="ignore") if req_id_bytes else None)

        state = scope.setdefault("state", {})
        state["request_id"] = request_id

        start = time.perf_counter()
        status_code = 500

        with self.tracer.start_as_current_span(f"{method} pending", kind=SpanKind.SERVER) as span:
            span_ctx = span.get_span_context()
            trace_id = format(span_ctx.trace_id, "032x")
            span_id = format(span_ctx.span_id, "016x")
            state["trace_id"] = trace_id
            state["span_id"] = span_id

            async def send_wrapper(message: dict[str, Any]) -> None:
                nonlocal status_code
                if message.get("type") == "http.response.start":
                    status_code = int(message.get("status", 500))
                    hdrs = list(message.get("headers") or [])
                    hdrs.append((b"x-request-id", request_id.encode("ascii")))
                    hdrs.append((b"x-trace-id", trace_id.encode("ascii")))
                    message = {**message, "headers": hdrs}
                await send(message)

            try:
                await self.app(scope, receive, send_wrapper)
            except Exception:
                span.set_status(Status(StatusCode.ERROR))
                raise
            finally:
                duration_s = max(time.perf_counter() - start, 0.0)
                route = resolve_route_template(scope)
                tenant = state.get("tenant")

                span.update_name(f"{method} {route}")
                span.set_attribute("http.request.method", method)
                span.set_attribute("http.route", route)
                span.set_attribute("http.response.status_code", status_code)
                span.set_attribute("sovereign.request_id", request_id)
                if tenant:
                    span.set_attribute("sovereign.tenant", str(tenant))
                if status_code >= 500:
                    span.set_status(Status(StatusCode.ERROR))

                exemplar = {"trace_id": trace_id}
                status_class = f"{status_code // 100}xx"
                self.metrics.http_requests_total.labels(
                    method=method, route=route, status_class=status_class
                ).inc(1, exemplar=exemplar)
                self.metrics.http_request_duration_seconds.labels(
                    method=method, route=route
                ).observe(duration_s, exemplar=exemplar)
                if status_code == 429:
                    # Counted here rather than in RequestLimitMiddleware so the 429 is
                    # also traced and logged. The route template is still "unmatched":
                    # a request rejected before routing never gets a scope["route"], so
                    # the endpoint being hammered is not recoverable at this layer.
                    self.metrics.rate_limited_total.labels(route=route).inc(1, exemplar=exemplar)

                emit_access_log(
                    method=method,
                    route=route,
                    status_code=status_code,
                    duration_ms=duration_s * 1000.0,
                    trace_id=trace_id,
                    span_id=span_id,
                    request_id=request_id,
                    tenant=str(tenant) if tenant else None,
                )


def current_trace_id() -> Optional[str]:
    """Return the active OTel trace_id (32 lowercase hex chars) if inside a valid span."""
    ctx = trace.get_current_span().get_span_context()
    if ctx and ctx.is_valid:
        return format(ctx.trace_id, "032x")
    return None
