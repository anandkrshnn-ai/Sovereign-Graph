# Production Deployment Guide

This guide covers running Sovereign Graph safely in production. It reflects what ships today — see [limitations.md](limitations.md) for current scale and storage boundaries.

## 1. Mandatory production settings

`SOVEREIGN_ENV` defaults to `production`. At startup, `Settings.validate_startup()` refuses to boot if any of the following fail:

- `SOVEREIGN_OIDC_ISSUER` must be set (static `SOVEREIGN_API_KEY` alone is rejected in production).
- `SOVEREIGN_OIDC_AUDIENCE` should be set for strict audience checks (leaving it unset logs a startup warning).
- `SOVEREIGN_ALLOW_DEV_HEADERS` must be `false`/`0`.
- The API docs and schema routes (`/docs`, `/redoc`, `/openapi.json`) are not served in production (`404`).
- `SOVEREIGN_API_KEY` must not be `change-me`.
- `SOVEREIGN_AUDIT_LOG` must point outside the repository tree (e.g. `/var/lib/sovereign/audit.jsonl`).
- `LOCAL_AI_BASE_URL` must point to a local host unless `SOVEREIGN_ALLOW_REMOTE_LLM=true` is explicitly set.

Every bearer token must carry a valid tenant claim (`SOVEREIGN_OIDC_TENANT_CLAIM`, default `tenant,org_id,tid`). Tokens missing a tenant claim receive HTTP `401` unless you deliberately configure `SOVEREIGN_DEFAULT_TENANT` for a single-tenant deployment.

## 2. Single-worker DuckDB constraint

DuckDB opens its database file read-write from a single process. Run the API with `--workers 1`:

```bash
uvicorn main:app --host 0.0.0.0 --port 8000 --workers 1
```

## 3. Probes and observability

Three unauthenticated operational endpoints are exposed:

| Endpoint | Purpose | Success | Failure |
|---|---|---|---|
| `GET /healthz` (`/health`) | Liveness probe | `200 {"status":"ok",...}` | Process down |
| `GET /readyz` | Readiness probe (DuckDB, audit path, plus `SOVEREIGN_STORE_URL` and `NEO4J_URI` when configured) | `200 {"status":"ready","failing":[],"checks":{...}}` | `503 {"status":"not_ready","failing":[...],"checks":{...}}` |
| `GET /metrics` | Prometheus / OpenMetrics scrape endpoint (includes `trace_id` exemplars) | `200` OpenMetrics text | — |

### Zero phone-home telemetry

- Tracing generates local 128-bit `trace_id` values on every request (`X-Trace-Id` response header, structured JSON access logs on `sovereign_api.access`, and OpenMetrics exemplars on `/metrics`).
- When `OTEL_EXPORTER_OTLP_ENDPOINT` is unset, **no exporter is created and zero outbound sockets are opened**.
- Set `OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318/v1/traces` only when pointing at your own collector.

## 4. Resilience controls

- `SOVEREIGN_MAX_BODY_BYTES`: maximum HTTP request body size in bytes (default `1048576` = 1 MiB; returns HTTP `413`).
- `SOVEREIGN_RATE_LIMIT_RPS` / `SOVEREIGN_RATE_LIMIT_BURST`: per-client token-bucket rate limit (default `0` / disabled; returns HTTP `429` with `Retry-After`; `/health`, `/healthz`, `/readyz`, `/metrics` are exempt).
- `SOVEREIGN_READINESS_TIMEOUT_SECONDS`: timeout for external dependency probes in `/readyz` (default `2.0`).

## 5. Running with Docker

```bash
SOVEREIGN_OIDC_ISSUER=https://idp.example.com/realms/sovereign \
SOVEREIGN_OIDC_AUDIENCE=sovereign-api \
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d api
```

The provided `Dockerfile` runs as non-root UID `10001`, drops all Linux capabilities in `docker-compose.prod.yml`, mounts the root filesystem read-only, and persists DuckDB + the hash-chained audit log on `/var/lib/sovereign`.

## Exposing `/metrics`

`/metrics` is unauthenticated by default so a scrape works out of the box, and it
is exempt from rate limiting. It reveals route names, request volumes, policy
decision counts and PII-redaction counts by type.

Either set `SOVEREIGN_METRICS_TOKEN` and send `X-Metrics-Token` from the scraper,
or keep the path off the public ingress and scrape it over the internal network.
Do not expose it to the internet unauthenticated.
