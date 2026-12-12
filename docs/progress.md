# Sovereign Graph v1.0 — Progress

Updated: **2026-12-12**

## Current stage

- **Stage 0 — Baseline and guardrails**: ✅ done (merged via PR #1)
- **Stage 1 — Identity, tenancy, secrets**: ✅ done (merged via PR #2)
- **Stage 2 — Observability, resilience, and deployment**: ✅ done (merged via PR #3, head `e0eb7b1`)
- **Stage 5 Architecture ADR**: ✅ recorded in `docs/adr/0001-stage5-hybrid-ontology-discovery.md`
- **Test suite**: `240 passed, 4 skipped` (3 `@pytest.mark.neo4j` + 1 `@pytest.mark.oidc`); coverage **92.29%** across all 8 `sovereign_*` packages (floor 91.8%); `make lint` clean; `pip-audit` 0 vulnerabilities.

## What is done

### Stage 2 — Observability, resilience, and deployment
- Added per-app Prometheus `CollectorRegistry` (`app.state.metrics_registry`, `GET /metrics` in OpenMetrics format with `trace_id` exemplars), OpenTelemetry tracing (`ObservabilityMiddleware`) with route-template labels (`/entities/{entity_id}`), and correlated PII-free JSON access logs (`sovereign_api.access`).
- Added `GET /readyz` readiness probe (DuckDB, audit log path, optional `SOVEREIGN_STORE_URL` and `NEO4J_URI`; returns `503` naming failing components), request body size limit (`SOVEREIGN_MAX_BODY_BYTES` -> `413`), and token-bucket rate limiter (`SOVEREIGN_RATE_LIMIT_RPS` / `SOVEREIGN_RATE_LIMIT_BURST` -> `429`).
- Added hardened multi-stage `Dockerfile` (non-root UID 10001, `--workers 1`), `.dockerignore`, `docker-compose.prod.yml`, and `docs/deployment.md`.
- Added `tests/test_stage2_observability.py`: correlated `trace_id` across trace/metric/log, `assert_no_pii_in_mapping` over spans and JSON logs, route-template cardinality test, per-app registry isolation test, structural socket-level no-egress test when `OTEL_EXPORTER_OTLP_ENDPOINT` is unset, and negative `/readyz` `503` test against a dead port.

### Stage 1 — Identity, tenancy, secrets
- Added `packages/auth` (`sovereign_auth`) with OIDC `TokenVerifier`, `JWKSClient` (TTL cache + unknown-`kid` rotation), ordered dotted claim-path extraction (`SOVEREIGN_OIDC_ROLES_CLAIM=roles,groups,realm_access.roles`, `SOVEREIGN_OIDC_TENANT_CLAIM=tenant,org_id,tid`), and single `pydantic-settings` `Settings` validated at startup.
- Enforced production startup-refusal matrix (`SOVEREIGN_API_KEY=change-me`, missing `SOVEREIGN_OIDC_ISSUER`, `SOVEREIGN_ALLOW_DEV_HEADERS=1`, audit log inside repo tree, non-local `LOCAL_AI_BASE_URL` when `SOVEREIGN_ALLOW_REMOTE_LLM=false`), startup warning when `SOVEREIGN_OIDC_AUDIENCE` is unset, constant-time `hmac.compare_digest` for dev API keys, and double-locked dev headers (`SOVEREIGN_ENV=dev` AND `SOVEREIGN_ALLOW_DEV_HEADERS=1`).
- Enforced logical multi-tenancy (`tenant_id`) via `TenantEntityRepository` over DuckDB (`entity_versions`, composite-PK `entity_heads`), audit log entries, `AccessRequest.tenant` / `PolicyRule.tenants`, and OKF published graph IRIs (`urn:sg:<tenant>:<bundle>`), returning `404` on cross-tenant access.
- Added route-enumeration guardrail (`find_unguarded_routes`) with negative test proving an unguarded route fails it, PII-free audit payload test (`tests/test_pii_free_telemetry.py`) reusable in Stage 2, Keycloak compose service (`--profile oidc` + `deploy/keycloak/sovereign-realm.json`), and `@pytest.mark.oidc` integration test.

### Stage 0 — Baseline and guardrails

- Verified clean baseline on `main` (`06df512`) on Python 3.12.12 (Linux x86_64).
- Added `pytest-randomly>=3.15` and `pytest-cov>=5.0` to `[project.optional-dependencies].dev` and configured coverage across all seven `sovereign_*` packages in `pyproject.toml`.
- Confirmed zero test-order dependence across three consecutive `pytest -q -p randomly` runs.
- Enforced `--cov-fail-under=91.8` (baseline 93.83% minus 2 points) in `.github/workflows/ci.yml`.
- Added non-blocking `dependency-audit` (`pip-audit`) job to `.github/workflows/ci.yml` and documented findings in `docs/security-baseline.md`.
- Updated `docs/implementation-runbook.md`, `docs/limitations.md`, and `CHANGELOG.md`.

## Stage 0 baseline numbers (Python 3.12.12, Linux x86_64)

- **Test count reconciliation**: `main` at `c7f043a` (`06df512~1`) collects 198 tests (`195 passed, 3 skipped`). Commit `06df512` added two tests in `tests/test_okf_store.py` (`test_graph_store_auth_reads_env_and_requires_both` and `test_cli_sync_passes_store_auth_from_env`), bringing `main` at `06df512` to 200 collected (`197 passed, 3 skipped`). Stage 0 adds zero tests.
- **Coverage scope & omit rules**: `[tool.coverage.run]` measures all seven `sovereign_*` packages with `omit = ["*/__init__.py"]` (1,994 statements; 2,008 statements without the omit). `--cov-fail-under=91.8` is passed only on the CI full-suite `test` job in `.github/workflows/ci.yml` — never in `[tool.pytest.ini_options] addopts` — so targeted runs (`make store-check`, `pytest -m neo4j`) do not fail the coverage floor.

| Check | Command | Result |
|---|---|---|
| Baseline test suite (`06df512`) | `make test` | `197 passed, 3 skipped` (31.63s; 3 skipped are `@pytest.mark.neo4j` without live Neo4j) |
| Targeted store check | `make store-check` | `4 passed, 196 deselected` (confirms coverage floor does not break marker runs) |
| Randomized run 1 | `python -m pytest -q -p randomly` | `197 passed, 3 skipped` (30.56s) |
| Randomized run 2 | `python -m pytest -q -p randomly` | `197 passed, 3 skipped` (30.09s) |
| Randomized run 3 | `python -m pytest -q -p randomly` | `197 passed, 3 skipped` (31.03s) |
| Coverage (all 7 packages, `omit = ["*/__init__.py"]`) | `python -m pytest -q --cov --cov-report=term-missing` | **93.83%** (1,994 statements, 123 missed); CI floor set to **91.8%** |
| Lint | `make lint` | `All checks passed!` |
| Dependency audit | `pip-audit --skip-editable --desc --format columns` | `No known vulnerabilities found` |
| Benchmark (deterministic PII) | `make bench` | Exact match with README: Aadhaar 0.909, PAN 1.000, GSTIN 1.000, IFSC 1.000, UPI 0.781, +91 mobile 0.995, Email 1.000; Overall **0.948 P / 1.000 R** (482 → 77 FPs, 84% fewer) |
| Benchmark (wall-clock, this host) | `make bench` | Policy p50 **0.015 ms**, p99 **0.038 ms** (3,000 evals); Audit 5,000 entries: **1,108 appends/s**, verify **0.06 s** (89,512 entries/s) |

## What is in flight

Nothing in flight. Stopped at the Stage 1 checkpoint awaiting human review before branching Stage 2.

## Next three tasks (Stage 2 — Observability, resilience, and deployment)

1. Structured JSON logging + OpenTelemetry tracing (import `assert_no_pii_in_mapping` from `tests/test_pii_free_telemetry.py` to verify zero PII in logs and span attributes) and Prometheus `/metrics`.
2. `/readyz` dependency readiness checks, request body size limits, rate limiting, and graceful shutdown.
3. Hardened `Dockerfile`, `docker-compose.yml` production overlay, and deployment guide.

## Review fixes applied to stage-1-identity
Three findings from the human review, fixed with regression tests in
`tests/test_stage1_review_fixes.py` and `tests/test_auth.py`:

1. `X-Resource-Tags` escalation (caller could grant itself access) — tags now
   applied only when they tighten the decision.
2. `SOVEREIGN_ENV` defaulted to `dev` — now `production`.
3. Missing tenant claim fell into `default` — now a 401; `SOVEREIGN_DEFAULT_TENANT`
   is the explicit opt-out for single-tenant setups.

Test count after fixes: 227 passed, 4 skipped. Next: merge stage-1-identity, then Stage 2.
