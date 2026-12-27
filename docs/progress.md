# Sovereign Graph v1.0 — Progress

Updated: **2026-12-27**

## Current stage

- **Stage 0 — Baseline and guardrails**: ✅ merged (PR #1)
- **Stage 1 — Identity, tenancy, secrets**: ✅ merged (PR #2)
- **Stage 2 — Observability, resilience, and deployment**: ✅ merged (PR #3, merge commit `bbf7a58`). `e445e0d` later added SPARQL assertions on the published graph.
- **Week 1 — tell the truth, cut the release**: ✅ merged (PR #18, merge commit `a4a700e`; CI on `main`, run 52073077206, all green). The 0.3.0 release pull request is its last item.
- **Next: Week 2** — see "Next tasks" below.
- **Release**: 0.3.0 (Stage 0–2 and Week 1) is in the release pull request; the `v0.3.0` tag is created by the maintainer after it merges. Previous release: v0.2.0.
- PR #4 (ADR-0001, hybrid pipeline for Stage 5 ontology discovery) is open as a design record. Stage 5 is gated behind Gate B (issue #17) and is not the next stage. The stage sequence is in [implementation-runbook.md](implementation-runbook.md).

## Test, coverage and benchmark numbers

### Canonical: Linux CI

`main` after the PR #18 merge: run 52073077206 at `a4a700e`; all 8 push-triggered jobs green (the `Ontology PR` check runs on pull requests only). The default `test` job:

| Python | Passed | Skipped | Failed | Coverage (CI floor 91.8%) | DuckDB CI installed |
|---|---|---|---|---|---|
| 3.10.22 | 325 | 4 | 0 | 92.44% | 1.5.6 |
| 3.11.18 | 325 | 4 | 0 | 92.44% | 2.0.1 |
| 3.12.16 | 325 | 4 | 0 | 92.40% | 2.0.1 |

- **PR #18 at `e2566e1`, kept as history** (run 52059673838, before the merge): 325 passed, 4 skipped on all three Pythons; coverage 92.33% / 92.33% / 92.37%.
- **First run, kept as history** (run 52058391067 at `0102885`, before the 12 workflow tests were added): 313 passed, 4 skipped, 0 failed on all three Pythons; coverage 92.44% / 92.44% / 92.40% (2,738 statements; 207 / 207 / 208 missed).
- **Skips.** The 4 skipped are the 3 Neo4j tests and 1 live-OIDC test the default job cannot run. They run in their own jobs: `neo4j-integration` 3 passed, `oidc-integration` 1 passed (against Keycloak), and `store-integration` 14 passed against Fuseki and 14 passed against Oxigraph (the Oxigraph cell's first run was at `0102885`; at `e2566e1` it pulled the digest-pinned image). `dependency-audit` reported "No known vulnerabilities found" at both heads.
- **Collected tests**: 329 on Linux at `e2566e1` (325 + 4) and 329 on Windows (323 + 1 + 5); 317 on both at `0102885`.
- **DuckDB.** pip resolved DuckDB 2.0.1 on Python 3.11 and 3.12 but 1.5.6 on Python 3.10 (the reason was not checked), with `tzdata` 2026.6 everywhere, at both heads. The repository code therefore ran green on both 1.5.x and 2.0.x. The floor is `duckdb>=1.4` with no upper bound (issue #15 will use database encryption); the 1.4 floor itself stays untested, and no CI cell pins `duckdb==1.4.*`, until issue #15 uses 1.4 encryption (decided 2026-12-27). `requirements-replit.txt` carries the same floor.
- **Triple-store images that ran.** `stain/jena-fuseki:5.0.0` at `sha256:9fb2bfb4a21e7332009d0f19e574e609ed9f3accbe9fae7433c7b4601ed3d7ec`; `ghcr.io/oxigraph/oxigraph:latest` at `sha256:85b1102114e7d6d234fe893adad291c6dfa2fb0967fe95c4761bf9d54b430f19`. The Oxigraph image is pinned by that digest in `docker-compose.yml`, so a later push of `latest` cannot change what CI proves.

### Local Windows runs (not canonical)

Python 3.14.4, DuckDB 1.5.2. They differ from Linux CI in exactly two ways: `test_zero_outbound_sockets_when_otlp_endpoint_is_unset` fails on Windows (asyncio opens a loopback socket; it passes on Linux and also fails on unmodified `main` on Windows), and the POSIX-only `fcntl` locking test is skipped on Windows. 323 + 2 = 325 passes on Linux (311 + 2 = 313 at `0102885`).

- **At `e445e0d`**: `248 passed, 1 failed, 5 skipped`.
- **On this branch after the OKF enforcement fix** (`10677a2`): `264 passed, 1 failed, 5 skipped`. The 16 extra passes are the new invariant-3 tests in `tests/test_okf.py`.
- **On this branch before the DuckDB floor change** (`911c966`): `311 passed, 1 failed, 5 skipped`. The 10 extra passes are `tests/test_api_docs.py`.
- **At `e2566e1`** (after the Ontology PR and digest-pin tests): `323 passed, 1 failed, 5 skipped`. The 12 extra passes are the new tests in `tests/test_ci_workflows.py`.
- A separate fresh-venv run at `83b18f7` resolved DuckDB 2.0.1 on Windows and gave `265 passed, 1 failed, 5 skipped`.
- **Coverage**: `92.33%` (2,737 statements, 210 missed) via `python -m pytest -q --cov --cov-report=term`. That run skips the POSIX-only test, so the CI figures above are the ones to quote.

### History and other figures

- **Collected tests**: 244 at the PR #3 merge (`bbf7a58`) and 254 at `e445e0d`, via `python -m pytest --collect-only -q`.
- **`236 passed, 4 skipped`** was measured at the PR #3 verification head `e7aaa0c`. Two fix commits merged after it and `e445e0d` added 10 collected tests, so it is history, not the current count. The coverage recorded with it was `92.22%`.
- **Lint**: `python -m ruff check .` → `All checks passed!` (re-run before each push).
- **Benchmark (deterministic PII figures)**: `python bench/run.py` reproduces the README exactly: Aadhaar 0.909, PAN 1.000, GSTIN 1.000, IFSC 1.000, UPI 0.781, +91 mobile 0.995, Email 1.000, overall **0.948 P / 1.000 R** (482 → 77 false positives). These are measured on a synthetic 2,100-string corpus that `bench/run.py` generates, not on real enterprise data. Timings are machine-dependent and are not quoted here.

## What is done

### Stage 2 — Observability, resilience, and deployment (merged via PR #3)
- Added per-app Prometheus `CollectorRegistry` (`app.state.metrics_registry`, `GET /metrics` in OpenMetrics format with `trace_id` exemplars), OpenTelemetry tracing (`ObservabilityMiddleware`) with route-template labels (`/entities/{entity_id}`), and correlated PII-free JSON access logs (`sovereign_api.access`).
- Added `GET /readyz` readiness probe (DuckDB, audit log path, optional `SOVEREIGN_STORE_URL` and `NEO4J_URI`; returns `503` naming failing components), request body size limit (`SOVEREIGN_MAX_BODY_BYTES` -> `413`), and token-bucket rate limiter (`SOVEREIGN_RATE_LIMIT_RPS` / `SOVEREIGN_RATE_LIMIT_BURST` -> `429`).
- Added hardened multi-stage `Dockerfile` (non-root UID 10001, `--workers 1`), `.dockerignore`, `docker-compose.prod.yml`, and `docs/deployment.md`.
- Added `tests/test_stage2_observability.py`: correlated `trace_id` across trace/metric/log, `assert_no_pii_in_mapping` over spans and JSON logs, route-template cardinality test, per-app registry isolation test, structural socket-level no-egress test when `OTEL_EXPORTER_OTLP_ENDPOINT` is unset, and negative `/readyz` `503` test against a dead port.

### Stage 1 — Identity, tenancy, secrets (merged via PR #2)
- Added `packages/auth` (`sovereign_auth`) with OIDC `TokenVerifier`, `JWKSClient` (TTL cache + unknown-`kid` rotation), ordered dotted claim-path extraction (`SOVEREIGN_OIDC_ROLES_CLAIM=roles,groups,realm_access.roles`, `SOVEREIGN_OIDC_TENANT_CLAIM=tenant,org_id,tid`), and single `pydantic-settings` `Settings` validated at startup.
- Enforced production startup-refusal matrix (`SOVEREIGN_API_KEY=change-me`, missing `SOVEREIGN_OIDC_ISSUER`, `SOVEREIGN_ALLOW_DEV_HEADERS=1`, audit log inside repo tree, non-local `LOCAL_AI_BASE_URL` when `SOVEREIGN_ALLOW_REMOTE_LLM=false`), startup warning when `SOVEREIGN_OIDC_AUDIENCE` is unset, constant-time `hmac.compare_digest` for dev API keys, and double-locked dev headers (`SOVEREIGN_ENV=dev` AND `SOVEREIGN_ALLOW_DEV_HEADERS=1`).
- Enforced logical multi-tenancy (`tenant_id`) via `TenantEntityRepository` over DuckDB (`entity_versions`, composite-PK `entity_heads`), audit log entries, `AccessRequest.tenant` / `PolicyRule.tenants`, and OKF published graph IRIs (`urn:sg:<tenant>:<bundle>`), returning `404` on cross-tenant access.
- Added route-enumeration guardrail (`find_unguarded_routes`) with negative test proving an unguarded route fails it, PII-free audit payload test (`tests/test_pii_free_telemetry.py`) reusable in Stage 2, Keycloak compose service (`--profile oidc` + `deploy/keycloak/sovereign-realm.json`), and `@pytest.mark.oidc` integration test.

### Stage 0 — Baseline and guardrails (merged via PR #1)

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

Week 1 shipped in PR #18 (merge commit `a4a700e`): the steering file, the OKF trust rule (`okf.machine-confirmed`), the docs reconciliation (#5), the stage sequence, CODEOWNERS and the migration-note gate (#6), the CI proof jobs (#7: live OIDC, Fuseki and Oxigraph, all green on `main`), no API docs in production, and the DuckDB floor.

In flight: the 0.3.0 release pull request (version bump, changelog, `docs/limitations.md` flips). Then, from the new `main`, demo pull requests that prove the bundle path of the `Ontology PR` check (impact report and migration-note gate) on GitHub.

## Next tasks (Week 2, tracked as GitHub issues)

1. Stage 4.1, #8 — Connector protocol and a SQLAlchemy profiler (Postgres first, metadata only).
2. Stage 4.2, #9 — Profile to a draft OKF bundle: draft and unverified, so it escalates until a steward signs.

The rest of the plan is in the issue tracker: #10 and #11 (Week 3), #12 (Week 4), #13 to #16 (Week 5), #17 (Week 6).
## Review fixes applied to stage-1-identity
Three findings from the human review, fixed with regression tests in
`tests/test_stage1_review_fixes.py` and `tests/test_auth.py`:

1. `X-Resource-Tags` escalation (caller could grant itself access) — tags now
   applied only when they tighten the decision.
2. `SOVEREIGN_ENV` defaulted to `dev` — now `production`.
3. Missing tenant claim fell into `default` — now a 401; `SOVEREIGN_DEFAULT_TENANT`
   is the explicit opt-out for single-tenant setups.

Test count at the stage-1-identity head after these fixes: 227 passed, 4 skipped (historical).
