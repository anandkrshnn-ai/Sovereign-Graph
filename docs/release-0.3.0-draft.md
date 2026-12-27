# Release 0.3.0: DRAFT for approval

**Status: draft. Nothing in this file has been applied.** No version has been bumped, no tag exists, and
`CHANGELOG.md` still has everything under `[Unreleased]`. Issue #7 requires your approval of the version bump
and the release notes before tagging. This file holds the exact text and commands to approve or change.

## 1. Do not release until all of these are true

- [ ] `oidc-integration` is green on `main` (it ran green once, on PR #18; the condition still requires `main`).
- [ ] `store-integration (fuseki)` and `store-integration (oxigraph)` are green on `main` (the Oxigraph cell ran
      green once, on PR #18; its image is now pinned by digest in `docker-compose.yml`; the condition still
      requires `main`).
- [ ] `test` (Python 3.10, 3.11, 3.12) and `neo4j-integration` are green on `main`.
- [ ] The Linux CI test count from the run on `main` is checked against `docs/progress.md`, which already carries the
      PR #18 figures (325 passed, 4 skipped on 3.10, 3.11 and 3.12, run 52059673838) as the canonical headline. The Windows figure
      below is kept, labelled
      (`248 passed, 1 failed, 5 skipped` at `e445e0d`, and `264` after the OKF fix, were measured on Windows).
- [ ] The `docs/limitations.md` edits in section 4 are applied, and only the ones whose job is green.
- [ ] PR #4 (ADR-0001) is **not** part of this release; it is a design record for gated Stage 5 work.

If an Oxigraph cell fails, that is a real finding about an unproven store. The honest options are to fix it, or
to ship 0.3.0 with Oxigraph still listed as unproven in `limitations.md`. Do not mark the cell
`continue-on-error` and then remove the limitation.

## 2. Proposed `CHANGELOG.md` section

Replace the `## [Unreleased]` heading's contents with an empty section and add the following above `## [0.2.0]`.
The `[Unreleased]` text further down is copied verbatim from the file; consolidate its repeated `### Fixed` /
`### Added` headings if you prefer. Set the date when you tag.

````markdown
## [0.3.0] - YYYY-MM-DD

### Added
- **OKF guard: only a `human:` verified entry clears a concept for serving.** A concept whose `verified:` entries are
  all from non-human actors (`process:<id>` or `<producer>/<version>`, tier `machine-confirmed`) now ESCALATEs on
  `read` and `serve_value` with rule `okf.machine-confirmed`, as an unverified concept already did
  (`okf.unverified`). Previously it was served as ALLOW. `author` and `historical` are unchanged, SHACL is unchanged,
  and the decision vocabulary is unchanged (one new rule name).
- **Ontology PR gate policy.** A breaking ontology change passes only when the PR description has a `## Migration note`
  section (`scripts/check_migration_note.py`); the workflow re-runs when the description is edited. New
  `.github/pull_request_template.md` and `.github/CODEOWNERS` (owners for `demo/bundles/**` and `bundles/**`, a
  commented per-domain template, and the gate files). `scripts/pr-check.sh` and `scripts/demo-ontology-pr.sh` apply
  the same rule locally (`PR_BODY_FILE`).
- **CI proof jobs.** `oidc-integration` runs the live Keycloak tests with `SOVEREIGN_REQUIRE_OIDC=1`;
  `store-integration` is matrixed over Fuseki and Oxigraph with `SOVEREIGN_REQUIRE_STORE=1`.
- `tests/test_ci_workflows.py` and `tests/test_migration_note.py` guard the workflow wiring and the gate.

### Fixed
- `tzdata` is now a runtime dependency. On Windows, a fresh `pip install -e .` pulled DuckDB 2.x without a time-zone
  database and every entity write failed with `Time zone 'UTC' is not available to Python's zoneinfo`.
- The README quick-start works from a fresh clone: development mode is opted into explicitly
  (`SOVEREIGN_ENV=dev`, `SOVEREIGN_ALLOW_DEV_HEADERS=1`) and the production OIDC path is described.

### Changed
- README, `docs/progress.md`, `docs/unique-features.md`, `docs/architecture.md`, `docs/replit-bootstrap.md`,
  `docs/security-baseline.md` and `SECURITY.md` no longer describe identity as asserted or OIDC and tenancy as unbuilt.
- `docs/implementation-runbook.md` has one stage sequence (Stages 0-2 done; 3 publish and review; 4 first governed
  pipeline; 5 discovery, gated; 6-7 unscheduled).
### Security
- In `SOVEREIGN_ENV=production` the interactive API docs and schema (`/docs`, `/redoc`, `/openapi.json`) are no longer
  served (`404`); they were reachable without credentials. Development mode is unchanged.

### Carried over from `[Unreleased]` (Stages 0-2, verbatim)
### Added
- `TripleStore.query(sparql)` — SPARQL SELECT against the store, implemented by `RdfLibStore` (in-process) and `GraphStoreClient` (HTTP). The client posts to a query endpoint derived from the Graph Store URL (Fuseki `/ds/data` → `/ds/query`, Oxigraph `/store` → `/query`), overridable with `SOVEREIGN_STORE_QUERY_URL` or `query_url=`. Rows are `{variable: value}`; unbound variables are omitted; non-SELECT queries are refused.
- CI asserts the *query result*, not just the fingerprint: against live Fuseki, the published named graph must answer SPARQL for every concept's status, trust tier and freshness dates, a concept's tags/`verifiedBy`/negative definition/links, the bundle fingerprint and concept count, per-tenant graph isolation, and absence of stale triples after a re-sync.

### Fixed
- `test_3_concurrent_writers_keep_a_single_current_row` tolerates `TemporalConflictError` as well as `ConcurrentWriteError`: two writers racing to open a valid interval at the same instant is the temporal invariant working. The assertion that matters (exactly one current row) is unchanged.

### Fixed
- Caller-supplied `X-Resource-Tags` could **grant** access: a role-less caller adding `public` turned a 404 into a 200 ALLOW. Caller tags are now applied only when they make the decision more restrictive than the server-derived evaluation.
- `SOVEREIGN_ENV` now defaults to `production`; development is opt-in, so a deployment that forgets the variable is not left in the permissive posture.
- A token with no tenant claim is rejected (401) instead of silently joining a shared `default` bucket. `SOVEREIGN_DEFAULT_TENANT` is the explicit opt-out for single-tenant deployments.

### Fixed
- Chunked request bodies now return **413** instead of `400 There was an error parsing the body`: the limit is enforced by reading up to the limit and replaying the body, so FastAPI's body-parse error handling no longer swallows the signal.
- `/metrics` can be protected with `SOVEREIGN_METRICS_TOKEN` (default remains open; restrict at the ingress).
- Rate-limited requests are now counted after routing, so a 429 appears in `sovereign_http_requests_total` and the access log as well.

### Added
- **Stage 2 — Observability, resilience, and deployment**:
  - Per-app Prometheus/OpenMetrics registry (`create_metrics`, exposed on `app.state.metrics_registry` and served at `GET /metrics` with `trace_id` exemplars) — avoids global registry duplicate-timeseries collisions across tests.
  - OpenTelemetry tracing (`create_tracer_provider`, `ObservabilityMiddleware`) using FastAPI route templates (`/entities/{entity_id}`) for both span attributes and Prometheus `route` labels (preventing entity-ID cardinality explosion), with zero outbound network calls when `OTEL_EXPORTER_OTLP_ENDPOINT` is unset.
  - Structured PII-free JSON access logs (`sovereign_api.access`) correlated with traces and metrics via `trace_id` / `X-Trace-Id` / `X-Request-Id`, verified with `assert_no_pii_in_mapping` over both exported spans and log records.
  - Readiness probe (`GET /readyz`) checking DuckDB, audit log path, and configured `SOVEREIGN_STORE_URL` / `NEO4J_URI` (returns `503` naming failing components when unreachable), plus graceful shutdown draining.
  - Resilience controls: request body size limit (`SOVEREIGN_MAX_BODY_BYTES`, HTTP `413`) and per-client token-bucket rate limiter (`SOVEREIGN_RATE_LIMIT_RPS` / `SOVEREIGN_RATE_LIMIT_BURST`, HTTP `429` with `Retry-After`, exempting `/health`, `/healthz`, `/readyz`, `/metrics`).
  - Hardened multi-stage `Dockerfile` (non-root UID 10001, `--workers 1`), `.dockerignore`, `docker-compose.prod.yml` production overlay, and `docs/deployment.md`.
  - Runtime dependencies added: `prometheus-client>=0.20`, `opentelemetry-api>=1.25`, `opentelemetry-sdk>=1.25`, `opentelemetry-exporter-otlp-proto-http>=1.25`.
- **Stage 1 — Identity, tenancy, secrets**:
  - New `packages/auth` (`sovereign_auth`) package with `TokenVerifier` (JWKS fetch + TTL cache + key rotation on unknown `kid`, `iss`/`exp`/`nbf` clock-skew checks, optional `aud` with startup warning when unset, strict algorithm allowlist forbidding `alg: none`, mandatory `kid`, 16 KiB token size cap, and ordered dotted claim-path extraction for roles `roles,groups,realm_access.roles` and tenant `tenant,org_id,tid`).
  - Single `pydantic-settings` `Settings` model validated at startup with production startup-refusal checks (`SOVEREIGN_API_KEY=change-me`, missing `SOVEREIGN_OIDC_ISSUER`, `SOVEREIGN_ALLOW_DEV_HEADERS=1`, audit log inside repo tree, non-local `LOCAL_AI_BASE_URL` when `SOVEREIGN_ALLOW_REMOTE_LLM=false`) and constant-time `hmac.compare_digest` for dev `SOVEREIGN_API_KEY`.
  - Double-locked dev headers: `X-Subject` / `X-Roles` are honoured only when `SOVEREIGN_ENV=dev` **and** `SOVEREIGN_ALLOW_DEV_HEADERS=1`, and ignored in OIDC/production mode.
  - Logical multi-tenancy (`tenant_id`) enforced via `TenantEntityRepository` over DuckDB (`entity_versions` and composite-PK `entity_heads`), tagged on audit entries, passed in `AccessRequest.tenant` (with optional `PolicyRule.tenants`), and namespaced in OKF graph IRIs (`urn:sg:<tenant>:<bundle>`). Cross-tenant access returns `404`.
  - Route-enumeration guardrail (`find_unguarded_routes`), PII-free audit payload verification (`tests/test_pii_free_telemetry.py`), Keycloak `docker-compose.yml` profile (`--profile oidc` with `deploy/keycloak/sovereign-realm.json`), and `@pytest.mark.oidc` integration test.
  - Runtime dependencies added: `PyJWT[crypto]>=2.8` and `pydantic-settings>=2.2`.
- **Stage 0 baseline guardrails**: `pytest-randomly>=3.15` and `pytest-cov>=5.0` in `[dev]`, package coverage configuration across all seven `sovereign_*` packages, and a 91.8% coverage floor in CI (`.github/workflows/ci.yml`).
- Non-blocking `dependency-audit` (`pip-audit`) CI job and `docs/security-baseline.md`.
- `docs/progress.md` tracking baseline numbers, stage status, and next tasks across sessions.

````

## 3. Release notes draft

> **Sovereign Graph 0.3.0** adds verified identity and tenant isolation, observability and a hardened deployment,
> a stricter trust rule in the OKF guard, and a policy gate for breaking ontology changes.
>
> **What is proven** (fill each line from the green run before publishing; delete any that are not green)
> - Unit, API and property tests: `N passed, M skipped` on Linux CI (Python 3.10, 3.11, 3.12): `<run URL>`.
> - Live Neo4j integration: `<run URL>`.
> - Live Keycloak OIDC end to end, including cross-tenant `404`: `<run URL>` (job `oidc-integration`).
> - Publish plus SPARQL assertions against Fuseki: `<run URL>`; against Oxigraph: `<run URL>`.
> - PII detection precision and recall on a **synthetic** 2,100-string corpus (overall 0.948 P / 1.000 R): `make bench`.
>   This corpus is generated, not real enterprise data.
>
> **What is not proven or not built** (full list: `docs/limitations.md`, which wins on any conflict)
> - Tenancy is logical: tenants share one DuckDB file and one audit log; there is no encryption at rest.
> - The audit chain is tamper-evident, not tamper-proof; there is no head anchoring or signed evidence pack.
> - `OKFGuard` is not applied to SPARQL: anything that can reach a store's query endpoint can read every tenant's graph.
> - The migration-note check proves a note exists, not that it is correct; CODEOWNERS is advisory (no Code Owner review
>   is required while there is a single owner), and a failing check blocks a merge only once branch protection
>   requires it, which it did not as of 2026-12-27.
> - Source connectors, steward promotion flow, MCP facade and ontology discovery are roadmap (Stages 4-5).
>
> **Upgrading from 0.2.0**
> - `SOVEREIGN_ENV` now defaults to `production`, which refuses to start without OIDC. For local development set
>   `SOVEREIGN_ENV=dev` and `SOVEREIGN_ALLOW_DEV_HEADERS=1`.
> - A token without a tenant claim gets `401` unless `SOVEREIGN_DEFAULT_TENANT` is set.
> - Concepts verified only by a `process:` or `<producer>/<version>` actor now ESCALATE; add a `human:` entry to serve them.

## 4. `docs/limitations.md`: exact edits to make once the matching job is green

Remove exactly these gaps and no more.

**If `oidc-integration` is green on `main`**, in "Identity and tenancy", replace

> `…and `pytest -m oidc`, but it is not proven in CI. The `oidc-integration` job in `.github/workflows/ci.yml` is defined for exactly that and has not yet run on GitHub; this limitation stays until that job is green on `main`.`

with

> `…and `pytest -m oidc`; the `oidc-integration` CI job runs it against Keycloak on every push and pull request.`

**If the Oxigraph cell is green on `main`**, in "Triple-store publishing", replace

> `The same job is now matrixed over Oxigraph too (`--profile store-oxigraph`, unpinned `latest` image), but that cell has never run, so Oxigraph stays unproven until it is green on `main`; and`

with

> `The same job is matrixed over Oxigraph (`--profile store-oxigraph`, image `ghcr.io/oxigraph/oxigraph:latest@sha256:85b1102114e7d6d234fe893adad291c6dfa2fb0967fe95c4761bf9d54b430f19`), and `

and, in the "Not covered" sentence of the next bullet, remove "Oxigraph or any other store's query endpoint (the Oxigraph URL derivation `…/store` → `…/query` is unit-tested, never run live)" in favour of "any store other than Fuseki and Oxigraph". GraphDB, Stardog and Blazegraph remain unrun.

## 5. Mechanical steps (each needs your approval; nothing here has been run)

Version strings to change from `0.2.0` to `0.3.0` (six files):

```
pyproject.toml                                                    line 7
packages/api/sovereign_api/__init__.py                            line 6
packages/duckdb-memory/sovereign_duckdb_memory/__init__.py        line 12
packages/guardrails/sovereign_guardrails/__init__.py              line 11
packages/neo4j-graph/sovereign_neo4j_graph/__init__.py            line 6
packages/osi-adapter/sovereign_osi_adapter/__init__.py            line 6
```

Also update the "Version" paragraph in `README.md` and "Released version" in `docs/progress.md`.

```bash
git switch main && git pull --ff-only
# apply sections 2 and 4, bump the six files, then:
ruff check . && pytest -q
git commit -am "release: 0.3.0"
git tag -a v0.3.0 -m "Sovereign Graph 0.3.0"
git push origin main v0.3.0          # requires your approval; PyPI publishing is a separate decision (issue #7)
```