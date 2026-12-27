# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]
### Added
- **PII confidence for Aadhaar and UPI (#16).** Findings carry an in-process `confidence` (`high`/`low`): Aadhaar is high with an Aadhaar/UID/KYC label nearby or 4-4-4 grouping, UPI is high for a handle in `KNOWN_UPI_HANDLES`. `scan_text(min_confidence="high")` is an opt-in filter. The default is unchanged: every finding is still reported and redacted (fail closed), and the serialised finding has no new field. Bench corpus extended to 2,360 synthetic strings with 260 harder Aadhaar/UPI cases; `bench/results.*`, README and `docs/limitations.md` regenerated from the same run. Decision pending: whether any deployment should default to strict mode (it misses 100 real-shaped identifiers on the extended corpus).
- **Read-only MCP server over stdio (#12).** `python -m sovereign_api.mcp_server` exposes exactly four tools:
  `check_answerable`, `okf_read_concept`, `entity_as_of` and `audit_verify`. The HTTP-backed tools run the real
  FastAPI app through an in-process ASGI transport, so authentication, tenant scoping, policy, redaction and audit are
  the HTTP code. Identity comes from a bearer token in the process environment verified by the same `TokenVerifier`
  (dev fallback only under the same double lock); an unconfigured credential refuses to start. ALLOW, ESCALATE, REJECT
  and REFUSE are results; a rejected entity read looks like a missing one. OKF bundles are bound to tenants by
  `SOVEREIGN_MCP_BUNDLES`. `find_unguarded_tools` is the MCP counterpart of `find_unguarded_routes`. New optional
  extra `mcp` (`mcp==2.3.0`, also in `dev`). No change to the OKF format, the audit entry format or the decision
  vocabulary. `create_app` now exposes `app.state.resolve_principal` (the body of `require_caller`, unchanged).

- **SPARQL fence (#14).** New `sovereign_okf.sparql_gate.SparqlGate` is the sanctioned SPARQL read path: verified principal, static restriction to `GRAPH <urn:sg:<tenant>:...>` (SELECT only; no `GRAPH ?g`, default graph, `FROM`, `SERVICE`, IRI functions or Update), policy decision on `query` (default: admin/compliance only), a `sparql.query` audit entry before execution (query SHA-256, never the text), and paging pushed to the store. A cross-tenant attempt is REJECTed and audited, proved by `store`-marked tests against live Fuseki and Oxigraph. In production, setting `SOVEREIGN_STORE_URL` now requires `SOVEREIGN_STORE_QUERY_ACCESS=authenticated|network`; `authenticated` is verified at startup with an anonymous probe that must get 401/403. Audit entry format and decision vocabulary are unchanged (one new `event_type` string). `docs/limitations.md` rewritten to match.
## [0.3.0] - 2026-12-27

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
- `TripleStore.query(sparql)` — SPARQL SELECT against the store, implemented by `RdfLibStore` (in-process) and `GraphStoreClient` (HTTP). The client posts to a query endpoint derived from the Graph Store URL (Fuseki `/ds/data` → `/ds/query`, Oxigraph `/store` → `/query`), overridable with `SOVEREIGN_STORE_QUERY_URL` or `query_url=`. Rows are `{variable: value}`; unbound variables are omitted; non-SELECT queries are refused.
- CI asserts the *query result*, not just the fingerprint: against live Fuseki, the published named graph must answer SPARQL for every concept's status, trust tier and freshness dates, a concept's tags/`verifiedBy`/negative definition/links, the bundle fingerprint and concept count, per-tenant graph isolation, and absence of stale triples after a re-sync.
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

### Fixed
- `tzdata` is now a runtime dependency. On Windows, a fresh `pip install -e .` pulled DuckDB 2.x without a time-zone
  database and every entity write failed with `Time zone 'UTC' is not available to Python's zoneinfo`.
- The README quick-start works from a fresh clone: development mode is opted into explicitly
  (`SOVEREIGN_ENV=dev`, `SOVEREIGN_ALLOW_DEV_HEADERS=1`) and the production OIDC path is described.
- `test_3_concurrent_writers_keep_a_single_current_row` tolerates `TemporalConflictError` as well as `ConcurrentWriteError`: two writers racing to open a valid interval at the same instant is the temporal invariant working. The assertion that matters (exactly one current row) is unchanged.
- Caller-supplied `X-Resource-Tags` could **grant** access: a role-less caller adding `public` turned a 404 into a 200 ALLOW. Caller tags are now applied only when they make the decision more restrictive than the server-derived evaluation.
- `SOVEREIGN_ENV` now defaults to `production`; development is opt-in, so a deployment that forgets the variable is not left in the permissive posture.
- A token with no tenant claim is rejected (401) instead of silently joining a shared `default` bucket. `SOVEREIGN_DEFAULT_TENANT` is the explicit opt-out for single-tenant deployments.
- Chunked request bodies now return **413** instead of `400 There was an error parsing the body`: the limit is enforced by reading up to the limit and replaying the body, so FastAPI's body-parse error handling no longer swallows the signal.
- `/metrics` can be protected with `SOVEREIGN_METRICS_TOKEN` (default remains open; restrict at the ingress).
- Rate-limited requests are now counted after routing, so a 429 appears in `sovereign_http_requests_total` and the access log as well.

### Changed
- README, `docs/progress.md`, `docs/unique-features.md`, `docs/architecture.md`, `docs/replit-bootstrap.md`,
  `docs/security-baseline.md` and `SECURITY.md` no longer describe identity as asserted or OIDC and tenancy as unbuilt.
- `docs/implementation-runbook.md` has one stage sequence (Stages 0-2 done; 3 publish and review; 4 first governed
  pipeline; 5 discovery, gated; 6-7 unscheduled).
- **The `Ontology PR` check now reports on every pull request.** `ontology-pr.yml` no longer has a `paths:` filter, so a
  pull request that touches no bundle still gets a result ("No bundle changes") instead of a check that never runs. The
  required-check name is `Ontology PR`.
- **DuckDB floor raised to `duckdb>=1.4`**, with no upper bound, in `pyproject.toml`, `requirements.txt`,
  `requirements-replit.txt` and `packages/duckdb-memory/pyproject.toml` (database encryption, issue #15, needs 1.4). CI ran
  DuckDB 2.0.1 on Python 3.11 and 3.12 and 1.5.6 on 3.10; no run exercises the 1.4 floor itself.
- **The Oxigraph image in `docker-compose.yml` is pinned by digest** (`ghcr.io/oxigraph/oxigraph:latest@sha256:85b1102114e7d6d234fe893adad291c6dfa2fb0967fe95c4761bf9d54b430f19`), the
  image the first green CI run pulled.

### Security
- In `SOVEREIGN_ENV=production` the interactive API docs and schema (`/docs`, `/redoc`, `/openapi.json`) are no longer
  served (`404`); they were reachable without credentials. Development mode is unchanged.

## [0.2.0] - 2026-12-06

Addresses every defect in the v0.1 critical review, adds the India PII pack and wires the first end-to-end path.

### Added
- **Governed entity slice** (`sovereign_api`): `POST /entities`, `GET /entities/{id}`, `GET /entities/{id}/as-of`,
  `GET /entities/{id}/history`, `POST /entities/{id}/correct`. Writes are policy-checked on role + tags and PII types
  are recorded; reads are policy-checked, PII-redacted for non-privileged roles, and every read and write is audited.
  Rejected reads return the same 404 as missing entities.
- `POST /semantic/check-answerable` backed by the osi-adapter.
- **India PII pack**: Aadhaar (Verhoeff, rejects obvious dummy numbers), PAN (holder-type check), GSTIN (mod-36
  checksum), IFSC, UPI IDs, Indian mobiles (+91 / 91 / 0 prefixes, normalisation), voter ID (EPIC), passport,
  driving licence. Packs (`US`, `IN`) are toggleable per call, per policy file (`pii_packs`) or via
  `SOVEREIGN_PII_PACKS`; both on by default. Government IDs are high-risk under the default policy.
- `join_path`, `require_valid_joins` and `JoinValidationError` in the osi-adapter.
- Path-aware traversal authorisers (`authorize(node, step)`), `Step` type.
- Neo4j integration tests (`@pytest.mark.neo4j`, `tests/integration`) and a CI job with a `neo4j:5` service
  container; `docker-compose.yml` for local Neo4j; `GraphClient.relate()`.
- Property / fuzz tests (hypothesis) for the PII detectors; regression tests for each review defect;
  a multi-process audit-chain test.
- `docs/limitations.md`, `SECURITY.md`, `CONTRIBUTING.md`, this changelog.

### Fixed
- `check_answerable` now follows multi-hop joins (BFS, cycle-safe, both directions) and scopes join validation to the
  path actually used; an unrelated broken join no longer makes every question unanswerable. (review #1, #2)
- Backdated upserts no longer crash on a CHECK constraint: late facts before all versions are stored as a closed
  interval; genuine overlaps raise `TemporalConflictError` (HTTP 409). Raw DuckDB errors are mapped to
  `MemoryStoreError`. A head-pointer table with a primary key plus compare-and-swap guarantees one current row per
  entity under concurrent writers. (review #3)
- Traversal authorises per path step and is independent of edge order; a node reachable by an ALLOW path is visited
  even if another path escalates it. (review #4)
- `rejected_count` no longer leaks hidden nodes; it is only populated with `traverse(..., debug=True)`. (review #5)
- `MemoryStore.correct()` is idempotent when content is unchanged. (review #6)
- `pip install -e .` works: explicit setuptools package-dir mapping for every `sovereign_*` package; `sys.path`
  hacks removed from `main.py` and the tests; CI installs with `pip install -e .[dev]`. (review #7)
- Audit log appends are process-safe (`flock`, head re-read under the lock) and read only the tail line instead of
  the whole file. (review #8)
- Neo4j `CLOSE_CURRENT` no longer retires the previous version in transaction time on a world change (matches the
  DuckDB bitemporal semantics).

### Changed
- README repositioned around what ships: the governance and audit plane for AI agents that read enterprise data.
  Roadmap-only items moved out of the feature list; the external product comparison stays in the docs only.
- The FastAPI app moved into the `sovereign_api` package; `main.py` is a thin entry point.

## [0.1.0] - 2026-12-06
- Initial scaffold: guardrails (PII, policy, freshness, audit chain), bitemporal DuckDB memory, Neo4j schema and
  reference traversal, OSI-style adapter, local AI bridge, FastAPI guardrail endpoints, docs and CI.
