# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **Stage 0 baseline guardrails**: `pytest-randomly>=3.15` and `pytest-cov>=5.0` in `[dev]`, package coverage configuration across all seven `sovereign_*` packages, and a 91.8% coverage floor in CI (`.github/workflows/ci.yml`).
- Non-blocking `dependency-audit` (`pip-audit`) CI job and `docs/security-baseline.md`.
- `docs/progress.md` tracking baseline numbers, stage status, and next tasks across sessions.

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
