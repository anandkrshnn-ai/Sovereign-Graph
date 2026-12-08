# Sovereign Graph v1.0 — Progress

Updated: **2026-12-08**

## Current stage

- **Stage 0 — Baseline and guardrails**: ✅ done (branch `stage-0-baseline`, forked from `main` at `06df512`)
- **Last green code/CI commit SHA**: `c26c6e2` (`ci: enforce 91.8% coverage floor and add non-blocking pip-audit job`)

## What is done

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

Nothing in flight. Stopped at the Stage 0 checkpoint awaiting human review before branching `stage-1-identity`.

## Next three tasks (Stage 1 — Identity, tenancy, secrets)

1. Build `packages/auth` (`sovereign_auth`) with OIDC `TokenVerifier` (JWKS fetch + cache + rotation, `iss`/`aud`/`exp`/`nbf`, algorithm allowlist rejecting `alg: none`, `kid` enforcement, token size cap) and FastAPI auth dependency replacing trusted `X-Subject` / `X-Roles` headers.
2. Add single `Settings` (`pydantic-settings`) startup validation with production refusal matrix (`SOVEREIGN_API_KEY=change-me`, missing OIDC, audit log inside repo tree, remote LLM when disallowed) and constant-time `hmac.compare_digest` for dev API key.
3. Add `tenant_id` isolation across DuckDB entity rows, audit entries, published graph IRIs, and policy evaluation context, plus cross-tenant 404 test and full route-coverage guardrail test.
