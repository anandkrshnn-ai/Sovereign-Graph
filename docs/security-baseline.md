# Security baseline

Recorded on **2026-12-08** on `stage-0-baseline` (forked from `main` at `06df512`), Python 3.12.12 on Linux x86_64.

## Dependency vulnerability scan (`pip-audit`)

Command:

```bash
pip-audit --skip-editable --desc --format columns
```

Result: **No known vulnerabilities found** across all installed runtime and dev dependencies (`pip-audit 2.10.1`).

CI runs this check on every push and pull request in the `dependency-audit` job (`.github/workflows/ci.yml`) with `continue-on-error: true` (non-blocking) until pinned dependencies and a lockfile are introduced in Stage 7.

## Known security gaps at Stage 0 (unchanged from v0.2.0)

These are documented in [limitations.md](limitations.md) and scheduled for remediation in later stages:

- **No OIDC / SSO authentication**: caller identity is read from asserted `X-Subject` / `X-Roles` headers; `SOVEREIGN_API_KEY` is a single shared secret compared with `==`. *(Target: Stage 1)*
- **No multi-tenant isolation**: single trust domain per process; no `tenant_id` scoping on DuckDB rows, audit entries, or graph IRIs. *(Target: Stage 1)*
- **No startup configuration guardrails**: no production-mode refusal for insecure defaults (`SOVEREIGN_API_KEY=change-me`, missing OIDC, audit log inside repo tree). *(Target: Stage 1)*
- **No rate limiting or request body size limits** beyond FastAPI defaults. *(Target: Stage 3 / cross-cutting)*
- **No encryption at rest** for DuckDB or JSONL audit files; audit chain head is not externally anchored. *(Documented in `docs/limitations.md`; Postgres multi-worker audit backend targeted in Stage 7)*
- **Unpinned dependencies**: `pyproject.toml` uses minimum version floors without a lockfile or SBOM. *(Target: Stage 7)*
