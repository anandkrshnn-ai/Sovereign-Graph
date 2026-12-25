# Architecture

> Status: v0.2.0 plus the unreleased Stage 0–2 work on `main` (identity, tenancy, observability, deployment). Sections marked *(planned)* are designs, not code. Known gaps: [limitations.md](limitations.md).

## 1. Goals & principles
- Local-first and sovereign: data, models and audit trail stay on infrastructure the user controls.
- Governance before retrieval: every read passes policy → redaction → audit before data leaves the process.
- Abstain rather than guess; every answer carries provenance.
- Small, composable packages; single-process by default.

## 2. System context
```
 agents / clients ──► sovereign_api (FastAPI, main.py) ──► guardrails (policy · PII packs · freshness)
                               │                                   │
                               │                                   ▼
                               │                       audit log (JSONL SHA-256 hash chain, flock)
               ┌───────────────┼──────────────────┐
               ▼               ▼                  ▼
        duckdb-memory     osi-adapter         neo4j-graph
     (bitemporal facts)  (semantic model,   (schema, client, governed
       ◄── entity slice   check_answerable)   traversal; not yet wired)
                                            local-ai-bridge (local LLM, PII-redacted; library only)
```

## 3. Packages
| Package | Responsibility | Status |
|---|---|---|
| `api` (`sovereign_api`) | FastAPI app: guardrail endpoints, governed entity slice, check-answerable | ✅ |
| `guardrails` | PII packs (US, IN), policy (ALLOW/ESCALATE/REJECT), freshness, audit chain | ✅ |
| `duckdb-memory` | Bitemporal store, as-of queries, late facts, freshness | ✅ |
| `osi-adapter` | Semantic model, fingerprint, multi-hop join paths, `check_answerable` | ✅ |
| `neo4j-graph` | Schema, client (CI integration-tested), governed traversal (reference impl) | 🟡 not wired into the API |
| `local-ai-bridge` | Local OpenAI-compatible client, redaction, audit | 🟡 library only |

All packages install together with `pip install -e .`; import names are `sovereign_<name>`.

## 4. The governed entity slice
### 4.1 Write: `POST /entities`, `POST /entities/{id}/correct`
1. Validate the body (pydantic v2; entity ids `^[A-Za-z0-9][A-Za-z0-9:._-]{0,199}$`).
2. Identify the caller from the verified principal: subject, roles and tenant come from the OIDC bearer token's claims
   (`401` otherwise). `X-Subject` / `X-Roles` are honoured only in `SOVEREIGN_ENV=dev` with
   `SOVEREIGN_ALLOW_DEV_HEADERS=1`, and are ignored in production. All entity access is scoped to the caller's tenant.
3. Scan attribute values with the enabled PII packs → PII **types** (never values).
4. Policy decision for `action=write` on the entity's tags (+ any `X-Resource-Tags`). Default rules: only
   `admin` / `compliance` may write. Non-ALLOW → `403`, audited with `applied=false`.
5. `MemoryStore.upsert` / `correct` in a DuckDB transaction. Idempotent (same content hash → `changed=false`).
   Overlapping backdated writes → `TemporalConflictError` → `409`, audited.
6. Audit `entity.write` / `entity.correct`: version id, PII types, tags, content SHA-256.

### 4.2 Read: `GET /entities/{id}`, `/as-of`, `/history`
1. Load the version(s): current, bitemporal point (`valid_at`, optional `tx_at`), or full history.
2. Policy decision for `action=read` on the stored tags (+ `X-Resource-Tags`, which can only add restrictions).
3. **REJECT → `404`, identical to a missing entity** (no existence leak). **ESCALATE → `403`** with reasons.
4. ALLOW → for roles outside `SOVEREIGN_PRIVILEGED_ROLES` (default `admin,compliance`), recursively redact PII in
   attribute values (strings and identifier-like integers), counting redactions.
5. Audit `entity.read.{current,as_of,history}` with the decision, deciding rule, version ids, PII types and redaction
   count — also for 404s and denials. The response carries `audit_head` so callers can anchor it.

### 4.3 Semantic check: `POST /semantic/check-answerable`
Validates a semantic model, finds shortest valid join paths (BFS, cycle-safe, both directions) from each metric's
dataset to each dimension, reports join problems only on paths actually needed; `strict_joins=true` applies the
model-wide `require_valid_joins` gate (`422 invalid_joins`). Audited.

## 5. Data model
- Entity versions (bitemporal) + `entity_heads` (one current row per entity) — see
  [phase1-temporal-freshness.md](phase1-temporal-freshness.md).
- Semantic model: datasets, fields, metrics, relationships — `osi-adapter`.
- Policy: rules over roles, actions, resource tags, PII, freshness, plus `pii_packs` — `guardrails.policy`.

## 6. Concurrency
- Audit log: `threading.Lock` + exclusive `fcntl.flock`; the head is re-read from the file's last line under the lock
  whenever the file size differs from this process's last write, so several workers extend one chain.
- DuckDB store: one cursor + explicit transaction per call; the `entity_heads` primary key and a compare-and-swap on
  `version_id` make racing writers conflict (retried, then `ConcurrentWriteError` → `409`). DuckDB itself allows one
  read-write process per file, so run the API with one worker.

## 7. Security model
Default-deny policy; OIDC bearer-token authentication with tenant isolation (mandatory in production; a dev-only API
key and dev headers are the non-production fallbacks); no raw PII in logs; rejected reads indistinguishable from
missing data; traversal never reveals rejected nodes; local-only AI bridge by default. Audit chain is tamper-evident;
anchoring the head hash *(planned)*. Gaps (physical tenant isolation, encryption at rest, unauthenticated API docs
routes): [limitations.md](limitations.md).

## 8. Deployment topologies
Laptop (venv) · Replit ([replit-bootstrap.md](replit-bootstrap.md)) · `docker compose up -d neo4j` for local Neo4j.
Container image: a hardened `Dockerfile` and `docker-compose.prod.yml` ship; see [deployment.md](deployment.md).

## 9. Roadmap
Next: write entities through to Neo4j and expose governed traversal over HTTP; audit-head anchoring. Sequencing of the
upcoming work is tracked in [progress.md](progress.md).
Later: MCP façade, drift detection, deterministic replay. See [unique-features.md](unique-features.md).

## 10. Testing & CI
pytest: unit, regression (one per review defect), hypothesis property/fuzz tests, FastAPI end-to-end tests,
multi-process audit test; ruff. GitHub Actions: Python 3.10–3.12 matrix + a `neo4j:5` service-container job running
`pytest -m neo4j` (fails rather than skips there via `SOVEREIGN_REQUIRE_NEO4J=1`).
