# Architecture (outline)

> Status: outline for v0.1. Sections marked *(planned)* are designs, not code.

## 1. Goals & principles
- Local-first and sovereign: data, models and audit trail stay on infrastructure the user controls.
- Governance before retrieval: every read passes PII → freshness → policy → audit.
- Abstain rather than guess; every answer carries provenance.
- Small, composable packages; single-process by default.

## 2. System context
```
 clients / agents ──► FastAPI (main.py) ──► guardrails ──► audit log (JSONL hash chain)
                                  │
              ┌───────────────────┼────────────────────┐
              ▼                   ▼                    ▼
        duckdb-memory        neo4j-graph          osi-adapter
     (bitemporal facts)   (governed traversal)  (semantic models)
                                  ▲
                          local-ai-bridge (local LLM, PII-redacted)
```

## 3. Packages
| Package | Responsibility | Status |
|---|---|---|
| `guardrails` | PII, policy (ALLOW/ESCALATE/REJECT), freshness, audit chain | ✅ |
| `duckdb-memory` | Bitemporal store, as-of queries, freshness | ✅ |
| `neo4j-graph` | Schema, client, governed traversal | 🟡 |
| `osi-adapter` | Semantic model, fingerprint, joins, `check_answerable` | 🟡 |
| `local-ai-bridge` | Local OpenAI-compatible client, redaction, audit | 🟡 |

(Directories are hyphenated; import names are `sovereign_<name>` with underscores.)

## 4. Request lifecycle (policy evaluate)
1. Parse & validate request (pydantic v2).
2. Scan content for PII → `pii_types`.
3. Compute freshness → `score`, `stale`.
4. Evaluate rules; most restrictive effect wins; default-deny.
5. Append audit entry (types/counts only, never raw PII).
6. Return decision, reasons, matched rules, audit hash.

## 5. Data model
- Entity, EntityVersion (bitemporal) — see [phase1-temporal-freshness.md](phase1-temporal-freshness.md).
- Semantic model: datasets, fields, metrics, relationships — `osi-adapter`.
- Policy: rules over roles, actions, resource tags, PII, freshness — `guardrails.policy`.

## 6. Security model
- Default-deny policy; API-key header (`SOVEREIGN_API_KEY`); no raw PII in logs; local-only AI bridge by default.
- Audit chain is tamper-evident; hardware attestation of the head hash *(planned)*.
- Threats & non-goals: regex PII is not exhaustive; no multi-tenant isolation in v0.1; the API key is a shared secret.

## 7. Deployment topologies
Laptop (venv) · Replit ([replit-bootstrap.md](replit-bootstrap.md)) · Docker/Compose with Neo4j *(planned)*.

## 8. Extension points
Custom JSON policy (`SOVEREIGN_POLICY_FILE`) · new stores implementing the `content_hash` contract · modality extractors ·
MCP façade *(planned)*.

## 9. Roadmap
Phase 1 temporal + freshness (this repo) → Phase 2 `check_answerable` ↔ freshness, MCP server, Neo4j correction semantics →
Phase 3 drift detection, counterfactual replay → Phase 4 attestation (PTV), federation, multi-modal.

## 10. Testing & CI
pytest (unit + FastAPI `TestClient`), ruff; GitHub Actions matrix on Python 3.10–3.12.
