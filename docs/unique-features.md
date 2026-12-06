# Sovereign Graph — Unique Features

Sovereign Graph is a **local-first sovereign semantic ontology**. It keeps the strengths of
[NVIDIA Auto Ontology](https://github.com/NVIDIA/auto-ontology) (discovery, certified metrics, join validation,
`check_answerable`, Apache Ossie interchange, MCP access) and of agentic knowledge graphs (provenance, abstention,
multi-hop reasoning, steward certification), then adds a governance and time layer neither provides out of the box.

**Status legend** — ✅ implemented in this repo · 🟡 interface/stub or reference implementation · 🗺 roadmap (designed, not built).

> Comparison notes on NVIDIA Auto Ontology are based on its public README/docs and independent write-ups at the time of
> writing (Dec 2026). Auto Ontology evolves — verify before quoting. "Agentic KG" is a generic archetype
> (LLM agents over a property graph / GraphRAG), not a specific product.

## 1. Comparison matrix

| Capability | NVIDIA Auto Ontology | Agentic KG (typical) | **Sovereign Graph** |
|---|---|---|---|
| Ontology discovery from source DBs | ✅ LLM-assisted, profiles values, infers FKs | 🟡 LLM entity/relation extraction | 🗺 adapters via `osi-adapter` + `local-ai-bridge`; run discovery with local models |
| Certified metrics (reviewed SQL) | ✅ SQL attributes with certification mark; certification is a label and (per independent analyses) not a retrieval gate | ❌ rare | 🟡 `Metric.certified`; `check_answerable` can **require** certification (gate, not label) |
| Join validation | ✅ checks join predicates against semantic FK graph | ❌ | 🟡 `validate_joins` (existence + type compatibility); data-overlap probing 🗺 |
| `check_answerable` / abstention | ✅ coverage check over MCP | 🟡 ad-hoc "I don't know" | ✅ `check_answerable` returns reasons; abstains rather than guesses |
| Open interchange (Ossie / OSI) | ✅ Apache Ossie import/export | ❌ | 🟡 `osi-adapter` minimal subset (JSON/YAML) |
| MCP access | ✅ read-only MCP tools | 🟡 varies | 🗺 MCP façade over the FastAPI guardrails |
| Provenance / lineage | ✅ term → table/column, SQL returned with answers | ✅ source-doc provenance | 🟡 version `source`, hash-chained audit of every decision |
| Multi-hop reasoning | 🟡 join-path planning | ✅ graph traversal | 🟡 policy-governed multi-hop traversal (reference impl) |
| Steward certification | ✅ UI certification | 🟡 varies | 🟡 certification flag + `certify` action gated by policy |
| Temporal versioning (bitemporal) | ❌ | 🟡 sometimes timestamps | ✅ DuckDB `valid_*` + `tx_*` with as-of queries and corrections |
| Policy-governed traversal (ALLOW/ESCALATE/REJECT) | 🟡 per-user permissions at the app layer | ❌ | ✅ policy engine + traversal pruning |
| Freshness decay | ❌ | ❌ | ✅ exponential decay score + max-age thresholds |
| PII detection / redaction at the boundary | 🟡 optional PII tagging at ingest | ❌ | ✅ SSN/email/phone/card (Luhn), redaction, never logs raw values |
| Tamper-evident audit | ❌ | ❌ | ✅ SHA-256 hash-chained JSONL + `/audit/verify` |
| Hardware-anchored attestation | ❌ | ❌ | 🗺 PTV-compatible anchoring of audit head hash |
| Self-healing drift detection | ❌ | ❌ | 🗺 |
| Counterfactual paths | ❌ | ❌ | 🗺 |
| Local feedback-loop metric mining | 🟡 mines query history for SQL attributes | ❌ | 🗺 local-only, privacy-preserving |
| Cross-store federation | ❌ (Postgres + pgvector) | 🟡 | 🟡 DuckDB ⟷ Neo4j today; more stores 🗺 |
| Deterministic replay | ❌ | ❌ | 🗺 built on audit chain + bitemporal as-of |
| Idempotent GitOps fingerprinting | ❌ | ❌ | ✅ canonical SHA-256 `fingerprint(model)`; idempotent upserts |
| Privacy-preserving / offline mode | ❌ (server + hosted models) | ❌ | ✅ local-only bridge (refuses remote hosts), PII redaction before inference |
| Multi-modal hooks | ❌ | 🟡 | 🗺 |
| Deployment | Server + Postgres/pgvector | varies | Single process; DuckDB file; Neo4j optional; runs on a laptop or Replit |

## 2. Differentiators in detail

### 2.1 Temporal versioning (bitemporal) — ✅
Every entity version carries **valid time** (`valid_from/valid_to`: when it was true) and **transaction time**
(`tx_from/tx_to`: when we believed it). World changes close the old version's valid interval; corrections retire the wrong
row in transaction time. You can answer "what did we believe on March 3 about the state on Feb 1?" See
[phase1-temporal-freshness.md](phase1-temporal-freshness.md) and `packages/duckdb-memory`.

### 2.2 Policy-governed traversal — ✅ (reference) / 🟡 (Neo4j)
Every node on a multi-hop path is evaluated by the policy engine. **ALLOW** → continue; **ESCALATE** → surfaced for human
review but traversal does not pass through; **REJECT** → pruned silently (existence is not leaked). See
`packages/neo4j-graph/.../traversal.py`.

### 2.3 Freshness decay — ✅
`score = 0.5^(age/half_life)`; stale on `age > max_age` or `score < min_score`. Unknown age is treated as stale. Feeds the
policy engine (stale ⇒ ESCALATE) and ranks graph neighbours. See `packages/guardrails` and the phase-1 doc.

### 2.4 Hardware-anchored attestation (PTV-compatible) — 🗺
Roadmap: periodically sign the audit-log **head hash** inside a TPM / secure enclave (or other hardware root of trust) and
publish the attestation next to it, in a format compatible with PTV-style provenance/trust verification. A hash chain alone
cannot detect tail truncation; anchoring the head closes that gap. `AuditLog.head()` is the hook. *The exact PTV spec
mapping is to be defined — treat "PTV-compatible" as a design goal, not a claim of conformance.*

### 2.5 Self-healing drift detection — 🗺
Re-fingerprint source schemas and metric outputs on a schedule; on drift (column dropped, type changed, metric value shift
beyond tolerance) mark dependent terms `drifted`, drop their freshness score, auto-propose a repair (local LLM) and route to a
steward (ESCALATE) instead of silently answering.

### 2.6 Counterfactual paths — 🗺
"What would this answer have been if edge X / version Y / policy Z were different?" Implemented by replaying traversal against
a bitemporal snapshot with a modified policy or removed edge, and diffing the result paths.

### 2.7 Local feedback-loop metric mining — 🗺
Mine the user's own (locally stored) query history and corrections to propose new metric definitions and synonyms. Nothing
leaves the box; proposals enter as *uncertified* until a steward approves.

### 2.8 Cross-store federation — 🟡
One logical ontology, multiple stores: DuckDB (analytical, bitemporal memory) and Neo4j (relationships/traversal) share the
same `entity_id` and `content_hash`, so versions can be reconciled and queried across stores.

### 2.9 Deterministic replay + audit hash-chain — ✅ chain / 🗺 replay
Every guardrail decision is appended to a hash-chained log with the inputs that mattered (roles, tags, PII types,
freshness). Combined with as-of queries, any past decision can be re-evaluated deterministically.

### 2.10 Idempotent GitOps fingerprinting — ✅
`fingerprint(model)` is a canonical SHA-256, independent of key and list order. Store models in Git; CI computes the
fingerprint; apply only when it changes. Store upserts are idempotent via `content_hash`.

### 2.11 Privacy-preserving mode — ✅
`LocalAIBridge` talks only to local OpenAI-compatible servers (Ollama, llama.cpp, vLLM), refuses non-local hosts by
default, redacts PII before inference, and audits only prompt hashes and redaction counts.

### 2.12 Multi-modal hooks — 🗺
Extension points for images/PDF/audio: a modality-specific extractor produces entities with `source` and
`content_hash`, which then flow through the same PII → policy → audit pipeline.

## 3. Honest limitations (v0.1)
- PII detection is regex + checksum based: it will miss names, addresses and free-form identifiers. Use it as a baseline,
  not a compliance guarantee.
- The Neo4j Cypher is not exercised against a live server in CI.
- The audit chain is tamper-*evident*, not tamper-*proof*, until attestation anchoring lands.
