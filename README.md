# Sovereign Graph

[![CI](https://github.com/anandkrshnn-ai/Sovereign-Graph/actions/workflows/ci.yml/badge.svg)](https://github.com/anandkrshnn-ai/Sovereign-Graph/actions/workflows/ci.yml)

**Sovereign Graph is the governance and audit plane for AI agents that read enterprise data.**
Every read is checked against policy before it happens, every decision is written to a tamper-evident log, every fact
carries the time it was true and the time you learned it — and it all runs inside your VPC, with no data leaving the box.

```bash
pip install -e . && python main.py      # → http://localhost:8000/docs
```

⚠️ Read **[docs/limitations.md](docs/limitations.md)** before you rely on it: what this does *not* do yet, stated plainly.

| Reader | What it gives you |
|---|---|
| CISO / DPO | "Prove, after the fact, that no agent read Aadhaar or card data it wasn't cleared for — with a log that detects its own tampering." |
| Platform / data lead | "Drop-in policy and audit for every agent and every query, in one process, no SaaS, no egress." |
| Architect | "Bitemporal facts plus policy-governed traversal: 'what did we believe on 3 March about the state on 1 February' is a query, not a project." |

---

## What ships today (v0.2)

A local-first data-governance and semantic-model toolkit with one working end-to-end path:

- **Governed entity API** — `POST /entities` → PII scan + write policy → bitemporal DuckDB store → hash-chained audit;
  `GET /entities/{id}`, `/as-of`, `/history` → read policy on role + resource tags → PII redaction for non-privileged
  roles → audit. Every read and write is audited. ([architecture](docs/architecture.md))
- **Guardrails** — default-deny ALLOW / ESCALATE / REJECT policy over roles, actions, resource tags (`finance.sensitive`),
  PII and freshness; freshness decay; SHA-256 hash-chained audit log that is safe across threads *and* processes.
- **PII packs** — US (SSN, phone, card + Luhn) and **India** (Aadhaar + Verhoeff, PAN with holder-type check, GSTIN with
  checksum, IFSC, UPI, +91 mobiles, voter ID, passport, driving licence). Masked previews only. ([details](packages/guardrails/README.md))
- **Bitemporal memory** — valid time + transaction time, as-of queries, idempotent upserts and corrections, late-arriving
  facts, one-current-row guarantee under concurrent writers.
- **Semantic model checks** — `check_answerable` with multi-hop, cycle-safe join paths and join validation scoped to the
  path used; canonical model fingerprints for GitOps.
- **Policy-governed traversal** — per-path authorisation, deterministic regardless of edge order, hidden nodes never
  leaked. Neo4j client exercised by CI integration tests against a real `neo4j:5`.
- **Local AI bridge** — OpenAI-compatible client that refuses non-local hosts and redacts PII before inference.

The longer-term direction is a sovereign semantic ontology; see [docs/unique-features.md](docs/unique-features.md) for
what is built (✅), partial (🟡) and roadmap (🗺).

## Quick start — local
```bash
git clone https://github.com/anandkrshnn-ai/Sovereign-Graph.git && cd Sovereign-Graph
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q                      # unit + API tests; live-Neo4j tests skip unless NEO4J_URI is reachable
python main.py                 # http://localhost:8000/docs
```

Try the governed slice:
```bash
curl -s -X POST localhost:8000/entities -H 'content-type: application/json' \
     -H 'X-Subject: alice' -H 'X-Roles: admin' \
     -d '{"entity_id":"cust:1","entity_type":"customer","attributes":{"note":"aadhaar 4918 3750 2640"}}'
curl -s localhost:8000/entities/cust:1 -H 'X-Subject: bob' -H 'X-Roles: analyst'   # note is redacted
curl -s localhost:8000/audit/verify                                                 # chain is valid
```

Optional live Neo4j: `docker compose up -d neo4j`, then
`NEO4J_URI=bolt://localhost:7687 NEO4J_PASSWORD=sovereign-dev pytest -m neo4j`.

## Quick start — Replit
Import the repo, press **Run** (installs with `pip install -e .`), add Secrets from `.env.example`.
Full steps: [docs/replit-bootstrap.md](docs/replit-bootstrap.md).

## API
| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | liveness (always open) |
| POST | `/entities` | write an entity version (admin/compliance by default); PII types recorded; audited |
| GET | `/entities/{id}` | current version; policy-checked, redacted for non-privileged roles; audited |
| GET | `/entities/{id}/as-of?valid_at=…&tx_at=…` | bitemporal point-in-time read |
| GET | `/entities/{id}/history` | every version, including retired beliefs |
| POST | `/entities/{id}/correct` | transaction-time correction (idempotent) |
| POST | `/semantic/check-answerable` | multi-hop answerability check for a semantic model |
| POST | `/guardrails/pii/scan` · `/guardrails/pii/redact` | detect / redact PII (choose packs per request) |
| POST | `/guardrails/policy/evaluate` · GET `/guardrails/policy/rules` | ALLOW / ESCALATE / REJECT |
| POST | `/guardrails/freshness/check` | max-age + exponential-decay check |
| POST | `/audit/log` · GET `/audit/entries` · GET `/audit/verify` | append, read and verify the audit chain |

Caller identity is read from `X-Subject` and `X-Roles` headers (asserted, not authenticated — see
[limitations](docs/limitations.md)). Set `SOVEREIGN_API_KEY` and send `X-API-Key` on everything except `/health`.
A rejected read returns the same `404` as a missing entity, so callers can't probe for existence.

## Repository layout
```
main.py                     thin entry point (uvicorn main:app)
packages/
  api/                      sovereign_api: FastAPI app, governed entity slice
  guardrails/               PII packs · policy · freshness · hash-chained audit
  duckdb-memory/            bitemporal store, as-of queries, freshness in SQL
  neo4j-graph/              schema/Cypher, client, policy-governed traversal
  osi-adapter/              semantic model, fingerprint, join paths, check_answerable
  local-ai-bridge/          local OpenAI-compatible client with PII redaction
docs/                       architecture · limitations · unique-features · phase1-temporal-freshness · replit-bootstrap
tests/                      unit, API end-to-end, regression, property tests; tests/integration = live Neo4j
```
Everything installs as one distribution (`pip install -e .`); import names are `sovereign_<name>`.

## Development
`ruff check .` · `pytest -q` · CI runs both on Python 3.10–3.12, plus a live-Neo4j integration job
([.github/workflows/ci.yml](.github/workflows/ci.yml)). See [CONTRIBUTING.md](CONTRIBUTING.md) and
[CHANGELOG.md](CHANGELOG.md). Security issues: [SECURITY.md](SECURITY.md).

## License
Apache-2.0 — see [LICENSE](LICENSE). © 2026 Anandakrishnan Damodaran.
