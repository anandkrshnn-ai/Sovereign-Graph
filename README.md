# Sovereign Graph

**A local-first, sovereign semantic ontology** that combines

- **NVIDIA Auto Ontology strengths** — ontology discovery, certified metrics, join validation, `check_answerable`,
  Apache Ossie interchange, MCP access — with
- **Agentic knowledge-graph strengths** — provenance, abstention, multi-hop reasoning, steward certification —

and adds what neither ships: **bitemporal versioning, policy-governed traversal, freshness decay, a hash-chained audit log,
PII guardrails, idempotent GitOps fingerprinting, and a privacy-preserving local AI bridge** (plus a roadmap for hardware
attestation, drift detection and counterfactual paths).

➡ [Unique features & comparison matrix](docs/unique-features.md) · [Guardrails](packages/guardrails/README.md) ·
[Architecture](docs/architecture.md) · [Phase 1: temporal & freshness](docs/phase1-temporal-freshness.md) ·
[Replit bootstrap](docs/replit-bootstrap.md)

> **Status: v0.1 (initial scaffold).** Guardrails, bitemporal DuckDB memory, OSI-style adapter and the local AI bridge are
> implemented and tested. Neo4j integration is a thin client + reference traversal (not yet tested against a live server).
> Features marked 🗺 in the docs are roadmap.

## Repository layout
```
main.py                     FastAPI entry (guardrail + audit endpoints)
packages/
  guardrails/               PII · policy (ALLOW/ESCALATE/REJECT) · freshness · hash-chained audit
  duckdb-memory/            bitemporal store, as-of queries, freshness in SQL
  neo4j-graph/              schema/Cypher, client, policy-governed traversal
  osi-adapter/              semantic model, fingerprint, join validation, check_answerable
  local-ai-bridge/          local OpenAI-compatible client with PII redaction
docs/                       unique-features · phase1-temporal-freshness · replit-bootstrap · architecture
tests/                      pytest suite (guardrails, API, packages)
```
Package directories are hyphenated; Python import names are `sovereign_<name>` (e.g. `sovereign_guardrails`).

## Quick start — local
```bash
git clone https://github.com/anandkrshnn-ai/Sovereign-Graph.git && cd Sovereign-Graph
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env            # optional; set SOVEREIGN_API_KEY etc.
pytest -q                       # run the tests
python main.py                  # http://localhost:8000  (interactive docs at /docs)
```

## Quick start — Replit
1. **Create App → Import from GitHub** → `anandkrshnn-ai/Sovereign-Graph`.
2. `pip install -r requirements-replit.txt`, add Secrets from `.env.example`, press **Run**.

Full steps: [docs/replit-bootstrap.md](docs/replit-bootstrap.md).

## API
| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | liveness (always open) |
| POST | `/guardrails/pii/scan` | detect SSN / email / phone / credit card (Luhn) — masked previews only |
| POST | `/guardrails/pii/redact` | redact PII from text |
| POST | `/guardrails/policy/evaluate` | ALLOW / ESCALATE / REJECT for roles × action × resource tags × PII × freshness |
| GET | `/guardrails/policy/rules` | active policy rules |
| POST | `/guardrails/freshness/check` | max-age + exponential-decay check |
| POST | `/audit/log` | append to the hash-chained audit log |
| GET | `/audit/entries` | read recent entries |
| GET | `/audit/verify` | verify the chain (detects tampering) |

If `SOVEREIGN_API_KEY` is set, send `X-API-Key: <key>` on everything except `/health`.

```bash
curl -s -X POST localhost:8000/guardrails/policy/evaluate -H 'content-type: application/json' -d '{
  "subject":"alice","roles":["analyst"],"resource":"ledger","resource_tags":["finance.sensitive"]}'
# → {"decision":{"decision":"ESCALATE", ...}, "audit_hash":"…"}
```

## Using the packages
```python
from sovereign_guardrails import AccessRequest, GuardrailEngine, AuditLog
engine = GuardrailEngine(audit=AuditLog("data/audit.jsonl"))
res = engine.evaluate(AccessRequest(roles=["analyst"], resource="ledger", resource_tags=["finance.sensitive"]),
                      content="card 4111 1111 1111 1111")
print(res.decision.decision)   # REJECT (high-risk PII for a non-privileged role)
```
More examples in [packages/guardrails/README.md](packages/guardrails/README.md).

## Development
`ruff check .` · `pytest -q` · CI runs both on Python 3.10–3.12 ([.github/workflows/ci.yml](.github/workflows/ci.yml)).

## Security notes
PII detection is pattern-based, not a compliance guarantee. The audit chain is tamper-*evident*; anchor `head_hash`
externally to detect truncation. Set `SOVEREIGN_API_KEY` for anything network-reachable.

## License
Apache-2.0 — see [LICENSE](LICENSE). © 2026 Anandakrishnan Damodaran.
