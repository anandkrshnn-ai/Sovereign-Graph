# Sovereign Graph

[![CI](https://github.com/anandkrshnn-ai/Sovereign-Graph/actions/workflows/ci.yml/badge.svg)](https://github.com/anandkrshnn-ai/Sovereign-Graph/actions/workflows/ci.yml)

**Sovereign Graph is the governance and audit plane for AI agents that read enterprise data.**
Every read is checked against policy before it happens, every decision is written to a tamper-evident log, every fact
carries the time it was true and the time you learned it — and it all runs inside your VPC, with no data leaving the box.

```bash
# Development mode is opt-in. Without these two variables the server runs in production mode and
# refuses to start until OIDC is configured (see "Identity and tenancy" below).
pip install -e . && SOVEREIGN_ENV=dev SOVEREIGN_ALLOW_DEV_HEADERS=1 python main.py   # → http://localhost:8000/docs
```

⚠️ Read **[docs/limitations.md](docs/limitations.md)** before you rely on it: what this does *not* do yet, stated plainly.

| Reader | What it gives you |
|---|---|
| CISO / DPO | "Prove, after the fact, that no agent read Aadhaar or card data it wasn't cleared for — with a log that detects its own tampering." |
| Platform / data lead | "Drop-in policy and audit for every agent and every query, in one process, no SaaS, no egress." |
| Architect | "Bitemporal facts plus policy-governed traversal: 'what did we believe on 3 March about the state on 1 February' is a query, not a project." |

---

## What ships today

**Version.** **0.3.0** (see [CHANGELOG.md](CHANGELOG.md)): Stage 0–2 (identity and tenancy, observability and resilience,
deployment hardening) and the Week 1 work, on top of v0.2.0. The `v0.3.0` tag is created by the maintainer after the release
pull request merges.

A local-first data-governance and semantic-model toolkit with one working end-to-end path:

- **Identity and tenancy** (`packages/auth`) — in production every route except the four open ones needs a verified OIDC
  bearer token; subject, roles and tenant come only from its claims. Entity rows, audit entries, policy rules and published
  graph IRIs carry the tenant, and cross-tenant access returns `404`. Production refuses to start on unsafe configuration.
  This is logical isolation, not physical: tenants share one DuckDB file and one audit log
  ([limitations](docs/limitations.md)).
- **Observability, resilience, deployment** — Prometheus/OpenMetrics `/metrics`, OpenTelemetry tracing (no egress unless
  `OTEL_EXPORTER_OTLP_ENDPOINT` is set), PII-free JSON access logs, `/readyz`, request-size and rate limits, a hardened
  `Dockerfile` and a production compose overlay ([docs/deployment.md](docs/deployment.md)).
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
- **OKF enforcement runtime** — `packages/okf` loads an [Open Knowledge Format v0.2](https://github.com/GoogleCloudPlatform/open-knowledge-format)
  bundle and turns its *advisory* fields into decisions: `status: deprecated` → REJECT, a `not:` term in the query → REJECT,
  `stale_after` passed → ESCALATE, no `human:` verified entry (unverified, or verified only by a process or agent) → ESCALATE, an Attested Computation with no receipt → REFUSE. Every
  verdict lands in the hash chain. ([demo](demo/okf_refusals.py))
- **Local AI bridge** — OpenAI-compatible client that refuses non-local hosts and redacts PII before inference.

The longer-term direction is a sovereign semantic ontology; see [docs/unique-features.md](docs/unique-features.md) for
what is built (✅), partial (🟡) and roadmap (🗺).

## Numbers

Reproduce all of this with `make bench` (CPU only, ~10 s, no network). Full table and methodology: [bench/run.py](bench/run.py).
The PII precision/recall figures are deterministic and reproduce exactly on any machine; the latency and throughput
figures are wall-clock timings and vary widely with hardware and disk (see the note below the table).

PII detection on 2,360 labelled strings, all **synthetic and generated by `bench/run.py`**: 2,100 core strings (200 per
identifier type plus 700 adversarial near-misses) and 260 harder Aadhaar and UPI cases, against a naive regex baseline
with no structural or checksum validation. "Shipped" is the default, which reports and redacts every finding.

| Type | Naive precision | Shipped precision | Shipped recall |
|---|---|---|---|
| Aadhaar | 0.401 | **0.684** | 1.000 |
| PAN | 0.775 | **1.000** | 1.000 |
| GSTIN | 0.717 | **1.000** | 1.000 |
| IFSC | 1.000 | **1.000** | 1.000 |
| UPI | 0.686 | 0.674 | 1.000 |
| +91 mobile | 1.000 | **0.995** | 1.000 |
| Email | 1.000 | **1.000** | 1.000 |
| **All** | **0.702** | **0.864** | **1.000** |

636 false positives → 237 (63% fewer). On the original 2,100-string subset alone the shipped figures are unchanged from
0.3.0: Aadhaar 0.909, UPI 0.781, overall 0.948 precision, 1.000 recall, 482 → 77 false positives.

Timings are **machine-dependent** — treat them as an order of magnitude, not a spec. On the reference run committed in
[bench/results.md](bench/results.md), policy evaluation p50 was 0.07 ms (p99 4.7 ms) and 5,000 audit entries appended at
~200/s (fsync per entry) and verified in ~0.5 s. A faster Linux host measured p99 0.02 ms and ~7,000 appends/s on the
same code. `make bench` prints your own numbers; `make bench-update` overwrites the committed results.



Findings, not marketing (all on the synthetic corpus):
- **The default does not trade recall for precision.** Aadhaar-shaped numbers and `handle@word` strings are scored
  high or low confidence (Aadhaar: a UID/Aadhaar/KYC label nearby or 4-4-4 grouping; UPI: handle on a PSP allowlist), but
  low-confidence findings are still reported and redacted, because dropping them would let a real unlabelled Aadhaar or
  an unlisted-PSP VPA reach a reader. So default precision on Aadhaar and UPI is the checksum's ceiling, and it falls on
  the extended corpus (0.684, 0.674) because the added near-misses are harder.
- **Opt-in `min_confidence="high"` shows the trade-off in numbers.** On the 2,100 core strings it gives Aadhaar 1.000 and
  UPI 1.000 precision with recall 1.000. On the extended corpus it gives Aadhaar 1.000 / 0.769 and UPI 1.000 / 0.833
  (precision / recall): it misses 60 bare Aadhaar numbers and 40 UPI IDs with an unlisted handle, 100 identifiers in
  all, and cuts false positives from 237 to 1. Whether any deployment should run with it is a decision for the owner.

The corpus is synthetic and generated by `bench/run.py`. It measures the detectors against that generator's distribution,
not against real Indian enterprise data — read [docs/limitations.md](docs/limitations.md) before quoting any of it.

## Enforce an OKF bundle

```bash
python demo/okf_refusals.py
```

Loads the public `acme_retail` sample bundle (vendored under `demo/bundles/`, Apache-2.0) and shows each OKF field being
enforced rather than merely recorded — six decisions, one hash chain, no network:

```
1. metrics/gross-margin               [read]         ALLOW     okf.allow
2. metrics/gross-margin               [serve_value]  REJECT    okf.negative-definition
3. metrics/gross-margin-legacy        [serve_value]  REJECT    okf.deprecated
4. metrics/gross-margin   @2027-01-15 [serve_value]  ESCALATE  okf.stale
5. skills/run-on-bq                   [read]         ESCALATE  okf.unverified
6. computations/gross-margin-period   [serve_value]  REFUSE    okf.unattested
   audit chain: valid=True  entries=6
```

### Compile it, and see what a change breaks

The bundle in git is the source of truth; Turtle is a generated artefact. Compilation is deterministic, so CI can diff it.

```bash
python -m sovereign_okf.cli compile --bundle demo/bundles/acme_retail --out build/acme.ttl
# 9 concepts -> build/acme.ttl (174 lines, fingerprint 0276c0c7cb22)
```

The output is real Turtle — 163 triples for the sample bundle, parseable by any store, with the governance fields intact, so
trust and freshness are queryable in SPARQL rather than only in Python:

```sparql
PREFIX sg: <urn:sg:vocab:>
SELECT ?id ?trust WHERE { ?c sg:conceptId ?id ; sg:trustTier ?trust }
```

`GraphStoreClient.query()` / `RdfLibStore.query()` run such queries against a store's SPARQL 1.1 endpoint, and `make store-check` asserts the
governance fields, tenant graph isolation and re-sync behaviour that way — in-process by default, against live Fuseki in CI.

An ontology change is a breaking change for everything downstream, and a Git diff does not show that. Every ontology PR
should carry an impact report:

```bash
python -m sovereign_okf.cli impact --old demo/bundles/acme_retail --new path/to/edited --fail-on-breaking
```

```
## Ontology impact report

`0276c0c7cb22` → `0bc8259da2cf` · 4 concept(s) changed · **2 breaking** · 1 warning(s)

### 🛑 `metrics/gross-margin` — modified
Affects 3 dependent concept(s): `metrics/gross-margin-legacy`, `policies/margin-standard`, `policies/revenue-recognition`.
- `status`: `stable` → `deprecated` — deprecation removes the concept from current use

### 🛑 `tables/orders` — modified
Affects 3 dependent concept(s): `computations/revenue-ytd`, `metrics/refund-rate`, `policies/revenue-recognition`.
- `tags`: `['orders', 'revenue', 'sales']` → `['orders', 'sales']` — classification drives policy; removed: ['revenue']
```

`--fail-on-breaking` exits 1, so a CI job can gate the merge. PRs that touch
`demo/bundles/` or `bundles/` run [.github/workflows/ontology-pr.yml](.github/workflows/ontology-pr.yml),
which posts the report on the PR and fails the job on a breaking change unless the PR description has a
`## Migration note` section (the PR template includes one; editing the description re-runs the check).
[`.github/CODEOWNERS`](.github/CODEOWNERS) names the owners of each bundle domain. `--base origin/main` reads the previous version straight out of
git instead of needing a second checkout. Dependents are found through markdown links and `sources` entries, and the report
is deliberately conservative: an unknown dependent is reported as affected, never assumed safe.

Then validate and publish. The store is a projection of git, and `sync` is the only thing allowed to write to it:

```bash
python -m sovereign_okf.cli validate --bundle demo/bundles/acme_retail     # 9 concepts: conforms
python -m sovereign_okf.cli sync --bundle demo/bundles/acme_retail --path build/store.trig
# published  : True (published)                                <- first run
# published  : False (store already holds this fingerprint)    <- second run is a no-op
```

`sync` refuses to publish a bundle that fails the SHACL shapes, and compares the bundle fingerprint with what the store
already holds, so a pipeline re-run is a no-op rather than a churn of identical graphs. `--store fuseki --url
http://localhost:3030/ds/data` publishes over the SPARQL 1.1 Graph Store HTTP Protocol, which Fuseki, GraphDB, Stardog and
Blazegraph all speak. If the store requires a login (Fuseki in compose does; user `admin`, password
`sovereign-dev` by default), set `SOVEREIGN_STORE_USER` and `SOVEREIGN_STORE_PASSWORD` or pass `--user` / `--password`.

The path from here to the platform architecture — connectors, discovery, the steward PR, the Neo4j projection — is in
[docs/implementation-runbook.md](docs/implementation-runbook.md), stage by stage, with the acceptance test and the decision
to make before starting each one.

## Quick start — local
```bash
git clone https://github.com/anandkrshnn-ai/Sovereign-Graph.git && cd Sovereign-Graph
python -m venv .venv && source .venv/bin/activate     # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest -q                      # unit + API tests; store tests use an in-process Graph Store; live-Neo4j tests skip unless NEO4J_URI is reachable

# Development mode is opt-in. SOVEREIGN_ENV defaults to production, which refuses to start without OIDC.
SOVEREIGN_ENV=dev SOVEREIGN_ALLOW_DEV_HEADERS=1 python main.py     # http://localhost:8000/docs
# Windows PowerShell: $env:SOVEREIGN_ENV="dev"; $env:SOVEREIGN_ALLOW_DEV_HEADERS="1"; python main.py
```

Leave the server running and try the governed slice from a second terminal. Here identity comes from the
`X-Subject` / `X-Roles` headers, which the server honours **only** in this dev mode (use `curl.exe` in PowerShell):
```bash
curl -s -X POST localhost:8000/entities -H 'content-type: application/json' \
     -H 'X-Subject: alice' -H 'X-Roles: admin' \
     -d '{"entity_id":"cust:1","entity_type":"customer","attributes":{"note":"aadhaar 4918 3750 2640"}}'
curl -s localhost:8000/entities/cust:1 -H 'X-Subject: bob' -H 'X-Roles: analyst'   # note is redacted
curl -s localhost:8000/audit/verify                                                 # "valid": true
```

**Production in brief.** Identity then comes only from a verified OIDC bearer token, and the server refuses to start
unless the configuration is safe:
```bash
SOVEREIGN_ENV=production \
SOVEREIGN_OIDC_ISSUER=https://idp.example.com/realms/sovereign \
SOVEREIGN_OIDC_AUDIENCE=sovereign-api \
SOVEREIGN_AUDIT_LOG=/var/lib/sovereign/audit.jsonl \
uvicorn main:app --host 0.0.0.0 --port 8000 --workers 1
# callers send:  Authorization: Bearer <jwt>
```
The audit log must live outside the repository tree. All checks, the Docker overlay and probes:
[docs/deployment.md](docs/deployment.md). A local Keycloak for trying OIDC: `docker compose --profile oidc up -d`.

Optional live Neo4j: `docker compose up -d neo4j`, then
`NEO4J_URI=bolt://localhost:7687 NEO4J_PASSWORD=sovereign-dev pytest -m neo4j`.

## Quick start — Replit
Import the repo, press **Run** (installs with `pip install -e .`), add Secrets from `.env.example`. The Repl needs
`SOVEREIGN_ENV=dev` and `SOVEREIGN_ALLOW_DEV_HEADERS=1` as Secrets to start without an OIDC provider; that is a demo
posture, not a production one. Full steps: [docs/replit-bootstrap.md](docs/replit-bootstrap.md).

## API
| Method | Path | Purpose |
|---|---|---|
| GET | `/health` · `/healthz` | liveness (always open) |
| GET | `/readyz` | readiness: DuckDB, audit path, and `SOVEREIGN_STORE_URL` / `NEO4J_URI` when set; `503` names the failing components (always open) |
| GET | `/metrics` | Prometheus / OpenMetrics scrape with `trace_id` exemplars (open unless `SOVEREIGN_METRICS_TOKEN` is set) |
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

### Identity and tenancy
Every API route except `/health`, `/healthz`, `/readyz` and `/metrics` requires authentication, and in
`SOVEREIGN_ENV=production` the interactive docs (`/docs`, `/redoc`, `/openapi.json`) are not served at all. In `SOVEREIGN_ENV=production`
(the default) that means a verified OIDC bearer token: subject, roles and tenant are taken only from its claims, a token
without a tenant claim gets `401`, and anything sent in `X-Subject` / `X-Roles` is ignored. A request for another
tenant's entity returns `404`. In `SOVEREIGN_ENV=dev` without OIDC, `SOVEREIGN_API_KEY` (compared in constant time)
can guard requests, and `X-Subject` / `X-Roles` are honoured only when `SOVEREIGN_ALLOW_DEV_HEADERS=1` is also set.
A rejected read returns the same `404` as a missing entity, so callers can't probe for existence. What this does not
give you (shared DuckDB file and audit log across tenants, no encryption at rest) is in [limitations](docs/limitations.md).

## MCP server (read-only, stdio)
```bash
pip install -e ".[mcp]"
# dev only: SOVEREIGN_ENV=dev, SOVEREIGN_ALLOW_DEV_HEADERS=1, SOVEREIGN_MCP_SUBJECT=bob, SOVEREIGN_MCP_ROLES=analyst
# production: SOVEREIGN_OIDC_ISSUER=... and SOVEREIGN_MCP_TOKEN=<bearer jwt>
SOVEREIGN_MCP_BUNDLES='{"acme": "demo/bundles/acme_retail"}' python -m sovereign_api.mcp_server
```
Point an MCP host at that command (stdio). Tools: `check_answerable`, `okf_read_concept` (`ALLOW` / `ESCALATE` /
`REJECT` / `REFUSE`), `entity_as_of`, `audit_verify`. All are read-only and go through the same token verification,
tenant scoping, policy and audit as the HTTP API; see "MCP facade" in [docs/limitations.md](docs/limitations.md).

## Repository layout
```
main.py                     thin entry point (uvicorn main:app)
packages/
  api/                      sovereign_api: FastAPI app, governed entity slice, metrics/tracing/readiness/limits middleware
  auth/                     sovereign_auth: OIDC token verifier, JWKS cache, validated Settings, production startup gates
  guardrails/               PII packs · policy · freshness · hash-chained audit
  duckdb-memory/            bitemporal store, as-of queries, freshness in SQL
  neo4j-graph/              schema/Cypher, client, policy-governed traversal
  osi-adapter/              semantic model, fingerprint, join paths, check_answerable
  okf/                      sovereign_okf: OKF v0.2 loader + enforcement runtime
  local-ai-bridge/          local OpenAI-compatible client with PII redaction
deploy/                     Keycloak realm for the local OIDC profile
Dockerfile, docker-compose*.yml   hardened image, local stack, production overlay
demo/                       okf_refusals.py + vendored acme_retail bundle (Apache-2.0, Google)
bench/                      run.py: PII precision/recall vs baseline, policy latency, audit throughput
docs/                       architecture · deployment · limitations · progress · unique-features · phase1-temporal-freshness · replit-bootstrap
tests/                      unit, API end-to-end, regression, property tests; tests/integration = live Neo4j
```
Everything installs as one distribution (`pip install -e .`); import names are `sovereign_<name>`.

## Development
`make test` · `make lint` · `make bench` · `make demo` · `make pr-check` · `make store-check` (thin wrappers over `pytest -q`, `ruff check .`, `python bench/run.py`,
`python demo/okf_refusals.py`, and `./scripts/pr-check.sh`). `make pr-check` is the local form of
[.github/workflows/ontology-pr.yml](.github/workflows/ontology-pr.yml): it validates and impact-checks every OKF bundle
against `origin/main` (override with `BASE=<rev>`). `scripts/demo-ontology-pr.sh` builds two throwaway branches — one
non-breaking, one breaking — runs that gate locally, and prints the push / `gh pr create` commands; nothing is pushed.
CI runs lint, tests, the benchmark and the OKF demo on Python 3.10–3.12, plus a live-Neo4j
integration job
([.github/workflows/ci.yml](.github/workflows/ci.yml)). See [CONTRIBUTING.md](CONTRIBUTING.md) and
[CHANGELOG.md](CHANGELOG.md). Security issues: [SECURITY.md](SECURITY.md).

## License
Apache-2.0 — see [LICENSE](LICENSE). © 2026 Anandakrishnan Damodaran.
