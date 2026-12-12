# Implementation runbook

How to get from what is in this repository today to the architecture in the
platform design: sources → discovery → steward PR → CI → OKF bundle → Turtle →
triple store → Neo4j projection, with policy and audit crossing all of it.

This is a working document. Every stage states what exists, what to build, the
command that proves it works, and the decision that has to be made before you
start. Stages are ordered by dependency, not by excitement.

---

## Where the repository is now

| Layer | Status | Where |
|---|---|---|
| OKF bundle parsing | ✅ | `packages/okf/sovereign_okf/loader.py` |
| Field enforcement (ALLOW/ESCALATE/REJECT/REFUSE) | ✅ | `enforce.py` |
| Hash-chained audit of every decision | ✅ | `packages/guardrails/sovereign_guardrails/audit.py` |
| OKF → Turtle compilation | ✅ | `compile.py` |
| SHACL validation of the artefact | ✅ | `shapes.py` |
| Idempotent publish to a triple store | ✅ | `store.py` (`sync`) |
| Impact report for an ontology change | ✅ | `impact.py` |
| Bitemporal entity memory + governed entity API | ✅ | `packages/duckdb-memory`, `packages/api` |
| OIDC auth, startup settings & tenant isolation | ✅ | `packages/auth`, `packages/api`, `packages/duckdb-memory` |
| Observability, readiness, resilience & Docker | ✅ | `packages/api/sovereign_api/observability.py`, `resilience.py`, `Dockerfile`, `docker-compose.prod.yml` |
| Policy-governed traversal | ✅ reference, 🟡 Neo4j | `packages/neo4j-graph` |
| Source connectors | ❌ | — |
| Discovery (local AI) | 🟡 client only | `packages/local-ai-bridge` |
| Steward review UI | ❌ | — |
| Neo4j projection from the triple store | ❌ | — |

Two claims to protect: the bundle in git is authoritative, and every read is
decided and audited. Anything that writes outside `sync()` breaks the first;
anything that serves without `OKFGuard` breaks the second.

---

## Stage 0 — Baseline and guardrails ✅ done

**Why.** Make the repository safe to extend before touching authentication, tenancy, or telemetry.

**Done.**
- Confirmed baseline on `main` (`06df512`): `make test` → 197 passed, 3 skipped; `make lint` → clean; `make bench` → exact match on all deterministic PII precision/recall numbers in README (overall 0.948 P / 1.000 R, 482 → 77 FPs).
- Added `pytest-randomly>=3.15` and `pytest-cov>=5.0` to `[project.optional-dependencies].dev` and configured `[tool.coverage.run]` / `[tool.coverage.report]` across all seven `sovereign_*` packages.
- Proved zero order dependence with three consecutive `pytest -q -p randomly` runs (197 passed, 3 skipped each).
- Enforced a 91.8% coverage floor in `.github/workflows/ci.yml` (2 points below the 93.83% baseline) so coverage can only ratchet upward.
- Added a non-blocking `dependency-audit` (`pip-audit`) job to CI and recorded the baseline in [security-baseline.md](security-baseline.md) (0 known vulnerabilities).
- Started [progress.md](progress.md) as the cross-session handoff record.

---

## Stage 1 (v1.0) — Identity, tenancy, secrets ✅ done

**Why.** Make caller identity cryptographically verifiable, enforce tenant isolation structurally in one repository boundary, and refuse insecure production configurations at startup.

**Done.**
- Added `packages/auth` (`sovereign_auth`) with `TokenVerifier`, `JWKSClient` (TTL cache + unknown-`kid` rotation refresh), ordered dotted claim-path extraction (`SOVEREIGN_OIDC_ROLES_CLAIM=roles,groups,realm_access.roles`, `SOVEREIGN_OIDC_TENANT_CLAIM=tenant,org_id,tid`), and single `pydantic-settings` `Settings` validated at startup.
- Double-locked dev headers (`X-Subject` / `X-Roles` honoured only when `SOVEREIGN_ENV=dev` and `SOVEREIGN_ALLOW_DEV_HEADERS=1`), constant-time `hmac.compare_digest` for dev `SOVEREIGN_API_KEY`, and HTTP 401 `{"error": "unauthenticated"}` with zero detail leakage.
- Logged a startup warning whenever OIDC is enabled with `SOVEREIGN_OIDC_AUDIENCE` unset.
- Added `tenant_id` across DuckDB (`entity_versions`, composite-PK `entity_heads`, `TenantEntityRepository`), audit entries, policy `AccessRequest.tenant` / `PolicyRule.tenants`, and OKF published graph IRIs (`urn:sg:<tenant>:<bundle>`), returning `404` on cross-tenant access.
- Added route-enumeration guardrail (`find_unguarded_routes`), PII-free audit payload test (`tests/test_pii_free_telemetry.py`), Keycloak compose service (`--profile oidc` with `deploy/keycloak/sovereign-realm.json`), and `@pytest.mark.oidc` live integration test.

---

## Stage 2 (v1.0) — Observability, resilience, and deployment ✅ done

**Why.** Make every request observable without leaking PII or phoning home, expose honest readiness probes, protect the API from oversized payloads and bursts, and ship a hardened container deployment.

**Done.**
- Added `packages/api/sovereign_api/observability.py` with per-app Prometheus `CollectorRegistry` factory (`GET /metrics` in OpenMetrics format with `trace_id` exemplars), OpenTelemetry `TracerProvider` (zero exporters when `OTEL_EXPORTER_OTLP_ENDPOINT` is unset), route-template normalization (`/entities/{entity_id}`), and structured PII-free JSON access logs (`sovereign_api.access`).
- Added `packages/api/sovereign_api/resilience.py` with `GET /readyz` dependency checks (DuckDB, audit log, optional `SOVEREIGN_STORE_URL` / `NEO4J_URI`, returning `503` naming failing components), request body size limit (`413`), and token-bucket rate limiter (`429`).
- Added hardened multi-stage `Dockerfile`, `.dockerignore`, `docker-compose.prod.yml`, and `docs/deployment.md`.
- Verified correlated `trace_id` across trace/metric/log, PII-free spans and logs (`assert_no_pii_in_mapping`), single-label route cardinality, structural socket-level no-egress, and negative `/readyz` `503` in `tests/test_stage2_observability.py`.

---

## Stage 1 — Make the existing suite honest ✅ done

**Was.** `pytest tests/` died in directory order while each file passed alone. The
symptom pointed at `tests/test_api_entities.py::test_pii_packs_env_toggle`, but the
failure moved between runs and pytest itself crashed formatting the traceback
(`MemoryError` while parsing source for the longrepr).

**Cause.** Not a logic bug: a **thread leak**. Every `TestClient` left a portal
thread running, and `create_app` never closed its DuckDB connection — there was no
lifespan hook. ~18 app instances exhausted the process thread budget, and the next
thread start raised `RuntimeError: can't start new thread` in whichever test
happened to run next.

**Fix.**
- `create_app` now has a lifespan hook that closes the store on shutdown.
- The fixtures use `with TestClient(...) as client:` so the portal is released.
- `test_many_app_instances_do_not_leak_threads` asserts the thread count does not
  grow across 30 app lifecycles, so this cannot come back silently.

**Result.** `pytest -q` → 182 passed, 3 skipped (was a crash). Later patches added more tests; the suite is now 191 passed, 3 skipped.

**Still worth doing.** Done in Stage 0: `pytest-randomly` is now in `[dev]` and active on every test run.

---

## Stage 2 — Publish the artefact, not just generate it (🟡 plumbing done, decision open)

**Why.** `compile` proves the bundle can become RDF; `sync` proves the store is a
projection of git and nothing else. That pair is the whole authority model.

**Done.**
- `docker-compose.yml` carries both stores behind profiles, so neither is chosen
  by accident: `docker compose --profile store-fuseki up -d` (Graph Store at
  `http://localhost:3030/ds/data`) or `--profile store-oxigraph up -d`
  (`http://localhost:7878/store`). Fuseki writes need the admin login; the
  default compose password is `sovereign-dev` (override with `FUSEKI_PASSWORD`).
- `tests/integration/test_store_graph_store.py` (marked `store`) exercises the
  real HTTP path — PUT, GET, DELETE, `?graph=`, 404. With `SOVEREIGN_STORE_URL`
  set it runs against that store; with it unset it starts a minimal in-process
  Graph Store so the path is tested on a laptop with no Docker. Set
  `SOVEREIGN_STORE_USER` / `SOVEREIGN_STORE_PASSWORD` when the store requires
  basic auth (the in-process server does not). `SOVEREIGN_REQUIRE_STORE=1`
  turns an unreachable store into a failure rather than a skip.
- CI job `store-integration` runs those tests against Fuseki as `admin` with the
  container password. Flip the service image to `ghcr.io/oxigraph/oxigraph` and
  the URL to `/store` to verify the other one; the client is the same either
  way. Only Fuseki is in CI today.
- **SPARQL assertions** (same file, same `store` marker): `TripleStore.query(sparql)` —
  implemented by `GraphStoreClient` (SPARQL 1.1 Protocol, POST,
  `application/sparql-results+json`, SELECT only, same basic auth) and `RdfLibStore`
  — queries the *published named graph*. Rows are `{variable: value}`; unbound
  variables are omitted. The endpoint is `GraphStoreClient.query_url`:
  `SOVEREIGN_STORE_QUERY_URL` / `query_url=` if given, else derived from
  `SOVEREIGN_STORE_URL` (`…/ds/data` → `…/ds/query`, Oxigraph `…/store` →
  `…/query`). CI sets it to `http://localhost:3030/ds/query`; the in-process store
  answers at `/query` through `rdflib.Dataset.query`, so the identical assertions run
  on a laptop and against Fuseki. They prove, by query rather than by fingerprint:
  - status, trust tier, `generatedAt` and `staleAfter` of **all 9 concepts** match the
    loaded bundle (dates compared as instants, since stores may rewrite `+00:00` to `Z`);
  - trust tiers group to `human-reviewed: 8, unverified: 1`; the only `deprecated`
    concept is `metrics/gross-margin-legacy`; a typed `xsd:dateTime` `FILTER` is
    evaluated by the store;
  - tags, `verifiedBy`, the blank-node `negativeDefinition` (term + why + instead),
    `relatesTo` links, and the bundle node's fingerprint and concept count;
  - **tenant isolation**: two tenants publish the same bundle name to
    `urn:sg:<tenant>:acme_retail`; the same concept IRI has status `stable` in A and
    `draft` in B, a concept only B published is absent from A's graph, enumerating
    graphs by bundle node yields exactly those two with their own concept counts, and
    deleting B leaves A intact;
  - **no stale triples** after a re-sync: a removed concept disappears, a changed
    status replaces (not accompanies) the old value, and the graph's triple count
    equals the new bundle's compiled triple count;
  - `RdfLibStore.query()` and `GraphStoreClient.query()` return identical rows for the
    same query (including an `OPTIONAL` whose variable is unbound → key omitted).

  Every assertion names its graph with `GRAPH <iri>`. An unscoped `GRAPH ?g { … }` query
  counts every bundle ever published to the store, so on a shared live Fuseki it
  returns a multiple of the concept count; the tests also delete the graphs they publish.
- `sync --store fuseki --url …` reads the same `SOVEREIGN_STORE_USER` /
  `SOVEREIGN_STORE_PASSWORD` env vars (or `--user` / `--password`). The
  password is not printed.

**Left.**
- Choose the authority (see Decision). The plumbing is vendor-neutral until you do.
- Run the SPARQL assertions against Oxigraph in CI (they are written store-agnostic;
  only Fuseki is wired up). The Fuseki job is the first live run of these queries —
  see `docs/limitations.md` for exactly what is unproven.
- Fix UPI precision: the detector has no PSP allowlist, so `team@internal` is a
  VPA and precision sits at 0.781. A handle set plus "no dotted domain" lifts it.

**Acceptance.** Two CI runs publish once and no-op the second time (the
fingerprint gate). A SPARQL query returns the trust tier of every concept (asserted by
`test_every_concept_exposes_its_governance_fields` and `test_trust_tiers_and_lifecycle_are_countable`). A
broken bundle fails `validate` with a readable SHACL message and never reaches
the store.

**Decision.** Which triple store is the authority — Fuseki (Jena, mature,
Java) or Oxigraph (Rust, one binary, fast, smaller ecosystem). The same tests
can be pointed at either store, but only Fuseki is in CI today, so treat
Oxigraph as compose-ready rather than already verified. Fuseki has the
documentation and the tooling, Oxigraph has the deployment simplicity. Pick
before Stage 6, because the Neo4j projection reads from it.

---

## Stage 3 — The PR that reviews itself (🟡 workflow done, policy left)

**Why.** This is the feature no competitor ships, and it is mostly already built:
`impact` computes it, CI only has to post it.

**Done.** `.github/workflows/ontology-pr.yml` — on a PR that touches an OKF bundle
it discovers every bundle under `demo/bundles/` and `bundles/` (including ones
removed in the PR), validates each proposed bundle, runs
`impact --base <base sha> --fail-on-breaking`, comments the report on the PR,
uploads it as an artefact and fails the job on a breaking change. A brand-new
bundle is compared against an empty baseline (additions are informational). Fork
PRs skip the comment (read-only token) and still get the artefact.

You can run the same gate before pushing: `make pr-check` or
`./scripts/pr-check.sh` (validate + impact every bundle under `demo/bundles/`
and `bundles/`, including deletions, vs `$(BASE)`, default `origin/main`). To
see both outcomes end to end, `scripts/demo-ontology-pr.sh` builds two throwaway
branches — one non-breaking that should pass, one deliberately breaking that
should fail — runs the gate locally on each, and prints the `git push` /
`gh pr create` commands. Nothing is pushed by the script. Existing demo
branches are left alone unless you pass `--force`.

**Left.**
- `CODEOWNERS` per domain: `bundles/marketing/** @marketing-steward`,
  `bundles/finance/** @finance-steward`. The spec's own idea — a marketing person
  owns the marketing slice — becomes a one-line policy.
- A preview environment: `sync` the PR branch to a `pr-<number>` graph so a steward
  can query the proposed ontology before merging.

**Acceptance.** A PR that deprecates a metric gets a comment naming the three
concepts that depend on it and the workflow fails; a PR that adds a concept
passes with an informational report.

**Decision.** Do breaking changes need a migration note in the PR body? (I would
say yes — `--fail-on-breaking` plus a required checkbox is the cheapest governance
that actually works.)

---

## Stage 4 — One real connector (2 weeks)

**Why.** Everything above operates on a bundle a human wrote. The architecture
needs a bundle the system *derived* from a source, or it is a very well-governed
empty room.

**Build.**
- `packages/connectors/` with a `Connector` protocol: `profile()` returns tables,
  columns, types, null rates, cardinality, candidate keys.
- One implementation: **JDBC via `jaydebeapi`** or, simpler, `sqlalchemy` +
  `sqlalchemy.inspect`. That single connector covers Postgres, MySQL, SQL Server
  and Oracle — 80% of enterprise RDBMS for 20% of the work.
- `profile → draft OKF bundle`: one concept per table, `type: Table`,
  `status: draft`, `generated.by: process:profiler`, and **no `verified`** — so
  the guard escalates every one of them until a steward signs off. That is the
  whole point of the trust tier and it falls out for free.
- Do **not** invent metrics from a profiler. Metrics are opinions; only a human
  certifies an opinion.

**Acceptance.** Point it at a scratch Postgres, get a draft bundle, run
`validate` (conforms), run `sync` (publishes), then ask `OKFGuard` for a concept
and get ESCALATE `okf.unverified`. A steward adds `verified:`, re-syncs, and the
same question returns ALLOW.

**Decision.** Does a profile run on a schedule (drift detection) or on demand?
Scheduled is the product; on-demand is the demo.

---

## Stage 5 — Discovery with provenance (3–4 weeks)

> **Architecture Decision Record:** [ADR-0001: Hybrid Pipeline Architecture for Stage 5 Ontology Discovery](adr/0001-stage5-hybrid-ontology-discovery.md) locks in the checkpointed hybrid pipeline (deterministic structure first -> PII-redacted local extraction with span provenance -> embedding clustering + synonym/hyponym adjudication -> local acyclic hierarchy induction -> conservative domain/range hints only -> capped symbolic CI repair loop -> steward review by exception).

**Why.** Unstructured data is where the value is and where the trust problem is.
Everything here must land in a review queue, never in `main`.

**Build.**
- Extraction produces **candidate triples**, each carrying: source document,
  character span, extractor model + version, confidence, timestamp.
- Candidates are written as `status: draft`, `generated.by: <model>/<version>`,
  with `sources[]` pointing at the document — which the OKF spec already
  specifies. Do not invent a side-channel schema.
- A steward UI (a form over the file, or the PR itself) promotes a candidate by
  adding `verified:` and flipping `status`.
- Redaction before inference: `local-ai-bridge` already refuses non-local hosts
  and redacts PII; keep that boundary and test it (`tests/test_no_egress.py`).

**Acceptance.** Ten PDFs in, N candidates out, every one traceable to a page and
a span, none servable until verified, and zero network egress in default mode.

**Decision.** Which extractor: a local LLM (quality, cost, latency) or
deterministic parsing plus rules (worse recall, auditable)? Start deterministic
for structure (tables, headers, IDs) and use the LLM only for prose.

---

## Stage 6 — Neo4j as a projection (2 weeks)

**Why.** Users want to *see* the graph; traversal wants an LPG. Neither should
touch the authority.

**Build.**
- Neo4j is written **from the triple store**, never from the bundle:
  SPARQL `CONSTRUCT` → RDF → `neosemantics` (`n10s.rdf.import`) → LPG.
- Rebuild is a full replace keyed on the bundle fingerprint, so a Neo4j outage
  costs a rebuild, not a reconciliation.
- Policy on every traversal step: `packages/neo4j-graph/traversal.py` already
  defines the semantics; wire the Cypher path to the same `OKFGuard`.
- Visualisation filters **in the API**, per node and per edge, using the same
  policy engine. A graph explorer that shows a node the user may not see is a
  data leak with a nice UI.

**Acceptance.** Drop the Neo4j volume, re-run the projection, and the graph
returns identical to the previous fingerprint. A REJECT node is absent from the
API response and its existence is not leaked (this means fixing
`rejected_count`).

**Decision.** Do you need reasoning (OWL) or only traversal? If only traversal,
skip the reasoner and save a month; add RDFS closure later if a customer asks.

---

## Stage 7 — Enterprise surface (4 weeks, parallelisable)

- OIDC (Keycloak in compose, "bring your own IdP" in production); roles from
  claims; SCIM later.
- Tenant isolation: `tenant_id` on every row, graph name and audit entry, with a
  cross-tenant test that must fail to leak.
- Postgres audit backend with the same chain semantics; JSONL stays the dev
  default.
- Helm chart, air-gapped values, SBOM, signed images, OTel traces, `/metrics`.
- MCP server over the governed tools — the distribution channel for agents.

**Acceptance.** Deploy to a 3-node cluster, kill a pod mid-write, chain still
verifies; a cross-tenant read is denied and audited; an agent over MCP gets a
REJECT it handles correctly.

---

## The sequence, honestly

```
Stage 1  ── 3 days   unblocks everything
Stage 2  ── 1 week   authority model is real
Stage 3  ── 1 week   the feature that sells
Stage 4  ── 2 weeks  first real input
Stage 5  ── 4 weeks  the hard one
Stage 6  ── 2 weeks  visualisation
Stage 7  ── 4 weeks  the enterprise gate
```

Eleven to twelve weeks for one strong engineer to reach Stage 4, which is the
first point where a design partner can use it on their own data. Stages 5–7 are
where the calendar stops being predictable, because discovery quality and
enterprise security review are both open-ended.

**Cut line.** If time runs short, cut Stage 5 before Stage 2 or 3. A governed
ontology of tables a steward wrote by hand is a product; an AI that guesses
classes nobody publishes is a demo.

---

## Anti-patterns this runbook is designed to avoid

1. **Two sources of truth.** If anything writes to the store except `sync()`, the
   fingerprint stops meaning anything. Make `sync()` the only writer and put a
   test on it.
2. **Serving around the guard.** A dashboard that reads the triple store directly
   and shows everything is the most common way a governance product becomes
   decorative. Every read path goes through `OKFGuard`.
3. **Certifying by extraction.** A model that writes `verified:` has defeated the
   trust tier. Only `human:` actors may verify; assert it in a test.
4. **"All databases".** One connector done properly, with a profile schema and a
   draft-bundle contract, beats eight half-connectors. The SDK is the promise;
   the connector is the proof.
5. **Rebuilding Neo4j from the bundle.** It will drift from the store within a
   month. One direction only: bundle → Turtle → store → Neo4j.
