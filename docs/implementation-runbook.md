# Implementation runbook

How to get from what is in this repository today to the architecture in the
platform design: sources → discovery → steward PR → CI → OKF bundle → Turtle →
triple store → Neo4j projection, with policy and audit crossing all of it.

This is a working document. Every stage states what exists, what to build, the
command that proves it works, and the decision that has to be made before you
start. Stages are ordered by dependency, not by excitement.

**One numbering.** The stage numbers below are the only ones used in this repository, in PR titles, and in the
issues. "Week" (W1–W6) is the six-week plan tracked in GitHub issues #5–#17. An earlier revision of this runbook
carried a second, older Stage 1–7 sequence; it is retired. Where a reader may still hold the old numbers:
the thread-leak fix that used to be "Stage 1" is the *Pre-Stage 0 fix*; the old Stage 2 (publish) and Stage 3 (PR
gate) are now Stage 3; the old Stage 4 (connector) is Stage 4; Stages 5 (discovery), 6 (Neo4j) and 7 (enterprise)
keep their numbers, minus the parts that already shipped in Stages 1–2.

---

## Stages at a glance

| Stage | What | Status | Where it is tracked | Plan weeks |
|---|---|---|---|---|
| 0 | Baseline and guardrails | ✅ done | PR #1 | |
| 1 | Identity, tenancy, secrets | ✅ done | PR #2 | |
| 2 | Observability, resilience, deployment | ✅ done | PR #3 | |
| 3 | Publish and review the ontology | 🟡 built; Oxigraph-in-CI proof and the 0.3.0 release remain | #5, #6, #7 | W1 |
| 4 | First governed pipeline for a design partner (connector → draft bundle → steward → MCP → evidence → demo) | ❌ not started | #8 – #17 | W2 – W6 |
| 5 | Discovery with provenance | ⏸ gated behind Gate B (issue #17); design record is PR #4 | PR #4 | not scheduled |
| 6 | Neo4j as a projection | ❌ unscheduled | — | not scheduled |
| 7 | Enterprise surface, what is left | ❌ unscheduled | — | not scheduled |

---

## Where the repository is now

| Layer | Status | Where |
|---|---|---|
| OKF bundle parsing | ✅ | `packages/okf/sovereign_okf/loader.py` |
| Field enforcement (ALLOW/ESCALATE/REJECT/REFUSE) | ✅ | `enforce.py` |
| Only a `human:` verified entry clears a concept (unverified and machine-confirmed both ESCALATE) | ✅ | `enforce.py` rule R4 |
| Hash-chained audit of every decision | ✅ | `packages/guardrails/sovereign_guardrails/audit.py` |
| OKF → Turtle compilation | ✅ | `compile.py` |
| SHACL validation of the artefact | ✅ | `shapes.py` |
| Idempotent publish to a triple store | ✅ | `store.py` (`sync`) |
| Impact report for an ontology change | ✅ | `impact.py` |
| Ontology PR gate: impact report, migration note, CODEOWNERS | ✅ built, 🟡 repository settings and a live run still to do | `.github/workflows/ontology-pr.yml`, `scripts/check_migration_note.py`, `.github/CODEOWNERS` |
| Bitemporal entity memory + governed entity API | ✅ | `packages/duckdb-memory`, `packages/api` |
| OIDC auth, startup settings & tenant isolation | ✅ | `packages/auth`, `packages/api`, `packages/duckdb-memory` |
| Observability, readiness, resilience & Docker | ✅ | `packages/api/sovereign_api/observability.py`, `resilience.py`, `Dockerfile`, `docker-compose.prod.yml` |
| Policy-governed traversal | ✅ reference, 🟡 Neo4j | `packages/neo4j-graph` |
| Source connectors | ❌ | — (issue #8) |
| Steward verify/promote flow | ❌ | — (issue #10) |
| MCP facade | ❌ | — (issue #12) |
| Signed evidence pack, audit head anchoring | ❌ | — (issue #13) |
| SPARQL behind `OKFGuard` | ❌ | — (issue #14; see `docs/limitations.md`) |
| Discovery (local AI) | 🟡 client only | `packages/local-ai-bridge` |
| Neo4j projection from the triple store | ❌ | — |

Two claims to protect: the bundle in git is authoritative, and every read is
decided and audited. Anything that writes outside `sync()` breaks the first;
anything that serves without `OKFGuard` breaks the second.

---
## Stage 0 — Baseline and guardrails ✅ done (PR #1)

**Why.** Make the repository safe to extend before touching authentication, tenancy, or telemetry.

**Done.**
- Confirmed baseline on `main` (`06df512`): `make test` → 197 passed, 3 skipped; `make lint` → clean; `make bench` → exact match on all deterministic PII precision/recall numbers in README (overall 0.948 P / 1.000 R, 482 → 77 FPs).
- Added `pytest-randomly>=3.15` and `pytest-cov>=5.0` to `[project.optional-dependencies].dev` and configured `[tool.coverage.run]` / `[tool.coverage.report]` across all seven `sovereign_*` packages.
- Proved zero order dependence with three consecutive `pytest -q -p randomly` runs (197 passed, 3 skipped each).
- Enforced a 91.8% coverage floor in `.github/workflows/ci.yml` (2 points below the 93.83% baseline) so coverage can only ratchet upward.
- Added a non-blocking `dependency-audit` (`pip-audit`) job to CI and recorded the baseline in [security-baseline.md](security-baseline.md) (0 known vulnerabilities).
- Started [progress.md](progress.md) as the cross-session handoff record.

---

## Stage 1 — Identity, tenancy, secrets ✅ done (PR #2)

**Why.** Make caller identity cryptographically verifiable, enforce tenant isolation structurally in one repository boundary, and refuse insecure production configurations at startup.

**Done.**
- Added `packages/auth` (`sovereign_auth`) with `TokenVerifier`, `JWKSClient` (TTL cache + unknown-`kid` rotation refresh), ordered dotted claim-path extraction (`SOVEREIGN_OIDC_ROLES_CLAIM=roles,groups,realm_access.roles`, `SOVEREIGN_OIDC_TENANT_CLAIM=tenant,org_id,tid`), and single `pydantic-settings` `Settings` validated at startup.
- Double-locked dev headers (`X-Subject` / `X-Roles` honoured only when `SOVEREIGN_ENV=dev` and `SOVEREIGN_ALLOW_DEV_HEADERS=1`), constant-time `hmac.compare_digest` for dev `SOVEREIGN_API_KEY`, and HTTP 401 `{"error": "unauthenticated"}` with zero detail leakage.
- Logged a startup warning whenever OIDC is enabled with `SOVEREIGN_OIDC_AUDIENCE` unset.
- Added `tenant_id` across DuckDB (`entity_versions`, composite-PK `entity_heads`, `TenantEntityRepository`), audit entries, policy `AccessRequest.tenant` / `PolicyRule.tenants`, and OKF published graph IRIs (`urn:sg:<tenant>:<bundle>`), returning `404` on cross-tenant access.
- Added route-enumeration guardrail (`find_unguarded_routes`), PII-free audit payload test (`tests/test_pii_free_telemetry.py`), Keycloak compose service (`--profile oidc` with `deploy/keycloak/sovereign-realm.json`), and `@pytest.mark.oidc` live integration test.

---

## Stage 2 — Observability, resilience, and deployment ✅ done (PR #3)

**Why.** Make every request observable without leaking PII or phoning home, expose honest readiness probes, protect the API from oversized payloads and bursts, and ship a hardened container deployment.

**Done.**
- Added `packages/api/sovereign_api/observability.py` with per-app Prometheus `CollectorRegistry` factory (`GET /metrics` in OpenMetrics format with `trace_id` exemplars), OpenTelemetry `TracerProvider` (zero exporters when `OTEL_EXPORTER_OTLP_ENDPOINT` is unset), route-template normalization (`/entities/{entity_id}`), and structured PII-free JSON access logs (`sovereign_api.access`).
- Added `packages/api/sovereign_api/resilience.py` with `GET /readyz` dependency checks (DuckDB, audit log, optional `SOVEREIGN_STORE_URL` / `NEO4J_URI`, returning `503` naming failing components), request body size limit (`413`), and token-bucket rate limiter (`429`).
- Added hardened multi-stage `Dockerfile`, `.dockerignore`, `docker-compose.prod.yml`, and `docs/deployment.md`.
- Verified correlated `trace_id` across trace/metric/log, PII-free spans and logs (`assert_no_pii_in_mapping`), single-label route cardinality, structural socket-level no-egress, and negative `/readyz` `503` in `tests/test_stage2_observability.py`.

---

## Pre-Stage 0 fix — make the existing suite honest ✅ done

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

## Stage 3 — Publish and review the ontology (🟡 built; Oxigraph proof and release remain)

**Why.** `compile` proves the bundle can become RDF; `sync` proves the store is a projection of git and nothing
else; the PR gate puts the consequence of a change in front of a reviewer. Together they are the authority model.
Week 1 (issues #5, #6, #7) finishes it: docs that tell the truth, the policy half of the gate, and CI proof that the
live OIDC path and Oxigraph work before 0.3.0 is cut.
### 3a. Publish the artefact, not just generate it (🟡 plumbing done, decision open)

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
- Oxigraph SPARQL assertions in CI (issue #7): the matrix cell ran green on PR #18 (run 52058391067) with the
  image now pinned by digest. `docs/limitations.md` still lists Oxigraph as unproven until the release commit
  after merge applies its edit (see the release draft); it wins until then.
- UPI precision (0.781: no PSP allowlist, so `team@internal` is a VPA) is tracked as issue #16 in Stage 4, not here.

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

### 3b. The PR that reviews itself (✅ workflow and policy built; repository settings still to enable)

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

**Policy half (Week 1, issue #6).**
- `.github/CODEOWNERS` names an owner for `demo/bundles/**` and `bundles/**`, with commented per-domain
  lines (`/bundles/finance/** @your-org/finance-stewards`, …) to uncomment when stewards exist. The gate files
  (workflow, PR template, `scripts/check_migration_note.py`, `scripts/pr-check.sh`, CODEOWNERS itself) have the
  same owner, so loosening the gate needs the same review as changing the ontology.
- `.github/pull_request_template.md` has a `## Migration note` section. When the impact report says
  `**N breaking**`, `scripts/check_migration_note.py` requires that section in the PR description with at least 20
  characters of real text (HTML comments don't count, so the untouched template fails). A non-breaking change
  passes with the report as information. The workflow re-runs when the description is edited, so adding the note
  turns the check green without a new push. The description reaches the script through an environment variable,
  never through shell interpolation.
- `make pr-check` / `./scripts/pr-check.sh` applies the same rule locally. Locally there is no PR, so supply the
  description with `PR_BODY_FILE=body.md`; with none, a breaking change fails.
  `scripts/demo-ontology-pr.sh` shows all three outcomes.

**Left.**
- Enable, in the GitHub repository settings, a branch-protection rule on `main` that requires the eight checks listed in
  `docs/limitations.md` (`Ontology PR`, `test (3.10)`, `test (3.11)`, `test (3.12)`, `neo4j-integration`,
  `oidc-integration`, `store-integration (fuseki)`, `store-integration (oxigraph)`; not `dependency-audit`). Files in
  the repository cannot turn this on, and `main` is unprotected as of 2026-12-27. Code Owner review is deliberately not
  required while there is a single owner (GitHub bars self-approval), so CODEOWNERS is advisory until a second
  maintainer exists.
- A preview environment: `sync` the PR branch to a `pr-<number>` graph so a steward can query the proposed
  ontology before merging. Not scheduled.
- Prove the workflow on GitHub: run it on a real breaking PR and a real non-breaking one. Locally, the gate logic
  is covered by `tests/test_migration_note.py` (including real impact reports) and the scripts; the YAML itself has
  only been parsed and structurally tested.

**Acceptance.** A PR that deprecates a metric gets a comment naming the concepts that depend on it, and the check
fails until the description has a migration note; a PR that adds a concept passes with an informational report.

**Decision (resolved).** Breaking changes need a migration note in the PR body. `--fail-on-breaking` plus a required
section is the cheapest governance that works. The gate checks that a note exists; the code owners judge it.

---
## Stage 4 — First governed pipeline for a design partner (plan weeks 2–6, ❌ not started)

**Why.** Everything above operates on a bundle a human wrote. The architecture needs a bundle the system *derived*
from a source, a human who can promote it, an agent-facing surface that cannot go around the guard, and evidence a
CISO can verify, end to end on a design partner's own data. Done when (issue #17): an external engineer, given only
the README, points Sovereign-Graph at their own Postgres and within one working day gets a draft bundle, an
ESCALATE, a steward promotion to ALLOW, an agent REJECT over MCP, and a verifiable evidence pack, with zero egress.

Each step is one GitHub issue; its "Done when" lives there.

| Step | Plan week | Issue | What |
|---|---|---|---|
| 4.1 | W2 | #8 | `Connector` protocol and a SQLAlchemy profiler, Postgres first, metadata only; deterministic profile output; connection strings from the environment only |
| 4.2 | W2 | #9 | Profile → draft OKF bundle: one concept per table, `status: draft`, `generated.by: process:profiler`, **no `verified`**, no metrics, so the guard ESCALATEs (`okf.unverified`) until a steward signs. Gate A applies |
| 4.3 | W3 | #10 | Steward verify/promote flow: human-only, audited, impact-checked. The guard half is already built (a concept with no `human:` verified entry escalates as `okf.unverified` or `okf.machine-confirmed`), so what remains is the promotion flow itself |
| 4.4 | W3 | #11 | Re-profile drift diff: schema change → impact-style report, affected verified concepts marked stale. On-demand first; scheduled vs on-demand is a decision for the project owner |
| 4.5 | W4 | #12 | Read-only MCP facade over the governed tools, with no path around `OKFGuard` |
| 4.6 | W5 | #13 | Signed evidence pack and audit-head anchoring with offline verification. Approval gate: the signing-key handling design |
| 4.7 | W5 | #14 | SPARQL endpoint must not bypass `OKFGuard`; tenant graph enforcement |
| 4.8 | W5 | #15 | Encryption at rest: a decision record first, then the smallest implementation. Approval gate: the decision record |
| 4.9 | W5 | #16 | PII: UPI PSP allowlist and Aadhaar context; extend the bench corpus and keep the numbers honest |
| 4.10 | W6 | #17 | Design-partner end-to-end demo, writeup, and the Gate B review |

Do **not** invent metrics from a profiler. Metrics are opinions; only a human certifies an opinion. One connector
done properly, with a profile schema and a draft-bundle contract, beats eight half-connectors.

---
## Stage 5 — Discovery with provenance (⏸ gated: implementation waits for Gate B)

**Status.** Design only. PR #4 (ADR-0001, hybrid pipeline architecture for ontology discovery) is open as the design
record; it is not the next stage and nothing here is built. Issue #17 forces the Gate B decision (has a design
partner run Stage 4 on their own data, or agreed to?) before discovery starts. The Build, Acceptance and Decision
below are the earlier summary; reconcile them with the ADR when PR #4 is decided.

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

## Stage 6 — Neo4j as a projection (unscheduled)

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

## Stage 7 — Enterprise surface, what is left (unscheduled)

Already shipped, so not repeated here: OIDC and claim-based roles (Stage 1), tenant isolation (Stage 1), OTel
traces and `/metrics` (Stage 2). The MCP server moved to Stage 4.5.

- Postgres audit backend with the same chain semantics; JSONL stays the dev default.
- Helm chart, air-gapped values, SBOM, signed images, dependency pinning and a lockfile.
- SCIM, later.

**Acceptance.** Deploy to a 3-node cluster, kill a pod mid-write, chain still verifies.

---

## The sequence, honestly

```
Stage 0-2  done      PR #1, #2, #3
Stage 3    W1        docs truth (#5), policy half of the PR gate (#6), CI proof then 0.3.0 (#7)
Stage 4    W2-W6     connector -> draft bundle -> steward -> MCP -> evidence and security -> demo + Gate B
Stage 5    gated     discovery, only after Gate B (#17); design record PR #4
Stage 6    unscheduled
Stage 7    unscheduled
```

Stages 0–2 are done and are not re-estimated. Stages 3 and 4 follow the six-week plan in issues #5–#17. Stages 5–7
are not scheduled: the earlier sizing (discovery 3–4 weeks, Neo4j projection 2 weeks, the enterprise remainder
4 weeks) predates the plan and should be redone at Gate B. The first point where a design partner can use this on
their own data is the end of Stage 4.

**Cut line.** If time runs short, Stage 5 stays unbuilt. A governed ontology of tables that a profiler drafted and a
steward verified is a product; an AI that guesses classes nobody publishes is a demo.

---
## Anti-patterns this runbook is designed to avoid

1. **Two sources of truth.** If anything writes to the store except `sync()`, the
   fingerprint stops meaning anything. Make `sync()` the only writer and put a
   test on it.
2. **Serving around the guard.** A dashboard that reads the triple store directly
   and shows everything is the most common way a governance product becomes
   decorative. Every read path goes through `OKFGuard`.
3. **Certifying by extraction.** A model that writes `verified:` has defeated the
   trust tier. Only `human:` actors may verify: the guard escalates any concept without a `human:` verified entry (rule `okf.machine-confirmed`, tests in `tests/test_okf.py`), and the steward flow (Stage 4.3) is the supported way to add one.
4. **"All databases".** One connector done properly, with a profile schema and a
   draft-bundle contract, beats eight half-connectors. The SDK is the promise;
   the connector is the proof.
5. **Rebuilding Neo4j from the bundle.** It will drift from the store within a
   month. One direction only: bundle → Turtle → store → Neo4j.
