# Limitations

What Sovereign Graph does **not** do yet, stated plainly. If a claim elsewhere in this repo conflicts with this page,
this page wins. Last reviewed for the 0.3.0 release (`main` at `a4a700e`, 2026-12-27).

## Data protection
- **Regex PII detection is not a compliance guarantee.** Detectors are patterns plus checksums (Luhn, Verhoeff, GSTIN
  mod-36). They miss names, addresses, free-form identifiers, identifiers split across fields, images and scanned
  documents. Checksums cut false positives but do not eliminate them: roughly 1 in 10 random 12-digit numbers starting
  2-9 passes Verhoeff and will be flagged as Aadhaar. A 10-digit number starting 6-9 is reported as an Indian mobile
  even if it is something else. Use it as a control that reduces risk, not as evidence of DPDP / GDPR / PCI compliance.
- **IFSC and UPI are bank/payment identifiers, not always personal data.** They are detected because they are often
  linked to a person; tune packs and policy to your context.
- **PII does not block ingestion.** Writes record which PII types were present; protection is applied on reads
  (policy + redaction). Anyone with direct access to the DuckDB file sees raw values. There is no encryption at rest.
- **Known false-positive hot spots (from `make bench`).** On the synthetic 2,360-string corpus (2,100 core strings plus
  260 harder Aadhaar and UPI cases), shipped default precision is Aadhaar 0.684 (120 false positives) and UPI 0.674
  (116), with recall 1.000 for every type; on the 2,100 core strings alone it is Aadhaar 0.909 and UPI 0.781, unchanged.
  The cause is unchanged: about 1 in 10 random 12-digit numbers passes Verhoeff, and any `handle@word` without a dot
  looks like a VPA.
- **Aadhaar and UPI findings carry a confidence, but the default still redacts every one.** Aadhaar is `high` with an
  Aadhaar/UID/KYC label within 40 characters before or 20 after, or in 4-4-4 grouping, and `low` when bare. UPI is
  `high` when the handle is in `KNOWN_UPI_HANDLES` (a snapshot of common NPCI handles, not an authoritative list) and
  `low` otherwise; a dotted domain after `@` is never UPI. Low findings are reported and redacted by default
  (fail closed), so a real unlabelled Aadhaar or a VPA on a new PSP is still protected. `scan_text(...,
  min_confidence="high")` drops low findings; it is opt-in and not wired to any policy, API route or environment
  variable. On the synthetic extended corpus it gives Aadhaar precision 1.000 / recall 0.769 and UPI 1.000 / 0.833, and
  misses 100 real-shaped identifiers (60 bare Aadhaar, 40 unlisted-handle VPAs) while false positives fall from 237 to
  1. Whether any deployment should use it is an open decision. Confidence is not part of a finding's serialised form.
## Benchmarks
- **The corpus is synthetic.** `bench/run.py` generates it, so precision/recall measure the detectors against that
  generator's distribution, not against real Indian enterprise data.
- **Timings are machine-dependent.** Policy latency and audit append/verify throughput are wall-clock measurements and
  have varied by more than 30x between hosts on the same code (audit appends ~200/s vs ~7,000/s). Quote them as
  indicative only, with the host they came from.

## Audit log
- **Tamper-evident, not tamper-proof.** The hash chain detects edits, deletions, insertions and reordering. It cannot
  detect truncation of the tail, or a full rewrite by someone with write access to the file, unless the head hash
  (`GET /audit/verify` → `head_hash`) is anchored somewhere the attacker can't reach. Anchoring (e.g. WORM storage)
  is not built yet.
- `verify_chain()` reads the whole file. Fine for millions of lines on a laptop; not designed for billions.
- Cross-process safety relies on POSIX `flock`. On Windows the log is only thread-safe. Network filesystems with
  unreliable `flock` (some NFS setups) are not supported.

## Identity and tenancy
- **OIDC is implemented (`packages/auth`), with dev-only fallbacks.** In `SOVEREIGN_ENV=production`, OIDC (`SOVEREIGN_OIDC_ISSUER`) is mandatory and unsafe defaults (`SOVEREIGN_API_KEY=change-me`, `SOVEREIGN_ALLOW_DEV_HEADERS=1`, audit log inside the repo tree, remote `LOCAL_AI_BASE_URL` with `SOVEREIGN_ALLOW_REMOTE_LLM=false`) fail fast at startup. `X-Subject` / `X-Roles` are double-locked (`SOVEREIGN_ENV=dev` **and** `SOVEREIGN_ALLOW_DEV_HEADERS=1`) and ignored in production. Live Keycloak verification is available via `docker compose --profile oidc up -d` and `pytest -m oidc`; the `oidc-integration` CI job runs it against Keycloak on every push and pull request.
- **API docs and schema are not served in production.** With `SOVEREIGN_ENV=production` the app is created with `docs_url`, `redoc_url` and `openapi_url` set to `None`, so `/docs`, `/redoc` and `/openapi.json` return `404` (`tests/test_api_docs.py`). `dev` serves them. `staging` also serves them, and they are not behind the auth guard there.
- **Logical multi-tenancy, not physical isolation.** `tenant_id` (from verified token claims) isolates DuckDB entity rows via `TenantEntityRepository` (cross-tenant access returns `404`), tags audit entries, scopes policy rules, and namespaces published OKF graph IRIs (`urn:sg:<tenant>:<bundle>`). All tenants still share one DuckDB file and one audit log file; there is no per-tenant encryption key or physical store separation yet.
- **In-process rate limiting and request size limits.** `SOVEREIGN_MAX_BODY_BYTES` (default 1 MiB, HTTP `413`) and `SOVEREIGN_RATE_LIMIT_RPS` / `SOVEREIGN_RATE_LIMIT_BURST` (token bucket, HTTP `429`) are enforced in-process. Rate limits are per-process and per-client IP (no distributed Redis/gateway backing yet).
- **Observability is zero-egress by default.** Structured JSON access logs, OpenTelemetry trace/span IDs, and Prometheus/OpenMetrics `/metrics` (with `trace_id` exemplars) run locally with zero outbound connections unless `OTEL_EXPORTER_OTLP_ENDPOINT` is explicitly set. `/readyz` probes DuckDB, audit path, and configured `SOVEREIGN_STORE_URL` / `NEO4J_URI`.

## Storage and scale
- **DuckDB is single-process.** Run the API with one worker (`uvicorn main:app --workers 1`); a DuckDB file can only be
  opened read-write by one process. The audit log itself is multi-process safe, the store is not shareable.
- Concurrent writers inside one process are safe (head-pointer table + compare-and-swap); losers retry and then get a
  `409`.
- Freshness on reads is reported, not enforced: the entity slice does not escalate stale entities.

## Graph
- **Neo4j is only covered by CI integration tests** (`tests/integration`, `neo4j:5` service container). The entity API
  does not write to Neo4j yet; the Neo4j client has no correction (transaction-time) semantics; cross-store federation
  is not built.
- Traversal authorisation is per path step and deterministic, but each node's provenance is the canonical shortest
  path; a policy that depends on the *entire* path history may see only that canonical path.

## Semantics
- The semantic model is a model of datasets, fields, metrics and relationships, not an ontology: no class hierarchy,
  inference, IRIs or shapes validation.
- `check_answerable` reasons about joinability and certification only; it does not check data overlap, fan-out or
  metric grain.

## Ontology impact report
- **Dependencies are found only through markdown links and `sources` entries.** A concept that references another
  only in prose or inside embedded SQL is not counted as a dependent. In the sample bundle, deprecating
  `tables/orders` flags `computations/revenue-ytd` and `policies/revenue-recognition`, but not
  `computations/gross-margin-period` (which queries the orders table in its SQL) or `metrics/revenue` (which describes
  it in prose). A clean impact report means "no linked dependent changed", not "nothing depends on this concept".
  Link or list every real dependency in `sources` to make the report complete.

## OKF trust-tier enforcement
- **Fixed: a concept verified only by a non-human actor was served without escalation.** `OKFGuard` escalated only
  concepts with *no* `verified:` entry (`okf.unverified`). A concept whose only entries were `process:<id>` or
  `<producer>/<version>` (tier `machine-confirmed`) returned `ALLOW`, so profiler or extraction output could be served
  as if a steward had reviewed it. It now returns `ESCALATE` with rule `okf.machine-confirmed` on `read` and
  `serve_value`, and the reason names the non-human actors. A concept needs at least one `human:` entry to be served
  without a human in the loop. `author` and `historical` intents are unchanged. Proved by the invariant-3 tests in
  `tests/test_okf.py`. The decision vocabulary is unchanged (ALLOW / ESCALATE / REJECT / REFUSE).
- **The guard is stricter than the OKF v0.2 tiers, on purpose.** The spec treats `machine-confirmed` as an advisory
  tier and the SHACL shapes still accept it, so such a bundle remains conformant. Only the runtime escalates.
- **`human:` is a naming convention, not an authenticated identity.** The guard checks that the `by` string starts
  with `human:`. Nothing proves the named person made the entry; anyone who can merge a change to the bundle can write
  `human:anyone`. The control is code review on the bundle repository (see CODEOWNERS), not the guard.
- **Only the guard applies this.** Paths that bypass `OKFGuard` (notably SPARQL against a published store, above) do not
  escalate machine-confirmed or unverified concepts.

## Ontology PR gate
- **The migration-note check proves a note exists, not that it is right.** A breaking change passes once the PR
  description has a `## Migration note` section with at least 20 characters of text (HTML comments don't count, so the
  untouched template fails). Whether the note is accurate is a reviewer's judgement; nothing enforces that review (CODEOWNERS is advisory).
- **Branch protection on `main` requires the eight checks, and an administrator can bypass it.** Configured on 2026-12-27 and read
  back from the GitHub API. Required status checks: `Ontology PR`, `test (3.10)`, `test (3.11)`, `test (3.12)`,
  `neo4j-integration`, `oidc-integration`, `store-integration (fuseki)` and `store-integration (oxigraph)`. `strict` is off (a
  branch need not be up to date with `main`), `enforce_admins` is off (admin bypass is on, so the owner can merge past a red
  check), and no approvals are required. `dependency-audit` is left out on purpose: it is `continue-on-error`, so it reports
  success whatever it finds. This is a repository setting, not a file, so it can change without a commit.
- **CODEOWNERS is advisory.** Code Owner review is not required while Anandakrishnan is the sole owner: GitHub bars a
  pull request author from approving their own PR, so a required review would leave every PR the owner opens unmergeable
  without an admin bypass. `.github/CODEOWNERS` therefore names owners without binding anyone until a second maintainer
  exists. The per-domain lines are commented-out templates.
- **The bundle path of the workflow has been exercised locally, not yet on GitHub.** `tests/test_migration_note.py` and
  `scripts/pr-check.sh` cover the impact report and the migration-note decision against real impact reports; that
  part of the workflow YAML is only parsed and structurally checked until a real breaking PR and a real non-breaking
  bundle PR have run it. On a PR with no bundle changes the check reports success with a "no bundle changes" result
  (`tests/test_ci_workflows.py` runs its detection script against real git repositories).
- The check runs on every pull request, so it always reports, but it only evaluates OKF bundles under `demo/bundles/`
  and `bundles/`; a bundle kept elsewhere is not gated.

## Triple-store publishing
- **Live Graph Store coverage is Fuseki and Oxigraph in CI plus an in-process stand-in, not every vendor.** Default `pytest`
  exercises PUT/GET/DELETE over real HTTP against a minimal rdflib Graph Store (no login). The `store-integration`
  CI job runs the same tests against Fuseki at `/ds/data` with basic auth from `SOVEREIGN_STORE_USER` /
  `SOVEREIGN_STORE_PASSWORD`. The same job is matrixed over Oxigraph (`--profile store-oxigraph`, image `ghcr.io/oxigraph/oxigraph:latest@sha256:85b1102114e7d6d234fe893adad291c6dfa2fb0967fe95c4761bf9d54b430f19`), and
  GraphDB, Stardog and Blazegraph have not been run. The client always sends Turtle; content negotiation is untested.
- **SPARQL assertions verify queryability of the published graph, not query performance or reasoning.** `GraphStoreClient.query()`
  / `RdfLibStore.query()` (SELECT only, POST, JSON results) are used by the `store`-marked tests to assert status, trust tier, freshness dates, tags,
  `verifiedBy`, negative definitions, links, bundle metadata, per-tenant named-graph isolation, and absence of stale
  triples after a re-sync. In CI these run against Fuseki (`SOVEREIGN_STORE_QUERY_URL=http://localhost:3030/ds/query`); by
  default they run against the in-process rdflib store, whose SPARQL engine is not Jena's. Not covered: any store other than Fuseki and Oxigraph, the
  Fuseki *default* graph / union-graph behaviour (every query names its graph with `GRAPH <…>`), and SPARQL Update.
  `TripleStore.query()` itself is unguarded by design: it is the internal client used by sync and the tests.
- **The sanctioned SPARQL read path is `SparqlGate`; the store's own endpoint is only fenced, not controlled.**
  `sovereign_okf.sparql_gate.SparqlGate.select()` takes a verified principal and refuses unless: the principal has a
  subject and a well-formed tenant; the query is a parseable SELECT in which every triple pattern sits inside
  `GRAPH <iri>` with a literal IRI starting `urn:sg:<tenant>:` (no `GRAPH ?g`, no default-graph patterns, no `FROM` /
  `FROM NAMED`, no `SERVICE`, no IRI-named function calls, no Update); and the policy engine allows `query` on a
  `sparql.restricted` resource (default policy: admin/compliance ALLOW, analyst/steward/agent ESCALATE, others REJECT).
  Every call, allowed or denied, appends a `sparql.query` audit entry (decision, reason code, graph IRIs, SHA-256 of
  the query, never the query text) *before* anything runs; if the entry cannot be written nothing runs. A cross-tenant
  attempt is REJECTed and audited, proved against live Fuseki and Oxigraph by the `store`-marked tests. Results are paged
  (`limit` default and cap 1000, `offset`), with `LIMIT`/`OFFSET` pushed to the store unless the query has its own
  `LIMIT`/`OFFSET`/`VALUES` tail, in which case rows are cut after the store answers. No HTTP route serves SPARQL
  (`tests/test_sparql_fence.py` asserts this), so the API has no SPARQL path to bypass.
- **What the gate does not enforce.** It cannot stop a caller who reaches the store's own query endpoint directly; that
  endpoint is open unless the store is configured otherwise (Fuseki and Oxigraph in the compose profiles are open).
  The fence is at startup only: with `SOVEREIGN_ENV=production` and `SOVEREIGN_STORE_URL` set, the API refuses to start
  unless `SOVEREIGN_STORE_QUERY_ACCESS` is `authenticated` or `network`. `authenticated` is verified: startup sends an
  anonymous `SELECT` to the query endpoint and refuses unless it answers 401 or 403 (a 2xx, any other status, a timeout
  or an unreachable store all refuse). `network` is an operator attestation that only trusted hosts can reach the
  endpoint; nothing checks it. Outside production an open endpoint only logs a warning, and the check runs at startup
  only, so a store reconfigured later is not noticed. The gate also does not apply OKF trust tiers per concept (invariant
  3): it serves raw triples, which is why the default policy limits it to privileged roles. It depends on rdflib's SPARQL
  parser agreeing with the store's about IRIs and graph names. Graphs published without a tenant (`urn:sg:<bundle>`)
  are readable by no tenant through the gate. Tenant isolation is therefore enforced for gated reads, not by the store.

## MCP facade (read-only, stdio)
- **Four read tools, stdio only.** `check_answerable`, `okf_read_concept`, `entity_as_of`, `audit_verify`. No write tool,
  no resources or prompts, no HTTP/SSE transport, no hosted deployment. Run it as a child process of the agent host.
- **The credential is fixed for the life of the process.** `SOVEREIGN_MCP_TOKEN` is read once at start and re-verified on
  every call, so an expired token turns every later call into an `unauthenticated` tool error; there is no refresh.
  Anyone who can read the process environment can read the token. With OIDC configured the verifier still fetches the
  issuer's JWKS, which is configured egress, not default egress.
- **`SOVEREIGN_API_KEY` is not a credential here.** A shared secret held by the server process would authenticate
  itself, so the facade starts only with OIDC or the dev double lock (`SOVEREIGN_ENV=dev` and
  `SOVEREIGN_ALLOW_DEV_HEADERS=1`); in dev mode the identity is `SOVEREIGN_MCP_SUBJECT` / `SOVEREIGN_MCP_ROLES`.
- **Bundles are bound to tenants by server configuration, not by the bundle.** `SOVEREIGN_MCP_BUNDLES` is a JSON object
  of tenant id to bundle directory. The OKF format has no tenant field and this change does not add one. A caller whose
  tenant has no bundle, or who asks for an unknown concept, gets the same `{"found": false}`. The OKF `okf.check` audit
  entry now carries `tenant` (an existing audit field) only when called through the facade.
- **An OKF REJECT discloses that the concept exists, within the caller's own tenant.** The Done-when for #12 requires
  REJECT as a result for a deprecated concept, so `rule` and `reasons` are returned. The concept body and evidence are
  returned only on ALLOW. Entity reads differ: a policy REJECT is returned as `{"found": false}`, exactly like a missing
  entity (HTTP returns the same 404), and the REJECT is visible only in the audit log.
- **Only the `read` and `serve_value` intents are exposed.** `historical` skips the trust-tier check and `author` is a
  write intent, so neither is reachable. `has_receipt` is not a tool argument, so a `serve_value` call for an Attested
  Computation is always REFUSE through the facade.
- **`audit_verify` reports the whole shared chain to any authenticated caller**, as `GET /audit/verify` does.
- **`check_answerable` has no policy decision**, as on HTTP: it is authenticated and audited, not policy-evaluated.
- **The audit entries do not record the channel.** An MCP read and an HTTP read produce the same entry.
- **The guardrail test checks wiring, not behaviour.** `find_unguarded_tools` fails for a tool with no declared guard or
  whose declared HTTP route is missing or unauthenticated. That each tool body actually authenticates is proved by the
  per-tool unauthenticated test, which iterates the registered tools.
- **Zero egress is proved in-process, for non-loopback connects only.** The test patches `socket` while all four tools
  run; the stdio subprocess tests prove behaviour, not absence of sockets.
- **The SDK is pinned to `mcp==2.3.0`**, the newest release that supports Python 3.10 (2.4.0 and later need 3.11). It is
  an optional extra, included in `dev`; `pip install -e .` alone does not install it.
- **Windows:** the audit log is thread-safe only (see Audit log), and the facade shares it with the HTTP app.
## Not built (roadmap, see [unique-features.md](unique-features.md))
ontology discovery, drift detection, deterministic replay, counterfactual paths, metric mining, hardware
attestation, multi-modal extractors, a Postgres backend, a demo dataset, signed evidence packs.

## Stage 1 review fixes (identity, tenancy, caller-supplied tags)
- **Caller-asserted resource tags can restrict, never grant.** `X-Resource-Tags` is
  caller-supplied, so it is applied only when it makes the policy decision *more*
  restrictive than the server-derived evaluation. Before this, a role-less caller
  could add `public` and turn a 404 into a 200 ALLOW. Resource tags should still
  come from the stored entity; the header exists for dev ergonomics only.
- **`SOVEREIGN_ENV` defaults to `production`.** Forgetting it no longer leaves a
  deployment in the permissive dev posture; development is opt-in.
- **A token with no tenant claim is rejected.** `SOVEREIGN_DEFAULT_TENANT` must be
  set deliberately for a single-tenant deployment; there is no implicit shared
  `default` bucket.

## Stage 2 review fixes (observability)
- **Streamed bodies now return 413, not 400.** The body limit used to raise inside
  `receive()`, which FastAPI's bare `except Exception` converted into
  `400 There was an error parsing the body`; the middleware's 413 branch was
  unreachable for chunked requests. The body is now read up to the limit and
  replayed downstream. Memory remains bounded by `SOVEREIGN_MAX_BODY_BYTES`.
- **`/metrics` is unauthenticated by default.** It exposes route names, volumes,
  decision counts and PII-redaction counts by type. Set `SOVEREIGN_METRICS_TOKEN`
  to require `X-Metrics-Token`, or restrict the path at the ingress.
- **Rate-limited requests are counted with `route="unmatched"`.** The limiter runs
  before routing, so the endpoint being hammered is not recoverable at that layer;
  the 429 is still traced and logged.
