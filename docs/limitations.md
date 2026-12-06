# Limitations

What Sovereign Graph does **not** do yet, stated plainly. If a claim elsewhere in this repo conflicts with this page,
this page wins. Last reviewed for v0.2.0.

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

## Audit log
- **Tamper-evident, not tamper-proof.** The hash chain detects edits, deletions, insertions and reordering. It cannot
  detect truncation of the tail, or a full rewrite by someone with write access to the file, unless the head hash
  (`GET /audit/verify` → `head_hash`) is anchored somewhere the attacker can't reach. Anchoring (e.g. WORM storage)
  is not built yet.
- `verify_chain()` reads the whole file. Fine for millions of lines on a laptop; not designed for billions.
- Cross-process safety relies on POSIX `flock`. On Windows the log is only thread-safe. Network filesystems with
  unreliable `flock` (some NFS setups) are not supported.

## Identity and tenancy
- **No OIDC / SSO.** Caller identity comes from `X-Subject` and `X-Roles` headers, which the API trusts. Run it behind
  a gateway that authenticates users and sets those headers, plus `SOVEREIGN_API_KEY`. The API key is a single shared
  secret.
- **No multi-tenant isolation.** One process serves one trust domain. There is no per-tenant store, key or log.
- No rate limiting, no request size limits beyond FastAPI defaults.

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

## Not built (roadmap, see [unique-features.md](unique-features.md))
MCP access, ontology discovery, drift detection, deterministic replay, counterfactual paths, metric mining, hardware
attestation, multi-modal extractors, a Postgres backend, a demo dataset, signed evidence packs.
