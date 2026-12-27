# Gate C1: signed evidence pack and head anchors (issue #13)

Status: **design for approval. Nothing here is implemented.** It proposes new contracts (pack format, anchor format,
a signing key), so under invariant 6 it needs the owner's written approval before any code is written.
Base: `main` at 517a830 (v0.3.0). The existing audit entry format and the ALLOW / ESCALATE / REJECT / REFUSE
vocabulary are **not** changed by this design.

## 1. Problem

`docs/limitations.md` says the audit hash chain is tamper-evident, not tamper-proof. It detects edits, deletions,
insertions and reordering. It cannot detect (a) truncation of the tail, or (b) a full rewrite by someone who can write
the file, because that person can recompute every hash. A CISO or auditor who is handed the log has nothing that proves
who produced it or that it is complete up to a point in time. The "signed evidence pack" is the missing artefact.

## 2. Threat model

Assets: the audit log (`audit.jsonl`: entries `seq, ts, event_type, actor, payload, prev_hash, [tenant], hash`),
policy and bundle fingerprints in force, the signing key.

| Adversary | Can do | Must be detected | Detected by |
|---|---|---|---|
| A1: operator or intruder with write access to `audit.jsonl`, no key | edit, delete, insert, reorder entries; truncate the tail; rewrite and recompute all hashes | all of these | chain recomputation (edit, delete, insert, reorder); anchors (truncation, full rewrite) |
| A2: A1 plus the ability to rewrite the local anchor file | the above, and rewrite local anchors | truncation and rewrite **only if** an anchor was exported outside the host | external anchor copy (section 5) |
| A3: holder of the signing key (insider, stolen key) | forge a pack, forge anchors | forged history older than the last independently held anchor | externally held anchors; not detectable if every copy of every anchor is also rewritten |
| A4: auditor's own machine is offline and untrusted network | n/a | the verifier must never need the network or the store | offline verifier (section 6) |

Out of scope: a compromised signing host *at the time of signing* producing a false but internally consistent log;
proving the log recorded everything that happened (it records what the application chose to append); time
authority (timestamps are the host clock; a trusted timestamp service is an open question).

What the design guarantees: given a pack, a trusted public-key fingerprint obtained out of band, and optionally
anchors held elsewhere, the verifier says valid or invalid with a specific reason. It guarantees completeness only
**up to the newest anchor it has seen**. Entries appended after the last anchor and then truncated are undetectable.

## 3. Signing key handling

- **Algorithm.** Ed25519 (small keys and signatures, deterministic, no parameter choices). The `cryptography` package is
  already installed through `PyJWT[crypto]`. If the owner needs FIPS-approved algorithms, ECDSA P-256 is the
  alternative; the pack format carries an `alg` field so this is a configuration change, not a format change.
- **Generation.** Explicit, offline, operator-run: `sovereign-evidence keygen --out <dir>`. It writes a private key
  (PKCS#8 PEM, encrypted with a passphrase from a prompt or `SOVEREIGN_EVIDENCE_KEY_PASSPHRASE_FILE`) and a public key
  PEM, and prints the key id. Nothing generates a key implicitly, and the application never creates one on startup.
- **Key id.** First 16 hex characters of SHA-256 over the raw 32-byte public key; the full SHA-256 is the
  fingerprint an auditor pins.
- **Storage.** The private key lives **outside the repository, the data directory and the audit directory**, in a file with
  mode 0600 owned by the service user (`SOVEREIGN_EVIDENCE_SIGNING_KEY_FILE`). Production startup refuses (when evidence
  signing is enabled) if the file is inside the repo tree, is group- or world-readable on POSIX, or cannot be decrypted.
  The key is never logged, never placed in the audit log, never in the pack. A KMS/HSM backend (PKCS#11 or a cloud KMS)
  is a later pluggable signer; it is not a default dependency, which keeps zero egress.
- **Separation of duty (recommended, not enforced).** Pack signing runs as a separate CLI invocation under an account that
  can read the audit log but cannot write it, so the account that appends entries does not hold the key. Anchors need
  the key only for signing, so the same account does both.
- **Rotation.** The operator generates a new key and runs `sovereign-evidence rotate`. That writes a *key statement*
  `{format: "sg-key/1", key_id, public_key, not_before, supersedes: <old key_id>}` signed by the **old** key, appended to
  `evidence-keys.jsonl`. Packs and anchors name the `key_id` that signed them. The verifier accepts a key if it is the pinned
  key or is reachable through a chain of key statements from the pinned key. Old packs stay verifiable under the old key.
- **Revocation and compromise.** `sovereign-evidence revoke --key-id K --effective-seq N` appends a revocation signed by the
  newest valid key. The verifier then reports packs and anchors signed by K at or after that point as "signed by revoked
  key". If the pinned root key itself is compromised, the auditor must be given a new fingerprint out of band; the
  design cannot fix that and says so.
- **Public-key distribution.** The public key PEM and fingerprint are committed to the repository under
  `docs/evidence/` through a reviewed PR **and** given to the auditor through a second channel (for example the
  security contact of record). The verifier takes `--trusted-fingerprint <sha256>`; it does not trust a key merely
  because the pack embeds it. A pack may embed the public key for convenience, but verification fails unless the
  fingerprint matches the pinned one.

## 4. Evidence pack format

A pack is a single deterministic ZIP (`*.sgpack`, fixed timestamps, sorted entries, no compression-dependent bytes in
the signed material) with four members:

```
manifest.json     canonical JSON (sorted keys, no whitespace, UTF-8); the thing that is signed
manifest.sig      Ed25519 signature over the exact bytes of manifest.json (raw 64 bytes, base64 in a one-line JSON wrapper with alg and key_id)
entries.jsonl     the audit entries for the range, byte-identical to the lines in audit.jsonl (or a stub, see tenant scoping)
anchors.jsonl     the anchors (section 5) the builder knew about; optional
```

`manifest.json`:

```json
{
  "format": "sg-evidence-pack/1",
  "pack_id": "<uuid4>",
  "created_at": "<UTC ISO-8601>",
  "generator": {"name": "sovereign-evidence", "version": "<package version>"},
  "log_id": "<uuid recorded in the anchor file header>",
  "audit_format": "sg-audit/0.3",
  "range": {"from_seq": 0, "to_seq": 4199, "entries": 4200,
            "first_prev_hash": "<64 hex>", "head_hash": "<64 hex>"},
  "entries_sha256": "<sha256 of the exact bytes of entries.jsonl>",
  "anchors_sha256": "<sha256 of anchors.jsonl, or null>",
  "scope": {"tenant": null},
  "context": {"policy_sha256": "<hash of the policy file in force or of the default rules>",
              "bundle_fingerprints": ["<sha256>", "..."]},
  "pii_check": {"packs": ["CORE", "US", "IN"], "entries_scanned": 4200, "blinded_seqs": [], "types_found": {}},
  "alg": "ed25519",
  "key_id": "<16 hex>"
}
```

- The pack does **not** alter the audit entry format. `entries.jsonl` carries the existing lines unchanged, so the same
  `verify_chain()` logic applies. `audit_format` names the format by the version of the entry layout so a future change
  is detectable.
- **Ranges.** A pack covers a contiguous `seq` range. The first entry's `prev_hash` is recorded as `first_prev_hash`,
  so a range that does not start at genesis is still verifiable as a continuation, and the verifier can also be given
  the previous pack's `head_hash` to check continuity between packs.
- **Tenant scoping.** The chain is global, so a per-tenant pack cannot just filter lines (the `prev_hash` links would
  break). A tenant pack includes the tenant's entries in full and, for every other tenant's entry, a **stub**
  `{"seq", "prev_hash", "hash", "stub": true}`. Stubs keep the chain linkable and disclose nothing but the sequence
  position. The verifier cannot recompute a stub's hash, so it reports those entries as "linked, content not verified",
  never as verified.
- **Context fields** (`policy_sha256`, `bundle_fingerprints`) are hashes of artefacts, so the pack shows which policy and
  which bundles were in force without embedding them. Where the application cannot currently supply them, they are
  `null` and the verifier says so.

## 5. Head anchors

An anchor is a signed statement of the chain head at a moment, written somewhere the log writer cannot rewrite.

```json
{"format": "sg-anchor/1", "log_id": "<uuid>", "anchor_seq": 12, "ts": "<UTC>",
 "head_seq": 4199, "head_hash": "<64 hex>", "entries": 4200,
 "prev_anchor_hash": "<sha256 of the previous anchor line, or 64 zeros>",
 "alg": "ed25519", "key_id": "<16 hex>", "sig": "<base64 over the canonical JSON of every other field>"}
```

One anchor per line, append-only, in `anchors.jsonl`. `prev_anchor_hash` makes the anchor file itself tamper-evident, and
`anchor_seq` makes anchor deletion visible.

- **Default sink, no cloud dependency:** a local file at `SOVEREIGN_ANCHOR_PATH`, which the operator places on a separate
  mount or device that the API process can only append to (for example `chattr +a`, a write-once or append-only
  filesystem, or a mount owned by another account). The design does not pretend a file in the same directory protects
  against A2; the limitation page will say that an anchor is worth only as much as the place it is written.
- **WORM-friendly export:** `sovereign-evidence anchor --export` prints the newest anchor line to stdout. The operator can
  commit it to a separate repository, send it to a ticket system, paste it into a signed email, print it, or push it to
  object-lock storage. The one-line, self-contained, signed form is chosen for exactly this. Built-in uploaders to cloud
  storage are **not** part of the default build (zero egress); they would be an opt-in plugin.
- **Cadence.** An anchor is written every `SOVEREIGN_ANCHOR_EVERY_ENTRIES` entries (default 1000) or
  `SOVEREIGN_ANCHOR_EVERY_SECONDS` (default 3600), whichever comes first, and on every pack build. Completeness is
  guaranteed to the granularity of this cadence plus whatever the operator exports.
- **Writing an anchor never blocks or fails an audit append.** If the sink is unavailable the application raises a metric
  and a readiness failure (`/readyz` component `anchor`), not an exception on the request path. In production with
  anchoring enabled, startup refuses if the anchor path is unwritable.

## 6. Offline verifier

`sovereign-verify pack.sgpack --trusted-fingerprint <sha256> [--anchors external-anchors.jsonl] [--previous-head <hash>]`.
Dependencies: the standard library plus `cryptography`. No network, no triple store, no DuckDB, no application
configuration. If any step cannot run, the result is "cannot verify" (exit 3), never a pass. Exit 0 is valid, exit 2 is
invalid with a reason.

Checks, in order, each with its own reason string:

1. **Manifest signature.** `key is not the pinned key and not reachable through key statements` /
   `signed by revoked key <id>` / `manifest signature does not verify`.
2. **Member digests.** `entries.jsonl was modified after the pack was signed (sha256 differs)`; same for anchors.
3. **Chain recomputation** over the entries (full entries only; stubs checked for linkage):
   - `seq 41: entry hash mismatch (content altered)` for an edit;
   - `seq 17 is missing: sequence jumps from 16 to 18` for a deletion;
   - `seq 9: prev_hash does not match entry 8` for an insertion or reorder;
   - `first entry prev_hash does not match the manifest or the previous pack`.
4. **Head and count.** `last entry hash differs from manifest head_hash` / `manifest says 4200 entries, pack has 4198`.
5. **Anchors.** Each anchor's signature and `prev_anchor_hash` link are checked
   (`anchor 7 missing: anchor_seq jumps from 6 to 8`). Then every anchor, from the pack and from `--anchors`, is compared
   with the pack:
   - anchor `head_seq` <= pack head: the pack's entry at that seq must have the anchored hash, else
     `rewrite: anchor 5 (signed 2026-12-01T10:00Z) records hash H at seq 3000, the pack has H2`;
   - anchor `head_seq` > pack head: `truncation: newest anchor covers seq 5000 (signed ...) but this pack ends at 4199`.
6. **PII re-scan** (on by default; `--no-pii-scan` to skip): `entry 312 payload matches the aadhaar pattern; the pack
   claims zero findings`. A finding is a warning on a pack that declared it as blinded, an error otherwise.

Honest detection limits: tail truncation after the last anchor, and a rewrite that also replaces every copy of every
anchor, are not detectable. A pack with no anchors can only prove internal consistency and the signer's identity.

## 7. No raw PII in the pack

Invariant 4 says audit entries never contain raw PII, but that is a discipline, not a guarantee: `POST /audit/log` accepts an
arbitrary `payload` dict. The pack builder therefore does not rely on it.

- The builder scans every entry's `actor`, `event_type` and canonical-JSON `payload` with the PII detector (all packs).
  Default behaviour on a finding: **fail closed** and name the seq and the PII types (types only, never the value or even
  the masked preview). With `--blind-pii`, that entry is written as a stub and listed in `pii_check.blinded_seqs`, so the
  chain stays linkable, and the verifier reports it as not content-verified.
- The pack never contains: raw queries (the SPARQL gate already stores only a query hash), tokens, key material, request
  bodies, entity attributes.
- Tests (when implemented): seeded canaries (an Aadhaar-shaped number, a PAN, an email, an API key shaped string) in
  payloads must make the builder fail or blind, and a byte scan of the finished `.sgpack` for the canaries must come back
  empty. The verifier's PII re-scan is tested against a hand-modified pack.
- Limit stated up front: detection is regex-based and is the same detector `docs/limitations.md` already warns about, so
  this is a control that reduces risk, not a guarantee. Restricting `POST /audit/log` to a closed set of event types
  would be stronger and is raised as an open question.

## 8. Implementation outline (after approval)

New package `sovereign_evidence` (builder, verifier, signer interface, key tooling) and two console scripts. No change to
`AuditLog.append` or the entry format. Anchor writing is a callback invoked after a successful append. Tests first:
a tamper matrix (edit, delete, insert, reorder, truncate-before-anchor, truncate-after-anchor, rewrite-with-recomputed-hashes,
anchor deletion, wrong key, revoked key, stub handling, PII canaries), a verifier run in a subprocess with the network
blocked and the store unreachable, a Windows lock-behaviour test for the anchor writer (Windows has no `flock` here), and
a CI step that builds a pack from the demo log and verifies it from a clean virtualenv that only has `cryptography`.
`docs/limitations.md` is updated in the same change to say exactly what is signed, what is anchored where, and what is
not detectable.

## 9. Decisions requested

1. Approve the pack format `sg-evidence-pack/1` and anchor format `sg-anchor/1` as new contracts (invariant 6).
2. Ed25519, or ECDSA P-256 for FIPS-oriented customers?
3. Default anchor cadence (1000 entries / 3600 s) and whether anchoring is mandatory in production or opt-in.
4. Fail closed on PII (proposed default) versus blind by default.
5. May `POST /audit/log` be restricted to a registered set of `event_type` values? That is a behaviour change to an existing
   route.

## 10. Open questions

- The remote branch `signed-audit` exists and was not read or touched by this lane. The coordinator should reconcile this
  design with whatever it contains before approval.
- Trusted time: host timestamps can be wrong or forged by A1/A3. An RFC 3161 timestamp token over each anchor would help,
  but needs a timestamp authority (network or an internal one). Not in the default build.
- Windows: `AuditLog` is only thread-safe there, so anchor writing under multi-process Windows deployments is unspecified.
- Multi-writer logs (several API workers share one file on POSIX): anchors are taken from the head re-read under the
  append lock, so they are consistent; a worker crash between append and anchor only delays the anchor.
- How a regulator wants evidence delivered (a single file, a signed bundle, a portal) is unknown. This design stops at a
  portable file.
- Key escrow and the two-person rule for key use are organisational, not technical, and are left to the deployment.
