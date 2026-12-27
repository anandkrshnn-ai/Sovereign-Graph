# Gate C2: encryption at rest, decision record (issue #15)

Status: **proposed, awaiting the owner's decision. Nothing here is implemented.** Base: `main` at 517a830 (v0.3.0).
Today `docs/limitations.md` says: "Anyone with direct access to the DuckDB file sees raw values. There is no encryption at rest."
This record compares three ways to change that and recommends one.

## 1. Context and threat model

The store is one DuckDB file (`SOVEREIGN_DUCKDB_PATH`, default `data/memory.duckdb`) holding entity versions for all
tenants, plus a write-ahead log (WAL) and spill files while running. The audit log is a separate append-only JSONL file.
PII is not blocked at ingestion; it is redacted on reads, so the DuckDB file holds raw values.

**Primary threat: file theft.** Someone obtains a copy of the database file without being able to run the application: a
stolen or discarded disk, a leaked backup or volume snapshot, a misconfigured file share, a laptop theft, a forensic image.
This is the threat the record is written to close.

Secondary, and covered only partly or not at all by some options:

| Threat | Native DuckDB | Encrypted volume | Field-level |
|---|---|---|---|
| Stolen disk or powered-off machine | yes | yes | yes (for encrypted fields) |
| Backup or snapshot copied out and read elsewhere | yes (the file itself is ciphertext) | **no**, if the snapshot is taken above the encryption layer or the volume is mounted | yes |
| Spill (temp) files and WAL | yes per DuckDB docs | yes | **no**, unless the plaintext never reaches DuckDB |
| Another OS user on the live host reading the file | yes | **no** (the volume is already unlocked) | yes |
| Root or a debugger on the running host | no (key is in process memory) | no | no |
| A caller with valid API access | not a goal | not a goal | not a goal |
| One tenant's data protected from another tenant's key | no (one key) | no | possible (per-tenant keys) |

Not in scope: protecting data from the application's own operators while it runs, and key compromise on a live host.

## 2. The three options

### A. DuckDB native encryption (1.4+)

Facts, from the DuckDB documentation (sources at the end):

- Encryption keys are given with the `ENCRYPTION_KEY` option of `ATTACH`: `ATTACH 'encrypted.db' AS enc_db (ENCRYPTION_KEY '...');`.
- Default cipher is AES with a 256-bit key in GCM mode. `ENCRYPTION_CIPHER` can select `CBC`, `CTR` or `GCM`.
  The release post and the encryption post describe GCM and CTR for 1.4.
- Encryption covers the main database file, the WAL and temporary files.
- Key handling: any string is accepted, a 32-byte base64 key is recommended, a KDF derives the working key, the derived key is
  held in a memory-locked cache, and the key management is the user's responsibility.
- OpenSSL (loaded with the `httpfs` extension) is much faster than the built-in `mbedtls` because of hardware acceleration.
- The main header stays plaintext (magic bytes, flags, salt, cipher metadata); every later header and block is encrypted.
- Encrypted blocks carry a 40-byte header instead of 8 bytes (nonce/IV, optional tag).
- DuckDB states its encryption "does not yet meet the official NIST requirements" (tracking issue `#20162`).
- DuckDB 1.4.2 fixed four vulnerabilities in the encryption: fallback to a non-cryptographic RNG for keys or IVs, key memory
  not reliably cleared, a header downgrade from GCM to CTR that bypassed integrity checks, and an unchecked `rand_bytes()`
  return value. The documentation says to use 1.4.2 or later if you use encryption.
- The 1.4 release is an LTS line whose community support ends on 2026-09-16 according to the 1.4.0 announcement. As of
  this record's date (2026-12-27) that date has passed. DuckDB 2.0 documentation is now the default site, and from 2.0 new files use the
  latest storage version, which older DuckDB versions cannot read. I did not verify whether 1.4.x still receives security
  fixes after that date.

### B. Encrypted volume (LUKS, BitLocker, cloud block-storage encryption)

Mature, independently reviewed, FIPS-validated implementations exist, and it covers **everything on the volume** including the
JSONL audit log and the logs. It protects only against offline theft of the volume. The application cannot tell whether
the volume under `SOVEREIGN_DUCKDB_PATH` is encrypted, so **a production startup refusal is not possible**; the control would be a
documented deployment requirement plus an operator attestation, which nothing checks. Snapshots and backups taken through
the live filesystem are plaintext.

### C. Field-level (application-layer) encryption

Encrypt `attributes` (and optionally `source`, `tags`) with AES-GCM before they reach DuckDB, with an envelope key per
tenant. Strongest separation of tenants and the only option that keeps data protected against someone who can read the live
file. Costs: the PII scan and redaction run on plaintext in memory before encryption, so detection is unchanged, but
any SQL over attributes stops working, `content_hash` (computed from the attributes) must be defined over plaintext or
ciphertext, the bitemporal queries and corrections need re-reading, and key management becomes the product (per-tenant keys,
rotation with re-encryption, key-loss semantics). It changes what is stored, which is a data-contract change under invariant
6. It is a large change for a threat (file theft) that A and B already address.

## 3. Comparison

| Dimension | A native | B volume | C field-level |
|---|---|---|---|
| Closes file theft | yes | yes, only for offline theft | yes |
| Enforceable by the app at startup | **yes** (no key, no start) | no | yes |
| Covers WAL and spill files | yes (documented) | yes | no |
| Covers the audit JSONL | **no** | yes | no |
| Maturity | new in 1.4.0 (Sept 2025), four vulnerabilities fixed in 1.4.2, not NIST-compliant | mature | depends on our code |
| Code change | small (open the store with `ATTACH ... ENCRYPTION_KEY`) | none | large, data-contract change |
| Per-tenant keys | no | no | yes |
| Performance | block overhead; hardware-accelerated path needs `httpfs` | near zero | per-field cost, no SQL over ciphertext |
| Operability | key loss means data loss; rekeying not verified (below) | standard ops tooling | highest |

## 4. Recommendation

**Adopt A (DuckDB native, AES-256-GCM) as the application-enforced control for file theft, and require B for the host as
defence in depth and as the only coverage of the audit log. Defer C.**

Argument for A: it is the only option that the application itself can require and verify at startup (invariant: if a check
cannot run, refuse), it covers the WAL and temp files, and it protects a copied file or a snapshot, which B does not. The change to our code is small.

Argument against A, stated plainly: it is young, the first patch release fixed four vulnerabilities in it, DuckDB itself says it is not
NIST-compliant, the key is supplied as a string inside an `ATTACH` statement, and the fast path needs an extension that downloads from the
network. If the owner's customers require a FIPS-validated cryptographic module, A alone does not meet that and B (with a
validated module) is the right primary control. In that case the production refusal would have to be replaced by an
attestation, and the limitations page would say the application does not verify it.

What A does **not** do, and the limitation text must keep saying: it does not protect against anyone who can run the
application or read process memory, it uses one key for all tenants, and it does not cover the audit JSONL.

## 5. Audit log coverage

The JSONL audit log is outside DuckDB, so option A does not encrypt it. It contains no raw PII by invariant 4 (and by the
evidence-pack builder's scan, see `c1-evidence-pack.md`), but it does contain subjects, tenants, event types and decisions, which are
sensitive metadata. Recommendation: do **not** encrypt entries in the application, because the entry bytes feed the hash chain and
the offline verifier must read them; require the volume holding the audit log to be encrypted (option B) and state that in
`docs/deployment.md`. Application-level encryption of the log would be a format change and is not proposed.

## 6. Key handling

- Key source, in order: `SOVEREIGN_DUCKDB_ENCRYPTION_KEY_FILE` (path to a file, mode 0600 on POSIX, outside the repository
  tree and the data directory), then `SOVEREIGN_DUCKDB_ENCRYPTION_KEY` (environment). The file form is preferred
  because environment variables leak into process listings and crash dumps. Format: 32 random bytes, base64.
- The key is read once, held in a local variable, and never logged, never put in an exception, never written to the audit
  log, telemetry or `/readyz`. `MemoryStore` already reports only `type(e).__name__` on open failure; a test will assert the key text is absent from
  every error path.
- **Open API point:** `ATTACH` places the key inside the SQL text. I verified the `ATTACH ... (ENCRYPTION_KEY '<string>')` form
  and, for DuckDB 2.0, that option values may be expressions built from variables (`getvariable`) or `getenv()` (the CLI only).
  I did **not** verify that the Python client accepts a bound parameter for this option or that statement text is never
  retained in a query log, profiler output or an error message. Implementation must prove, with a test on the pinned version,
  that the key does not appear in any of them, and use the safest form that version supports.
- Cipher: pass `ENCRYPTION_CIPHER 'GCM'` explicitly and require `duckdb>=1.4.2`, so a header downgrade (fixed in 1.4.2) is not
  available and a future default change cannot weaken us silently. Whether the cipher in use can be read back from a running
  database to assert it at startup was not verified; if not, the CI test inspects the file header instead.
- **Rotation.** I found no documented in-place re-key. The assumed procedure is to attach the old database, create a new
  encrypted database under the new key and copy every table across (`COPY FROM DATABASE` or per-table `INSERT ... SELECT`), then swap
  files, with the service stopped. This is unverified and the implementation task must verify it before claiming it. Key
  loss is data loss: the operator needs an escrowed copy, and backups are only restorable with the key that was current when they
  were taken.

## 7. Production startup refusal

In `SOVEREIGN_ENV=production`, with a file-backed store (anything other than `:memory:`), startup **fails** unless:

1. a key is configured (file or environment) and non-empty;
2. the installed DuckDB is `>= 1.4.2`;
3. the database file, if it already exists, is an encrypted DuckDB file. The encryption flag is in the plaintext main header (the
   first bit of the first flag word after the magic bytes, per the encryption post); the check reads those bytes. A plaintext
   file is refused with a message pointing to the migration procedure, never silently opened or "upgraded";
4. opening with the key succeeds and a wrong key fails closed (tested).

`dev` and `staging` may run unencrypted and log a warning. There is **no** override for production in this proposal; whether
to add a logged, explicit `SOVEREIGN_ALLOW_UNENCRYPTED_STORE` for pilots is a decision for the owner (decision 3 below).
In-memory databases are exempt because nothing persists.

Migration of an existing plaintext deployment is an offline, operator-run command (`sovereign-store encrypt --in old.duckdb
--out new.duckdb --key-file ...`) that never overwrites the source and verifies row counts and a content hash per table before
reporting success.

## 8. Operability and performance costs

- **Extension download.** The fast OpenSSL path needs `LOAD httpfs`, and installing an extension downloads it from DuckDB's
  extension repository. That is an outbound connection, which conflicts with zero egress by default (invariant 4). Options: pre-install the extension
  into an image or directory at build time and load it with `autoinstall`/`autoload` disabled, or accept the slower `mbedtls`
  path. Either way the application must not perform an implicit download. Recommended: build-time pre-install, and a test that
  asserts no outbound socket is opened when the store opens.
- **Overhead measured by DuckDB:** each encrypted block header is 40 bytes instead of 8, plus per-block encryption work. The
  encryption post has a performance section that I did not read in detail, so this record quotes **no** speed numbers. The
  implementation task adds a bench case to `bench/run.py` (open, write 10,000 entity versions, read them back, with and
  without encryption, with and without `httpfs`) and reports the figures with the host, as the existing timings are reported.
- **Backups** are ciphertext and need the key; restore tests must include the key path.
- **Crash recovery.** The WAL is encrypted; a recovery test forces a WAL (the encryption post shows `PRAGMA disable_checkpoint_on_shutdown` and a
  large `wal_autocheckpoint`), reopens, and checks the data.
- **Storage format.** Encryption implies storage version 1.4.0 or later, so the file is unreadable by DuckDB < 1.4. With DuckDB 2.0 the
  default storage version is the latest; pin `STORAGE_VERSION` deliberately if mixed-version readers exist.
- **Support window.** The pinned 1.4 line is past the community-support date in the 1.4.0 announcement (section 2). The
  owner should decide whether production moves to DuckDB 2.x (and the CI cell pins 2.x) once 2.x encryption is checked, or stays on 1.4.2+.

## 9. CI cell to add once approved

A job `duckdb-encryption (1.4.x)` that installs `pip install -e ".[dev]" "duckdb==1.4.*"` and runs tests marked `encryption`
(the existing cells resolve `duckdb>=1.4`, i.e. the newest release, so a pinned cell is what keeps the 1.4.2+ guarantee
tested). The tests:

1. create an encrypted store, write a canary string, close, and assert the canary is absent from the `.duckdb` file, from
   the `.wal` (forced as above) and from spill files (forced with a tiny `memory_limit` and a large sort);
2. reopen with no key, with a wrong key, and with a modified header byte (downgrade attempt): all fail closed;
3. production startup refusals: no key, plaintext existing file, DuckDB below 1.4.2;
4. the key never appears in logs, exceptions, `/readyz` or the audit log;
5. zero outbound sockets while opening the store;
6. migration round trip with row-count and hash comparison.

Adding it to branch protection is a repository setting and needs the owner:
`gh api -X PUT repos/anandkrshnn-ai/Sovereign-Graph/branches/main/protection/required_status_checks/contexts` with the new
context appended to the current eight (read them back first, then send the full list). The command is prepared, not run.

## 10. Decisions requested

1. Approve A as the application-enforced control, with B required for the audit log and as defence in depth, and C deferred.
2. Stay on DuckDB 1.4.2+ or move to 2.x for the pinned cell, given the 1.4 support date.
3. Production override for unencrypted stores: none (proposed) or a logged explicit flag.
4. Whether a FIPS-validated module is a requirement; if yes, B becomes primary and the startup refusal becomes an attestation.
5. Pre-install `httpfs` at build time (proposed) or accept `mbedtls` speed.

## Sources (fetched 2026-12-27)

- DuckDB 1.4.0 announcement, "Database Encryption" and LTS table: https://duckdb.org/2025/09/16/announcing-duckdb-140.html
- DuckDB `ATTACH` documentation (database encryption, `ENCRYPTION_KEY`, `ENCRYPTION_CIPHER`, storage version, expression options, DuckDB 2.0 notes): https://duckdb.org/docs/2.0/sql/statements/attach.html
- "Data-at-Rest Encryption in DuckDB" (header layout, key management, block header, WAL, NIST note): https://duckdb.org/2025/11/19/encryption-in-duckdb.html
- DuckDB 1.4.2 announcement (four encryption vulnerabilities): https://duckdb.org/2025/11/12/announcing-duckdb-142.html
