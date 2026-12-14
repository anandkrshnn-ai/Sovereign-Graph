# Design notes
- Audit: HMAC or sign entries with a key held outside the log volume; anchor the head hash externally.
- Reads: build the full policy context in `_read` (packages/api/sovereign_api/app.py). Today only high-risk PII is passed.
- Writes: the data change and the audit append are not atomic. Record intent first, then outcome.
- Scale: DuckDB and a local JSONL file assume one host. State this, or choose a shared store.
- `/audit/verify` checks one global chain and is open to any authenticated caller. Decide who may call it.
