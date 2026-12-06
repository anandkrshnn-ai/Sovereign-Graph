# sovereign_duckdb_memory

Bitemporal (valid time + transaction time) entity memory on DuckDB.

```python
from sovereign_duckdb_memory import MemoryStore
s = MemoryStore("data/memory.duckdb")            # or ":memory:"
s.upsert("acct:1", "account", {"limit": 100})     # idempotent on content hash
s.upsert("acct:1", "account", {"limit": 200})     # world changed: closes previous valid interval
s.correct("acct:1", {"limit": 250})               # we were wrong: retire in transaction time
s.current("acct:1"); s.history("acct:1")
s.as_of("acct:1", valid_at=..., tx_at=...)        # bitemporal time travel
s.freshness("acct:1")                             # 0.5 ** (age / half_life), computed in SQL
```
Schema and semantics: [docs/phase1-temporal-freshness.md](../../docs/phase1-temporal-freshness.md).
