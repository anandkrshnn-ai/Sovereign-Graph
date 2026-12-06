# sovereign_guardrails

Policy, PII, freshness and audit primitives for Sovereign Graph. Pure Python + pydantic v2, no network.

```python
import sys; sys.path.insert(0, "packages/guardrails")   # or `pip install -e packages/guardrails`
```

## PII detection & redaction
```python
from sovereign_guardrails import scan_text, redact_text, PIIType

scan_text("ssn 123-45-6789, card 4111 1111 1111 1111, jane@example.com, (415) 555-2671")
# → findings with type/start/end and a *masked preview* (raw values are never returned)

redact_text("Email jane@example.com") 
# → ("Email [REDACTED:EMAIL]", [PIIFinding(...)])
scan_text(text, types=[PIIType.EMAIL])      # restrict types
```
Credit cards need a valid Luhn checksum; SSNs reject invalid blocks (000/666/9xx); phones need 10–15 digits.
**Limits:** regex-based — no names or addresses.

## Policy decisions
```python
from sovereign_guardrails import PolicyEngine, AccessRequest, EvaluationContext, PIIType

engine = PolicyEngine()                      # default rules, default-deny
engine.evaluate(AccessRequest(roles=["analyst"], action="read", resource_tags=["finance.sensitive"]))
# → ESCALATE (analyst on a *.sensitive resource)
engine.evaluate(AccessRequest(roles=["compliance"], resource_tags=["finance.sensitive"])).decision   # ALLOW
engine.evaluate(AccessRequest(roles=["guest"], resource_tags=["finance.sensitive"])).decision        # REJECT
```
* Most restrictive effect wins: **REJECT > ESCALATE > ALLOW**. No match ⇒ `default_decision` (REJECT).
* Tag patterns: glob (`*.sensitive`, `finance.*`) or hierarchical prefix (`finance` matches `finance.sensitive`).
* Conditions (`when`): `pii_present`, `pii_types_any`, `high_risk_pii`, `stale`, `min_freshness_score`.

Custom policy (JSON, load via `PolicyEngine.from_file` or `SOVEREIGN_POLICY_FILE`):
```json
{
  "default_decision": "REJECT",
  "rules": [
    {"id": "bots-read-public", "effect": "ALLOW", "roles": ["bot"], "actions": ["read"], "resource_tags": ["public"]},
    {"id": "finance-needs-review", "effect": "ESCALATE", "resource_tags": ["finance.*"], "roles": ["analyst"]},
    {"id": "no-card-data", "effect": "REJECT", "when": {"pii_types_any": ["credit_card"]}, "priority": 90}
  ]
}
```

## Freshness
```python
from datetime import datetime, timedelta, timezone
from sovereign_guardrails import check_freshness, FreshnessConfig

cfg = FreshnessConfig(max_age_seconds=7*86400, half_life_seconds=3*86400, min_score=0.1)
r = check_freshness(datetime.now(timezone.utc) - timedelta(days=4), cfg)
r.status, r.score, r.stale        # AGING, ~0.40, False
```
`score = 0.5 ** (age / half_life)`. Missing timestamp ⇒ `UNKNOWN`, treated as stale.

## Hash-chained audit log
```python
from sovereign_guardrails import AuditLog
log = AuditLog("data/audit.jsonl")
log.append("policy.evaluate", actor="alice", payload={"decision": "ESCALATE"})
log.verify_chain()     # VerifyResult(valid=True, entries=1, head_hash=...)
```
Each JSONL entry stores `prev_hash` and `hash = sha256(canonical_json(entry))`. Editing, deleting, reordering or
inserting entries makes `verify_chain()` fail with the first bad `seq`. Tail truncation is only detectable if you anchored
`log.head()` elsewhere. Don't put raw PII in payloads.

## All-in-one
```python
from sovereign_guardrails import GuardrailEngine
engine = GuardrailEngine(audit=log)
result = engine.evaluate(AccessRequest(roles=["analyst"], resource="r"), content=text, last_updated=ts)
```
Scans PII → computes freshness → evaluates policy → audits (types/counts only).
