# sovereign_guardrails

Policy, PII, freshness and audit primitives for Sovereign Graph. Pure Python + pydantic v2, no network.

Installed with the rest of the repo: `pip install -e .` from the repository root.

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
**Limits:** regex-based — no names or addresses. See [docs/limitations.md](../../docs/limitations.md).

### PII packs: US and India (IN)
Detectors are grouped into packs. `CORE` (email) is always on; `US` and `IN` are both on by default.

| Pack | Type | Validation | Masked preview |
|---|---|---|---|
| US | `ssn`, `phone`, `credit_card` | SSN block rules, 10–15 digit phones, Luhn | `***-**-6789`, `********71`, `************1111` |
| IN | `aadhaar` | 12 digits, first 2–9, **Verhoeff** checksum, rejects obvious dummies (repeated digit, sequential run, repeated 4-digit block) | `XXXX-XXXX-2640` |
| IN | `pan` | `AAAAA9999A`, 4th char must be a holder type (P C H F A T B L J G) | `*********F` |
| IN | `gstin` | state code 01–38/97/99 + PAN + entity code + `Z` + **mod-36 check char** | `27***********ZV` |
| IN | `ifsc` | `AAAA0XXXXXX` | `HDFC*******` |
| IN | `upi` | `handle@psp` (PSP without a dot, so emails aren't misread) | `r***@okicici` |
| IN | `in_phone` | `+91` / `91` / `0` prefix optional, 10 digits starting 6–9; normalised to `+91…` | `+91********10` |
| IN | `voter_id` | EPIC `AAA9999999` | `*******567` |
| IN | `in_passport` | `A-PR-WY` series letter + 7 digits | `******54` |
| IN | `in_driving_licence` | valid state/UT code + RTO + year 1950–2099 + 7 digits | `MH*********2345` |

```python
from sovereign_guardrails import scan_text, normalize_in_phone, aadhaar_valid, gstin_valid

scan_text("Aadhaar 4918 3750 2640, PAN ABCPE1234F, UPI ravi@okaxis")      # both packs (default)
scan_text(text, packs=["IN"])                                           # India only (+ core)
scan_text(text, packs=["US"])                                           # US only (+ core)
normalize_in_phone("098765 43210")  # → "+919876543210"
aadhaar_valid("491837502640"), gstin_valid("27AAPFU0939F1ZV")          # → True, True
```
Choose packs per policy file (`"pii_packs": ["IN"]`), with `SOVEREIGN_PII_PACKS=US,IN` for the API, or per request
(`{"text": "...", "packs": ["IN"]}`). Aadhaar, PAN, passport, voter ID and driving licence count as **high-risk**
alongside SSN and cards, so the default policy rejects them for non-privileged roles. Expect some false positives:
about 1 in 10 random 12-digit numbers starting 2–9 pass Verhoeff.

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
Safe across threads **and processes**: appends hold an exclusive `flock`, re-read the head from the file's last line
under the lock, then write + fsync, so several uvicorn workers extend one chain. Appends never scan the whole file.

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
