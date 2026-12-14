# Requirements
1. WHEN the audit log is modified or rebuilt by someone with file access, THE SYSTEM SHALL detect it.
2. WHEN data is stale, THE SYSTEM SHALL apply freshness rules on entity reads.
3. WHEN an entity contains low-risk PII, THE SYSTEM SHALL follow one documented decision: mask or escalate.
4. WHEN the audit log cannot be written, THE SYSTEM SHALL not apply a write or release data.
5. WHEN data is lost, THE OPERATOR SHALL be able to restore the database and audit log from backup.
