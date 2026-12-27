---
inclusion: always
---

# Sovereign Graph invariants

1. The OKF bundle in git is authoritative; sync() is the only writer to the triple store.
2. Every read path (HTTP, MCP, SPARQL, visualisation) goes through an OKFGuard/policy decision and is audited. No serving around the guard.
3. Only human: actors may write verified: that clears a concept for serving. A concept with no human: verified entry — tier unverified or machine-confirmed — ESCALATEs on READ and SERVE_VALUE until a steward verifies it. Profiler/extraction output is always draft and unverified.
4. Zero egress by default. Logs, telemetry, audit entries, and artefacts never contain raw PII or credentials.
5. docs/limitations.md wins over every other claim. When you fix a limitation, update that page in the same change; never soften it without a test or CI job that proves the fix.
6. Stop and ask me before: any schema/contract change (OKF bundle format, audit entry format, policy decision vocabulary), any version bump or tag, pushing, merging, or opening a PR. Prepare exact commands/text for those steps instead.
