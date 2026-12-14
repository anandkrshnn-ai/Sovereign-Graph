# Security rules for this repo
- Deny by default. If a check cannot run, refuse the request.
- Identity, roles and tenant come only from the verified principal, never from a request body.
- Every new route needs authentication, an authorization check, a tenant filter and a "denied" test.
- Never log raw PII.
- Do not weaken or delete a test to make it pass; explain the behaviour change first.
- Before finishing: `ruff check .` and `pytest -q`.
