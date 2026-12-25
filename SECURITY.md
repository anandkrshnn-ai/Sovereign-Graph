# Security Policy

## Reporting a vulnerability
Please **do not open a public issue** for security problems.

Report privately through GitHub's private vulnerability reporting:
**[Security → Advisories → Report a vulnerability](https://github.com/anandkrshnn-ai/Sovereign-Graph/security/advisories/new)**.

Include what you found, how to reproduce it, the affected version or commit, and the impact you expect.

## What to expect
- **Acknowledgement within 72 hours** of your report.
- An initial assessment (accepted / needs more info / not a vulnerability) within 7 days.
- A fix or mitigation plan for accepted issues, and credit in the advisory and `CHANGELOG.md` unless you prefer
  otherwise. Please give us a reasonable window to ship a fix before public disclosure.

## Supported versions
Only the latest release on `main` receives security fixes while the project is pre-1.0.

## Scope
In scope: the code in this repository (API, guardrails, audit chain, stores, adapters). Known, documented gaps in
[docs/limitations.md](docs/limitations.md) (for example tenants sharing one DuckDB file and audit log, or tail truncation without anchoring)
are not vulnerabilities by themselves, but reports that show a practical exploit path are welcome.
