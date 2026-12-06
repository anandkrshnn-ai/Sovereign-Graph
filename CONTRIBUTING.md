# Contributing

Thanks for helping. A few rules keep the project trustworthy:

1. **Every claim needs evidence.** A feature in the README must be backed by a test or a runnable command. If it
   isn't built, it goes in the roadmap, not the feature list.
2. **Bugs start with a failing test.** Add the test that reproduces the defect, then the fix, in the same PR.
3. **Never log raw PII.** Audit payloads carry types, counts, hashes and masked previews only.
4. **Keep it local-first.** No new network calls or hosted services in the default path.

## Setup
```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
ruff check . && pytest -q
```
Live Neo4j tests: `docker compose up -d neo4j` then
`NEO4J_URI=bolt://localhost:7687 NEO4J_PASSWORD=sovereign-dev pytest -m neo4j`.

## Pull requests
- One logical change per PR, with tests; CI (ruff + pytest on 3.10–3.12 + Neo4j integration) must be green.
- Update `CHANGELOG.md` under *Unreleased*, and `docs/limitations.md` if you add or remove a limitation.
- Security issues: follow [SECURITY.md](SECURITY.md) instead of opening a PR or issue.

By contributing you agree your work is licensed under Apache-2.0.
