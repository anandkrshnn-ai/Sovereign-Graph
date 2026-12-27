# Run Sovereign Graph on Replit

## 1. Import
1. In Replit choose **Create App → Import from GitHub** and paste
   `https://github.com/anandkrshnn-ai/Sovereign-Graph`.
2. Replit detects Python. The repo ships `.replit` and `replit.nix` (Python 3.11).

## 2. Install dependencies
Open the Shell tab:
```bash
pip install -e .
```
This installs the runtime dependencies (fastapi, uvicorn, duckdb, neo4j, pydantic, python-dotenv, httpx; the same
lightweight set as `requirements-replit.txt`) and makes every `sovereign_*` package importable. Use
`pip install -e ".[dev]"` if you also want pytest, ruff, hypothesis and PyYAML.

## 3. Configure Secrets
Open **Tools → Secrets** and add values from `.env.example`. `SOVEREIGN_ENV` defaults to `production`, which refuses to
start without an OIDC provider, so the two dev-mode Secrets below are required for this walkthrough. Dev mode takes
identity from request headers and is a demo posture only; for anything real, configure OIDC instead
([deployment.md](deployment.md)). At minimum:

| Secret | Purpose |
|---|---|
| `SOVEREIGN_ENV` | Set to `dev` for this walkthrough. Leave unset (production) only when `SOVEREIGN_OIDC_ISSUER` is configured. |
| `SOVEREIGN_ALLOW_DEV_HEADERS` | Set to `1` so the `X-Subject` / `X-Roles` headers used below are honoured. Ignored in production. |
| `SOVEREIGN_API_KEY` | If set, every endpoint except `/health` requires the `X-API-Key` header. **Set this on any public Repl.** |
| `SOVEREIGN_AUDIT_LOG` | Audit file path (default `data/audit.jsonl`) |
| `SOVEREIGN_DUCKDB_PATH` | Entity store path (default `data/memory.duckdb`) |
| `SOVEREIGN_PII_PACKS` | PII packs, default `US,IN` |
| `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD` | Optional, e.g. a Neo4j Aura instance (`neo4j+s://…`) |
| `LOCAL_AI_BASE_URL`, `LOCAL_AI_MODEL` | Optional; Replit can't host Ollama, so leave unset or point at a tunnel you control (requires `allow_remote=True` in code) |

## 4. Run
Press **Run** (executes `python main.py`, port 8000, bound to `0.0.0.0`).

## 5. Verify
```bash
curl localhost:8000/health
curl -X POST localhost:8000/guardrails/pii/scan -H 'content-type: application/json' \
     -d '{"text":"mail jane@example.com, ssn 123-45-6789"}'
curl -X POST localhost:8000/guardrails/policy/evaluate -H 'content-type: application/json' \
     -d '{"roles":["analyst"],"resource":"ledger","resource_tags":["finance.sensitive"]}'
curl -X POST localhost:8000/entities -H 'content-type: application/json' -H 'X-Roles: admin' \
     -d '{"entity_id":"cust:1","entity_type":"customer","attributes":{"pan":"ABCPE1234F"}}'
curl localhost:8000/entities/cust:1 -H 'X-Roles: analyst'      # PAN redacted for a non-privileged role
curl localhost:8000/audit/verify
```
(Add `-H "X-API-Key: $SOVEREIGN_API_KEY"` to each call if you set the secret.)
Interactive docs (dev mode only; production does not serve them): open the Repl webview and append `/docs`.

## 6. Run tests
```bash
pip install -e ".[dev]" && pytest -q
```

## Troubleshooting
- **`ModuleNotFoundError: sovereign_guardrails`** — run `pip install -e .` from the repo root (the Run button does this).
- **DuckDB "could not set lock" error** — only one process may open the DuckDB file; don't run with several workers.
- **Audit log lost after redeploy** — Replit deployments have ephemeral disks; mount persistent storage or ship the
  audit head hash externally (`GET /audit/verify` → `head_hash`).
- **Port issues** — Replit sets `PORT`; `main.py` honours it.
- **Never commit `.env`** — it is git-ignored; use Secrets.
