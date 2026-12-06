# Run Sovereign Graph on Replit

## 1. Import
1. In Replit choose **Create App → Import from GitHub** and paste
   `https://github.com/anandkrshnn-ai/Sovereign-Graph`.
2. Replit detects Python. The repo ships `.replit` and `replit.nix` (Python 3.11).

## 2. Install dependencies
Open the Shell tab:
```bash
pip install -r requirements-replit.txt
```
(`requirements-replit.txt` is the lightweight runtime set: fastapi, uvicorn, duckdb, neo4j, pydantic, python-dotenv, httpx.
Use `requirements.txt` if you also want pytest/ruff/PyYAML.)

## 3. Configure Secrets
Open **Tools → Secrets** and add values from `.env.example`. At minimum:

| Secret | Purpose |
|---|---|
| `SOVEREIGN_API_KEY` | If set, every endpoint except `/health` requires the `X-API-Key` header. **Set this on any public Repl.** |
| `SOVEREIGN_AUDIT_LOG` | Audit file path (default `data/audit.jsonl`) |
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
curl localhost:8000/audit/verify
```
Interactive docs: open the Repl webview and append `/docs`.

## 6. Run tests
```bash
pip install -r requirements.txt && pytest -q
```

## Troubleshooting
- **`ModuleNotFoundError: sovereign_guardrails`** — run from the repo root; `main.py` adds `packages/*` to `sys.path`.
- **Audit log lost after redeploy** — Replit deployments have ephemeral disks; mount persistent storage or ship the
  audit head hash externally (`GET /audit/verify` → `head_hash`).
- **Port issues** — Replit sets `PORT`; `main.py` honours it.
- **Never commit `.env`** — it is git-ignored; use Secrets.
