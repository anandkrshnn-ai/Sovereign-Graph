# sovereign_local_ai_bridge

Client for a **local** OpenAI-compatible server (Ollama, llama.cpp, vLLM, LM Studio).

```python
from sovereign_local_ai_bridge import LocalAIBridge
from sovereign_guardrails import AuditLog
ai = LocalAIBridge(base_url="http://localhost:11434/v1", model="llama3.2", audit=AuditLog("data/audit.jsonl"))
ai.chat([{"role": "user", "content": "Summarise: ssn 123-45-6789"}])   # SSN is redacted before it is sent
```
Privacy-preserving defaults: PII redaction on, non-local hosts refused (`allow_remote=True` to override), audit stores
only prompt SHA-256 and redaction counts. Configure via `LOCAL_AI_BASE_URL` / `LOCAL_AI_MODEL`.
