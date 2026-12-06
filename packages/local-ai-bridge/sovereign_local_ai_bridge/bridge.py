"""Bridge to a LOCAL OpenAI-compatible inference server (Ollama, llama.cpp server, vLLM, LM Studio).

Privacy-preserving mode (default on): all outgoing message content is PII-redacted using
``sovereign_guardrails`` before it leaves the process, and an optional audit log records
only hashes/counts, never raw prompts. Remote hosts are refused unless ``allow_remote=True``,
which keeps the default behaviour local-first.
"""
from __future__ import annotations

import hashlib
import os
from typing import Any, Optional
from urllib.parse import urlparse

import httpx

from sovereign_guardrails import AuditLog, redact_text

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}


class RemoteHostError(ValueError):
    pass


class LocalAIBridge:
    def __init__(self, base_url: Optional[str] = None, model: Optional[str] = None, *,
                 redact_pii: bool = True, allow_remote: bool = False, audit: Optional[AuditLog] = None,
                 timeout: float = 60.0, transport: Optional[httpx.BaseTransport] = None):
        self.base_url = (base_url or os.getenv("LOCAL_AI_BASE_URL", "http://localhost:11434/v1")).rstrip("/")
        self.model = model or os.getenv("LOCAL_AI_MODEL", "llama3.2")
        host = urlparse(self.base_url).hostname or ""
        if not allow_remote and host not in _LOCAL_HOSTS and not host.endswith(".local"):
            raise RemoteHostError(f"refusing non-local host '{host}'; pass allow_remote=True to override")
        self.redact_pii = redact_pii
        self.audit = audit
        self._client = httpx.Client(base_url=self.base_url, timeout=timeout, transport=transport)

    def close(self) -> None:
        self._client.close()

    def _prepare(self, messages: list[dict[str, str]]) -> tuple[list[dict[str, str]], int]:
        redactions = 0
        out = []
        for m in messages:
            content = m.get("content", "")
            if self.redact_pii:
                content, found = redact_text(content)
                redactions += len(found)
            out.append({**m, "content": content})
        return out, redactions

    def chat(self, messages: list[dict[str, str]], **params: Any) -> str:
        prepared, redactions = self._prepare(messages)
        resp = self._client.post("/chat/completions", json={"model": self.model, "messages": prepared, **params})
        resp.raise_for_status()
        text = resp.json()["choices"][0]["message"]["content"]
        if self.audit:
            digest = hashlib.sha256("\n".join(m["content"] for m in prepared).encode()).hexdigest()
            self.audit.append("local_ai.chat", "local-ai-bridge",
                              {"model": self.model, "prompt_sha256": digest, "pii_redactions": redactions})
        return text

    def embed(self, texts: list[str]) -> list[list[float]]:
        prepared, _ = self._prepare([{"role": "user", "content": t} for t in texts])
        resp = self._client.post("/embeddings", json={"model": self.model, "input": [m["content"] for m in prepared]})
        resp.raise_for_status()
        return [d["embedding"] for d in resp.json()["data"]]

    def health(self) -> bool:
        try:
            return self._client.get("/models").status_code == 200
        except httpx.HTTPError:
            return False
