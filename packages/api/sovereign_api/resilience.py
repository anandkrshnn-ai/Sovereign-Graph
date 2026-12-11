"""Resilience controls for Sovereign Graph: body size limits, rate limiting, and readiness probes."""
from __future__ import annotations

import json
import os
import socket
import threading
import time
from typing import Any, Callable, Optional
from urllib.parse import urlparse

import httpx

from .observability import Metrics

_EXEMPT_RATE_LIMIT_PATHS = frozenset({"/health", "/healthz", "/readyz", "/metrics"})


class TokenBucketRateLimiter:
    """Thread-safe in-process token-bucket rate limiter keyed by client/tenant."""

    def __init__(
        self,
        rps: float,
        burst: int,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.rps = float(rps)
        self.burst = float(burst)
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}

    def check(self, key: str) -> tuple[bool, float]:
        """Consume one token for ``key``. Returns ``(allowed, retry_after_seconds)``."""
        if self.rps <= 0:
            return True, 0.0
        now = self._clock()
        with self._lock:
            tokens, last = self._buckets.get(key, (self.burst, now))
            elapsed = max(now - last, 0.0)
            tokens = min(self.burst, tokens + elapsed * self.rps)
            if tokens >= 1.0:
                self._buckets[key] = (tokens - 1.0, now)
                return True, 0.0
            self._buckets[key] = (tokens, now)
            retry_after = max((1.0 - tokens) / self.rps, 0.01)
            return False, retry_after


class _BodyTooLarge(Exception):
    """Internal signal raised when streamed request bytes exceed ``max_body_bytes``."""


class RequestLimitMiddleware:
    """Pure ASGI middleware enforcing request body byte limits (413) and rate limits (429)."""

    def __init__(
        self,
        app: Any,
        *,
        max_body_bytes: int,
        rate_limiter: Optional[TokenBucketRateLimiter] = None,
        metrics: Optional[Metrics] = None,
    ) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes
        self.rate_limiter = rate_limiter
        self.metrics = metrics

    async def _send_json(
        self, send: Any, status: int, body: dict[str, Any], extra_headers: Optional[list[tuple[bytes, bytes]]] = None
    ) -> None:
        payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(payload)).encode("ascii")),
        ]
        if extra_headers:
            headers.extend(extra_headers)
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": payload})

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if self.rate_limiter is not None and self.rate_limiter.rps > 0 and path not in _EXEMPT_RATE_LIMIT_PATHS:
            client = scope.get("client")
            key = str(client[0]) if client else "unknown"
            allowed, retry_after = self.rate_limiter.check(key)
            if not allowed:
                # The counter is incremented by ObservabilityMiddleware, which runs
                # after routing and therefore knows the route template.
                await self._send_json(
                    send,
                    429,
                    {"error": "rate_limited"},
                    extra_headers=[(b"retry-after", f"{retry_after:.2f}".encode("ascii"))],
                )
                return

        headers = {k.lower(): v for k, v in (scope.get("headers") or [])}
        cl_raw = headers.get(b"content-length")
        if cl_raw is not None:
            try:
                cl = int(cl_raw.decode("ascii"))
            except ValueError:
                cl = 0
            if cl > self.max_body_bytes:
                await self._send_json(
                    send,
                    413,
                    {"error": "payload_too_large", "max_bytes": self.max_body_bytes},
                )
                return

        # Buffer the body here rather than counting inside receive().
        #
        # Raising from receive() looks cleaner but does not work: FastAPI wraps body
        # parsing in a bare ``except Exception`` and turns the signal into
        # ``400 There was an error parsing the body``, so the 413 branch below was
        # unreachable for any streamed (chunked) request -- memory stayed bounded, but
        # the client got the wrong status and 413 alerting never fired.
        # Reading up to the limit and replaying keeps memory bounded and the status
        # correct.
        body = bytearray()
        while True:
            message = await receive()
            if message.get("type") == "http.disconnect":
                return
            chunk = message.get("body") or b""
            body.extend(chunk)
            if len(body) > self.max_body_bytes:
                await self._send_json(
                    send,
                    413,
                    {"error": "payload_too_large", "max_bytes": self.max_body_bytes},
                )
                return
            if not message.get("more_body", False):
                break

        replayed = False

        async def replay_receive() -> dict[str, Any]:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await self.app(scope, replay_receive, send)


def check_readiness(
    store: Any,
    audit: Any,
    *,
    store_url: Optional[str] = None,
    neo4j_uri: Optional[str] = None,
    timeout_seconds: float = 2.0,
    shutting_down: bool = False,
) -> tuple[bool, dict[str, Any]]:
    """Run readiness checks against local and configured external dependencies."""
    checks: dict[str, dict[str, Any]] = {}

    if shutting_down:
        checks["lifecycle"] = {"ok": False, "error": "shutting_down"}
        return False, {"status": "not_ready", "failing": ["lifecycle"], "checks": checks}

    # 1. DuckDB local memory store
    try:
        row = store._read("SELECT 1", [])
        checks["duckdb"] = {"ok": bool(row and row[0] == 1)}
    except Exception as exc:
        checks["duckdb"] = {"ok": False, "error": type(exc).__name__}

    # 2. Audit log path accessibility
    try:
        path = audit.path
        parent_ok = path.parent.is_dir() and os.access(path.parent, os.W_OK)
        file_ok = (not path.exists()) or os.access(path, os.R_OK | os.W_OK)
        if parent_ok and file_ok:
            checks["audit_log"] = {"ok": True}
        else:
            checks["audit_log"] = {"ok": False, "error": "unwritable_audit_path"}
    except Exception as exc:
        checks["audit_log"] = {"ok": False, "error": type(exc).__name__}

    # 3. Optional triple store (only probed when SOVEREIGN_STORE_URL is configured)
    if store_url and store_url.strip():
        try:
            with httpx.Client(timeout=timeout_seconds) as client:
                resp = client.get(store_url.strip())
                if resp.status_code >= 500:
                    checks["triple_store"] = {"ok": False, "error": f"http_{resp.status_code}"}
                else:
                    checks["triple_store"] = {"ok": True}
        except Exception as exc:
            checks["triple_store"] = {"ok": False, "error": type(exc).__name__}

    # 4. Optional Neo4j (only probed when NEO4J_URI is configured)
    if neo4j_uri and neo4j_uri.strip():
        try:
            parsed = urlparse(neo4j_uri.strip())
            host = parsed.hostname or "localhost"
            port = parsed.port or 7687
            with socket.create_connection((host, port), timeout=timeout_seconds):
                checks["neo4j"] = {"ok": True}
        except Exception as exc:
            checks["neo4j"] = {"ok": False, "error": type(exc).__name__}

    failing = sorted(name for name, res in checks.items() if not res.get("ok"))
    ok = len(failing) == 0
    return ok, {
        "status": "ready" if ok else "not_ready",
        "failing": failing,
        "checks": checks,
    }
