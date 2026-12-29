"""Read-only MCP facade over the governed tools (stdio only).

Four tools, no write tool, no network listener::

    check_answerable   POST /semantic/check-answerable   (same code path as HTTP, in-process)
    okf_read_concept   OKFGuard.check, intent read | serve_value, tenant-bound bundle
    entity_as_of       GET  /entities/{id}/as-of          (same code path as HTTP, in-process)
    audit_verify       GET  /audit/verify                 (same code path as HTTP, in-process)

Identity. The process is started with one credential, supplied by whoever launches it (never by a tool argument):

* OIDC (mandatory in production): ``SOVEREIGN_MCP_TOKEN`` holds a bearer JWT. Every call re-verifies it with the
  same ``TokenVerifier`` the HTTP app uses, so expiry is honoured and subject, roles and tenant come only from the
  verified claims.
* Dev fallback, only under the same double lock as HTTP (``SOVEREIGN_ENV=dev`` and
  ``SOVEREIGN_ALLOW_DEV_HEADERS=1``): ``SOVEREIGN_MCP_SUBJECT`` / ``SOVEREIGN_MCP_ROLES`` play the role of the
  ``X-Subject`` / ``X-Roles`` headers; the tenant is ``SOVEREIGN_DEFAULT_TENANT`` (or ``default``).
* Anything else refuses to start (deny by default).

The HTTP-backed tools are served by calling the real FastAPI app through an in-process ASGI transport, so
authentication, tenant scoping, policy, redaction and audit are the HTTP implementation, not a copy of it. There
is no socket.

Results. ``ALLOW``, ``ESCALATE``, ``REJECT`` and ``REFUSE`` come back as ordinary results. The exceptions mirror
HTTP: a rejected entity read returns the same ``{"found": false}`` as a missing one (HTTP returns the same 404),
and an unauthenticated call is a tool error.
"""
from __future__ import annotations

import json
import logging
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal, Mapping, Optional
from urllib.parse import quote

import httpx
from fastapi.routing import APIRoute
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from sovereign_auth import TENANT_ID_PATTERN, ConfigurationError, Principal, Settings, TokenVerifier
from sovereign_okf import Decision, Intent, OKFGuard, load_bundle

from .app import ENTITY_ID_PATTERN, UnauthenticatedError, _route_has_dependency, create_app

_CONCEPT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._\-/]{0,199}$")
_ENTITY_ID = re.compile(ENTITY_ID_PATTERN)
_NOT_FOUND: dict[str, Any] = {"found": False, "decision": None}

ENV_TOKEN = "SOVEREIGN_MCP_TOKEN"
ENV_BUNDLES = "SOVEREIGN_MCP_BUNDLES"
ENV_SUBJECT = "SOVEREIGN_MCP_SUBJECT"
ENV_ROLES = "SOVEREIGN_MCP_ROLES"


@dataclass(frozen=True)
class ToolGuard:
    """How a tool is governed: an authenticated HTTP route, or the OKF guard."""

    kind: Literal["http-route", "okf-guard"]
    target: str


#: Every tool this module registers, with the guard that decides it.
GUARDED_TOOLS: dict[str, ToolGuard] = {
    "check_answerable": ToolGuard("http-route", "POST /semantic/check-answerable"),
    "okf_read_concept": ToolGuard("okf-guard", "OKFGuard.check"),
    "entity_as_of": ToolGuard("http-route", "GET /entities/{entity_id}/as-of"),
    "audit_verify": ToolGuard("http-route", "GET /audit/verify"),
}

_READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=False, open_world_hint=False)


class _TenantAudit:
    """Adds the caller's tenant to OKF audit entries. The entry format is unchanged (``tenant`` is an existing field)."""

    def __init__(self, audit: Any, tenant: str):
        self._audit, self._tenant = audit, tenant

    def append(self, event_type: str, actor: str, payload: dict) -> dict:
        return self._audit.append(event_type, actor, payload, tenant=self._tenant)

    def verify_chain(self):
        return self._audit.verify_chain()


def _split_roles(value: Optional[str]) -> list[str]:
    return [r.strip() for r in (value or "").split(",") if r.strip()]


def find_unguarded_tools(server: MCPServer) -> list[str]:
    """Names of registered tools that have no guard, or whose declared guard does not exist or is not enforced."""
    guards: Mapping[str, ToolGuard] = getattr(server, "sovereign_guards", {})
    app = getattr(server, "sovereign_app", None)
    auth_dep = getattr(getattr(app, "state", None), "auth_dependency", None)
    routes = [r for r in getattr(app, "routes", []) if isinstance(r, APIRoute)]
    bad: list[str] = []
    for tool in server._tool_manager.list_tools():
        guard = guards.get(tool.name)
        if guard is None:
            bad.append(tool.name)
        elif guard.kind == "okf-guard":
            if not hasattr(server, "sovereign_okf"):
                bad.append(tool.name)
        elif guard.kind == "http-route":
            method, _, path = guard.target.partition(" ")
            ok = auth_dep is not None and any(
                r.path == path and method in (r.methods or set()) and _route_has_dependency(r, auth_dep)
                for r in routes
            )
            if not ok:
                bad.append(tool.name)
        else:
            bad.append(tool.name)
    return bad


def build_server(
    settings: Optional[Settings] = None,
    *,
    audit_path: Optional[str] = None,
    db_path: Optional[str] = None,
    bundles: Optional[Mapping[str, Any]] = None,
    token: Optional[str] = None,
    subject: Optional[str] = None,
    roles: Any = None,
    token_verifier: Optional[TokenVerifier] = None,
    repo_root: Optional[Path] = None,
    clock: Optional[Callable[[], datetime]] = None,
) -> MCPServer:
    """Build the MCP server. Refuses (``ConfigurationError``) unless a credential mechanism is configured.

    ``bundles`` maps a tenant id to the OKF bundle directory that tenant may read.
    """
    cfg = settings or Settings()
    app = create_app(
        audit_path=audit_path, db_path=db_path, settings=cfg, token_verifier=token_verifier, repo_root=repo_root
    )
    state = app.state
    oidc = state.token_verifier is not None

    if oidc:
        if not token or not token.strip():
            raise ConfigurationError(f"Refusing to start: OIDC is configured but {ENV_TOKEN} is not set")
        fixed_headers = {"Authorization": f"Bearer {token.strip()}"}
    elif cfg.dev_headers_enabled:
        role_list = roles if isinstance(roles, (list, tuple)) else _split_roles(roles)
        fixed_headers = {"X-Subject": subject or "anonymous", "X-Roles": ",".join(role_list)}
        if cfg.api_key:
            fixed_headers["X-API-Key"] = cfg.api_key
    else:
        raise ConfigurationError(
            "Refusing to start: no credential mechanism. Configure OIDC (SOVEREIGN_OIDC_ISSUER plus "
            f"{ENV_TOKEN}) or the dev double lock (SOVEREIGN_ENV=dev and SOVEREIGN_ALLOW_DEV_HEADERS=1)"
        )

    now = clock or (lambda: datetime.now(timezone.utc))
    audit = state.audit

    okf_guards: dict[str, OKFGuard] = {}
    for tenant, path in (bundles or {}).items():
        if not isinstance(tenant, str) or not TENANT_ID_PATTERN.match(tenant):
            raise ConfigurationError(f"Refusing to start: invalid tenant id in {ENV_BUNDLES}: {tenant!r}")
        okf_guards[tenant] = OKFGuard(load_bundle(path), audit=_TenantAudit(audit, tenant))

    # httpx logs every request URL at INFO, which would put entity ids into process logs.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://mcp.invalid")

    def authenticate() -> Principal:
        try:
            return state.resolve_principal(
                fixed_headers.get("Authorization"),
                fixed_headers.get("X-API-Key"),
                fixed_headers.get("X-Subject"),
                fixed_headers.get("X-Roles"),
                [],
            )
        except UnauthenticatedError:
            raise ToolError("unauthenticated") from None

    async def forward(method: str, path: str, **kw: Any) -> httpx.Response:
        return await http.request(method, path, headers=fixed_headers, **kw)

    def fail(resp: httpx.Response) -> ToolError:
        if resp.status_code == 401:
            return ToolError("unauthenticated")
        if resp.status_code in (400, 422):
            return ToolError("invalid arguments")
        return ToolError(f"request failed ({resp.status_code})")

    mcp = MCPServer("sovereign-graph")

    @mcp.tool(annotations=_READ_ONLY)
    async def check_answerable(
        model: dict[str, Any],
        metrics: list[str],
        dimensions: Optional[list[str]] = None,
        require_certified: bool = True,
        strict_joins: bool = False,
    ) -> dict[str, Any]:
        """Check whether a semantic model can answer the requested metrics and dimensions."""
        authenticate()
        resp = await forward(
            "POST",
            "/semantic/check-answerable",
            json={
                "model": model,
                "metrics": metrics,
                "dimensions": dimensions or [],
                "require_certified": require_certified,
                "strict_joins": strict_joins,
            },
        )
        if resp.status_code != 200:
            raise fail(resp)
        return resp.json()

    @mcp.tool(annotations=_READ_ONLY)
    async def okf_read_concept(
        concept_id: str,
        intent: Literal["read", "serve_value"] = "read",
        query: Optional[str] = None,
    ) -> dict[str, Any]:
        """Decide whether an OKF concept may be read or served (ALLOW, ESCALATE, REJECT, REFUSE).

        The concept is returned only on ALLOW. A concept without a human verified entry ESCALATEs.
        """
        principal = authenticate()
        guard = okf_guards.get(principal.tenant)
        valid = bool(_CONCEPT_ID.match(concept_id)) and len(query or "") <= 1000
        concept = None
        if guard is not None and valid:
            try:
                concept = guard.bundle.get(concept_id)
            except KeyError:
                concept = None
        if concept is None:
            audit.append(
                "okf.check",
                principal.subject,
                {
                    "concept_id": concept_id if valid else "<invalid>",
                    "roles": principal.roles,
                    "decision": None,
                    "found": False,
                },
                tenant=principal.tenant,
            )
            return dict(_NOT_FOUND)
        verdict = guard.check(
            concept.id,
            actor=principal.subject,
            roles=principal.roles,
            intent=Intent(intent),
            query=query,
            has_receipt=False,
            now=now(),
        )
        allowed = verdict.decision is Decision.ALLOW
        return {
            "found": True,
            "concept_id": verdict.concept_id,
            "decision": verdict.decision.value,
            "rule": verdict.rule,
            "reasons": list(verdict.reasons),
            "audit_hash": verdict.audit_hash,
            "concept": concept.to_summary(now()) if allowed else None,
            "evidence": verdict.evidence if allowed else None,
        }

    @mcp.tool(annotations=_READ_ONLY)
    async def entity_as_of(entity_id: str, valid_at: str, tx_at: Optional[str] = None) -> dict[str, Any]:
        """Read an entity as it was at ``valid_at`` (and optionally as known at ``tx_at``), ISO 8601."""
        authenticate()
        if not _ENTITY_ID.match(entity_id):
            raise ToolError("invalid arguments")
        params = {"valid_at": valid_at, **({"tx_at": tx_at} if tx_at else {})}
        resp = await forward("GET", f"/entities/{quote(entity_id, safe='')}/as-of", params=params)
        if resp.status_code == 200:
            return {"found": True, **resp.json()}
        if resp.status_code == 404:  # missing, other tenant, or REJECT: HTTP cannot tell them apart either
            return dict(_NOT_FOUND)
        if resp.status_code == 403:
            detail = resp.json().get("detail")
            if isinstance(detail, dict) and detail.get("decision") == "ESCALATE":
                return {"found": True, "entity_id": entity_id, "decision": "ESCALATE",
                        "reasons": detail.get("reasons", [])}
        raise fail(resp)

    @mcp.tool(annotations=_READ_ONLY)
    async def audit_verify() -> dict[str, Any]:
        """Verify the hash-chained audit log and return the chain status."""
        authenticate()
        resp = await forward("GET", "/audit/verify")
        if resp.status_code != 200:
            raise fail(resp)
        return resp.json()

    mcp.sovereign_app = app  # type: ignore[attr-defined]
    mcp.sovereign_okf = okf_guards  # type: ignore[attr-defined]
    mcp.sovereign_guards = dict(GUARDED_TOOLS)  # type: ignore[attr-defined]
    return mcp


def main() -> None:
    """Run the server over stdio. Credentials come from the process environment, never from tool arguments."""
    try:
        raw = os.environ.get(ENV_BUNDLES)
        bundles = json.loads(raw) if raw else {}
        if not isinstance(bundles, dict):
            raise ConfigurationError(f"Refusing to start: {ENV_BUNDLES} must be a JSON object of tenant to path")
        server = build_server(
            bundles=bundles,
            token=os.environ.get(ENV_TOKEN),
            subject=os.environ.get(ENV_SUBJECT),
            roles=os.environ.get(ENV_ROLES),
        )
    except (ConfigurationError, json.JSONDecodeError) as exc:
        print(str(exc) if isinstance(exc, ConfigurationError) else f"Refusing to start: {ENV_BUNDLES} is not JSON",
              file=sys.stderr)
        raise SystemExit(2) from None
    server.run("stdio")


if __name__ == "__main__":
    main()
