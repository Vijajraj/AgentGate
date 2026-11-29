"""FastAPI application exposing Content Guard, MCP Action Gate, Approvals, OAuth 2.1, and Management APIs."""

from __future__ import annotations

import html
from typing import Any, Callable, Literal

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from agentgate.approvals.service import ApprovalService
from agentgate.config import Settings, get_settings
from agentgate.detectors.guard import ContentGuard
from agentgate.gateway.mcp_proxy import McpGateway
from agentgate.gateway.oauth import OAuthService
from agentgate.gateway.rate_limit import RateLimiter
from agentgate.policies.engine import merge_policies
from agentgate.policies.schema import PolicyDocument
from agentgate.security import generate_api_key, hash_secret
from agentgate.storage.db import Database


class ScanTextRequest(BaseModel):
    text: str
    policy_name: str = "default"


class ScanToolCallRequest(BaseModel):
    agent_id: str
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    session_id: str | None = None
    policy_name: str = "default"
    approval_id: str | None = None


class UpstreamCreateRequest(BaseModel):
    name: str
    url: str
    auth_header: str | None = None


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approve", "deny"]
    note: str = ""
    decided_by: str = "owner"


class CreateKeyRequest(BaseModel):
    name: str
    agent_id: str | None = None
    role: Literal["admin", "operator", "agent", "readonly"] = "admin"


class CreateTenantRequest(BaseModel):
    name: str
    tier: Literal["free", "pro", "agency"] = "free"


class CreateWebhookRequest(BaseModel):
    url: str
    events: list[str]


class OAuthAuthorizeRequest(BaseModel):
    client_id: str
    code_challenge: str
    scope: str = "mcp:tools"
    role: Literal["admin", "operator", "agent", "readonly"] = "agent"


class OAuthTokenRequest(BaseModel):
    grant_type: Literal["authorization_code", "refresh_token"]
    client_id: str
    code: str | None = None
    code_verifier: str | None = None
    refresh_token: str | None = None


def _error_response(status_code: int, code: str, message: str, retry_after: int | None = None) -> JSONResponse:
    err: dict[str, Any] = {"code": code, "message": message}
    if retry_after is not None:
        err["retry_after"] = retry_after
    headers = {"Retry-After": str(retry_after)} if retry_after is not None else None
    return JSONResponse(status_code=status_code, content={"error": err}, headers=headers)


def create_app(
    settings: Settings | None = None,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
    webhook_transport: httpx.BaseTransport | None = None,
    scan_rate_limit_per_min: int = 120,
) -> FastAPI:
    cfg = settings or get_settings()
    db = Database(cfg.db_path)
    db.ensure_default_tenant_and_key(cfg.bootstrap_admin_key)

    guard = ContentGuard()
    approvals = ApprovalService(db=db, token_secret=cfg.token_secret, webhook_transport=webhook_transport)
    rate_limiter = RateLimiter()
    scan_limiter = RateLimiter()
    oauth = OAuthService(db=db)
    gateway = McpGateway(
        db=db,
        guard=guard,
        approvals=approvals,
        rate_limiter=rate_limiter,
        master_key=cfg.master_key,
        http_transport=upstream_transport,
    )

    app = FastAPI(title="AgentGate", version="0.2.0")
    app.state.db = db
    app.state.guard = guard
    app.state.approvals = approvals
    app.state.gateway = gateway
    app.state.oauth = oauth

    @app.exception_handler(HTTPException)
    async def http_exc_handler(_req: Request, exc: HTTPException) -> JSONResponse:
        detail = exc.detail
        if isinstance(detail, dict) and "code" in detail:
            return _error_response(exc.status_code, detail["code"], detail.get("message", ""), detail.get("retry_after"))
        return _error_response(exc.status_code, "invalid_request", str(detail))

    def require_auth(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail={"code": "unauthorized", "message": "Missing Bearer API key"})
        raw_key = authorization.split(" ", 1)[1].strip()
        key_rec = db.authenticate_key(raw_key)
        if key_rec:
            return key_rec
        oauth_rec = oauth.authenticate_bearer(raw_key)
        if oauth_rec:
            return oauth_rec
        raise HTTPException(status_code=401, detail={"code": "unauthorized", "message": "Invalid or expired credentials"})

    def require_role(*allowed_roles: str) -> Callable[..., dict[str, Any]]:
        def _dep(auth: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
            role = auth.get("role", "admin")
            if role not in allowed_roles:
                raise HTTPException(
                    status_code=403,
                    detail={"code": "forbidden", "message": f"Role '{role}' cannot perform this action"},
                )
            return auth

        return _dep

    def load_policy(tenant_id: str, policy_name: str = "default") -> PolicyDocument:
        rec = db.get_policy(tenant_id, policy_name)
        if not rec:
            return PolicyDocument(name=policy_name)
        return merge_policies(rec["document"])

    def _check_idempotency(tenant_id: str, idem_key: str | None, request: Request) -> JSONResponse | None:
        if not idem_key:
            return None
        cached = db.get_idempotency(tenant_id, idem_key, request.method, request.url.path)
        if cached:
            return JSONResponse(status_code=cached["status_code"], content=cached["body"])
        return None

    def _save_idempotency(tenant_id: str, idem_key: str | None, request: Request, status_code: int, body: Any) -> None:
        if idem_key:
            db.save_idempotency(tenant_id, idem_key, request.method, request.url.path, status_code, body)

    def _enforce_scan_rate(tenant_id: str) -> None:
        ok, _ = scan_limiter.check_and_record(tenant_id, "__scan__", scan_rate_limit_per_min, 100_000)
        if not ok:
            raise HTTPException(
                status_code=429,
                detail={"code": "rate_limited", "message": "Scan rate limit exceeded", "retry_after": 60},
            )

    # ---- Health probes ----
    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz() -> dict[str, str]:
        return {"status": "ready"}

    # ---- OAuth 2.1 ----
    @app.post("/oauth/authorize")
    async def oauth_authorize(
        body: OAuthAuthorizeRequest,
        auth: dict[str, Any] = Depends(require_role("admin", "operator")),
    ) -> dict[str, str]:
        code = oauth.issue_authorization_code(
            tenant_id=auth["tenant_id"],
            client_id=body.client_id,
            code_challenge=body.code_challenge,
            scope=body.scope,
            role=body.role,
        )
        return {"code": code}

    @app.post("/oauth/token")
    async def oauth_token(body: OAuthTokenRequest) -> dict[str, Any]:
        try:
            if body.grant_type == "authorization_code":
                if not body.code or not body.code_verifier:
                    raise ValueError("missing_code_or_verifier")
                return oauth.exchange_code(body.code, body.client_id, body.code_verifier)
            if not body.refresh_token:
                raise ValueError("missing_refresh_token")
            return oauth.refresh_access_token(body.refresh_token, body.client_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail={"code": "invalid_request", "message": str(exc)})

    # ---- Content Guard ----
    @app.post("/v1/scan/input")
    async def scan_input(
        body: ScanTextRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None),
        auth: dict[str, Any] = Depends(require_role("admin", "operator", "agent")),
    ) -> JSONResponse:
        _enforce_scan_rate(auth["tenant_id"])
        cached = _check_idempotency(auth["tenant_id"], idempotency_key, request)
        if cached:
            return cached
        policy = load_policy(auth["tenant_id"], body.policy_name)
        try:
            res = guard.scan_input(body.text, policy)
            db.record_scan(res["scan_id"], auth["tenant_id"], "input", res["verdict"], res["reasons"], res["latency_ms"])
        except Exception as exc:
            if policy.content.on_error == "fail_closed":
                raise HTTPException(status_code=500, detail={"code": "internal", "message": str(exc)})
            res = {"scan_id": "scn_failopen", "verdict": "allow", "reasons": ["fail_open"], "redacted_text": body.text, "latency_ms": 0.0}
        _save_idempotency(auth["tenant_id"], idempotency_key, request, 200, res)
        return JSONResponse(status_code=200, content=res)

    @app.post("/v1/scan/output")
    async def scan_output(
        body: ScanTextRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None),
        auth: dict[str, Any] = Depends(require_role("admin", "operator", "agent")),
    ) -> JSONResponse:
        _enforce_scan_rate(auth["tenant_id"])
        cached = _check_idempotency(auth["tenant_id"], idempotency_key, request)
        if cached:
            return cached
        policy = load_policy(auth["tenant_id"], body.policy_name)
        try:
            res = guard.scan_output(body.text, policy)
            db.record_scan(res["scan_id"], auth["tenant_id"], "output", res["verdict"], res["reasons"], res["latency_ms"])
        except Exception as exc:
            if policy.content.on_error == "fail_closed":
                raise HTTPException(status_code=500, detail={"code": "internal", "message": str(exc)})
            res = {"scan_id": "scn_failopen", "verdict": "allow", "reasons": ["fail_open"], "redacted_text": body.text, "latency_ms": 0.0}
        _save_idempotency(auth["tenant_id"], idempotency_key, request, 200, res)
        return JSONResponse(status_code=200, content=res)

    @app.post("/v1/scan/tool-call")
    async def scan_tool_call(
        body: ScanToolCallRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None),
        auth: dict[str, Any] = Depends(require_role("admin", "operator", "agent")),
    ) -> JSONResponse:
        cached = _check_idempotency(auth["tenant_id"], idempotency_key, request)
        if cached:
            return cached
        policy = load_policy(auth["tenant_id"], body.policy_name)
        res = gateway.evaluate_tool_call(
            tenant_id=auth["tenant_id"],
            agent_id=body.agent_id,
            tool_name=body.tool_name,
            arguments=body.arguments,
            policy=policy,
            session_id=body.session_id,
            approval_id=body.approval_id,
        )
        _save_idempotency(auth["tenant_id"], idempotency_key, request, 200, res)
        return JSONResponse(status_code=200, content=res)

    # ---- MCP Action Gate ----
    @app.post("/mcp/{agent_id}")
    async def mcp_proxy(
        agent_id: str,
        request: Request,
        auth: dict[str, Any] = Depends(require_role("admin", "operator", "agent")),
        x_policy_name: str = Header(default="default"),
        x_session_id: str | None = Header(default=None),
        mcp_session_id: str | None = Header(default=None),
        x_approval_id: str | None = Header(default=None),
        idempotency_key: str | None = Header(default=None),
    ) -> JSONResponse:
        cached = _check_idempotency(auth["tenant_id"], idempotency_key, request)
        if cached:
            return cached
        try:
            rpc_payload = await request.json()
            policy = load_policy(auth["tenant_id"], x_policy_name)
            res = await gateway.handle_mcp_request(
                tenant_id=auth["tenant_id"],
                agent_id=agent_id,
                rpc_payload=rpc_payload,
                policy=policy,
                session_id=x_session_id or mcp_session_id,
                approval_id=x_approval_id,
            )
            if res is None:
                return JSONResponse(status_code=202, content={"accepted": True})
            _save_idempotency(auth["tenant_id"], idempotency_key, request, 200, res)
            headers = {"Mcp-Session-Id": mcp_session_id} if mcp_session_id else None
            return JSONResponse(status_code=200, content=res, headers=headers)
        except Exception as exc:
            return JSONResponse(
                status_code=200,
                content={
                    "jsonrpc": "2.0",
                    "id": None,
                    "result": {"isError": True, "content": [{"type": "text", "text": f"AgentGate fail-closed: {exc}"}]},
                },
            )

    # ---- Upstream Registry ----
    @app.post("/v1/upstreams")
    async def create_upstream(
        body: UpstreamCreateRequest,
        auth: dict[str, Any] = Depends(require_role("admin")),
    ) -> dict[str, Any]:
        return gateway.register_upstream(auth["tenant_id"], body.name, body.url, body.auth_header)

    @app.get("/v1/upstreams")
    async def list_upstreams(auth: dict[str, Any] = Depends(require_role("admin", "operator", "readonly"))) -> dict[str, Any]:
        return {"upstreams": db.list_upstreams(auth["tenant_id"])}

    @app.post("/v1/upstreams/{upstream_id}/refresh")
    async def refresh_upstream(upstream_id: str, auth: dict[str, Any] = Depends(require_role("admin", "operator"))) -> dict[str, Any]:
        try:
            return await gateway.refresh_upstream(auth["tenant_id"], upstream_id)
        except KeyError:
            raise HTTPException(status_code=404, detail={"code": "invalid_request", "message": "Upstream not found"})

    @app.post("/v1/upstreams/{upstream_id}/tools/{tool_name}/approve")
    async def approve_tool(upstream_id: str, tool_name: str, auth: dict[str, Any] = Depends(require_role("admin"))) -> dict[str, Any]:
        ok = db.approve_quarantined_tool(auth["tenant_id"], upstream_id, tool_name)
        if not ok:
            raise HTTPException(status_code=404, detail={"code": "invalid_request", "message": "Tool not found"})
        return {"status": "approved", "tool_name": tool_name}

    @app.delete("/v1/upstreams/{upstream_id}")
    async def delete_upstream(upstream_id: str, auth: dict[str, Any] = Depends(require_role("admin"))) -> dict[str, Any]:
        ok = db.delete_upstream(auth["tenant_id"], upstream_id)
        if not ok:
            raise HTTPException(status_code=404, detail={"code": "invalid_request", "message": "Upstream not found"})
        return {"deleted": True}

    # ---- Approvals ----
    @app.get("/v1/approvals")
    async def list_approvals(
        status: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        auth: dict[str, Any] = Depends(require_role("admin", "operator", "readonly")),
    ) -> dict[str, Any]:
        all_rows = db.list_approvals(auth["tenant_id"], status=status)
        page = all_rows[offset : offset + limit]
        next_offset = offset + limit if (offset + limit) < len(all_rows) else None
        return {"approvals": page, "total": len(all_rows), "limit": limit, "offset": offset, "next_offset": next_offset}

    @app.post("/v1/approvals/{approval_id}/decision")
    async def decide_approval(
        approval_id: str,
        body: ApprovalDecisionRequest,
        auth: dict[str, Any] = Depends(require_role("admin", "operator")),
    ) -> dict[str, Any]:
        res = approvals.decide_by_id(auth["tenant_id"], approval_id, body.decision, decided_by=body.decided_by, note=body.note)
        if not res:
            raise HTTPException(status_code=404, detail={"code": "invalid_request", "message": "Approval not found"})
        if res.get("already_decided"):
            raise HTTPException(status_code=409, detail={"code": "invalid_request", "message": f"Approval already {res['status']}"})
        return res

    @app.get("/a/{signed_token}", response_class=HTMLResponse)
    async def approval_page(signed_token: str) -> HTMLResponse:
        aid = approvals.resolve_token(signed_token)
        if not aid:
            return HTMLResponse("<h1>Invalid or expired approval link</h1>", status_code=400)
        safe_token = html.escape(signed_token, quote=True)
        safe_aid = html.escape(aid)
        return HTMLResponse(
            f"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
            <style>
              :root {{ color-scheme: light dark; --bg:#ffffff; --fg:#111827; --card:#f9fafb; --border:#e5e7eb; }}
              @media (prefers-color-scheme: dark) {{ :root {{ --bg:#0f172a; --fg:#f8fafc; --card:#1e293b; --border:#334155; }} }}
              body {{ font-family:system-ui,sans-serif; background:var(--bg); color:var(--fg); max-width:480px; margin:32px auto; padding:16px; }}
              .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:20px; }}
              button {{ padding:10px 20px; border:0; border-radius:8px; color:#fff; cursor:pointer; font-weight:600; }}
              .approve {{ background:#16a34a; }} .deny {{ background:#dc2626; margin-left:8px; }}
            </style></head>
            <body><div class="card">
            <h2>AgentGate Approval Request</h2>
            <p>Approval ID: <code>{safe_aid}</code></p>
            <form method="post" action="/a/{safe_token}">
              <button class="approve" name="decision" value="approve">Approve</button>
              <button class="deny" name="decision" value="deny">Deny</button>
            </form></div></body></html>"""
        )

    @app.post("/a/{signed_token}")
    async def approval_submit(signed_token: str, request: Request) -> JSONResponse:
        ctype = request.headers.get("content-type", "")
        if "application/json" in ctype:
            data = await request.json()
            decision = data.get("decision", "deny")
        else:
            form = await request.form()
            decision = str(form.get("decision", "deny"))
        if decision not in ("approve", "deny"):
            return _error_response(400, "invalid_request", "Decision must be approve or deny")
        res = approvals.decide_by_token(signed_token, decision, decided_by="one_tap_link")
        if not res:
            return _error_response(400, "invalid_request", "Invalid or expired approval token")
        if res.get("already_decided"):
            return _error_response(409, "invalid_request", f"Approval already {res['status']}")
        return JSONResponse(status_code=200, content={"id": res["id"], "status": res["status"]})

    # ---- Management & Multi-tenancy ----
    @app.post("/v1/tenants")
    async def create_tenant(body: CreateTenantRequest, auth: dict[str, Any] = Depends(require_role("admin"))) -> dict[str, Any]:
        tenant = db.create_tenant(body.name, body.tier)
        raw, prefix, khash = generate_api_key()
        db.create_api_key(tenant["id"], "tenant-admin", prefix, khash, role="admin")
        tenant["api_key"] = raw
        return tenant

    @app.post("/v1/keys")
    async def create_key(body: CreateKeyRequest, auth: dict[str, Any] = Depends(require_role("admin"))) -> dict[str, Any]:
        raw, prefix, khash = generate_api_key()
        rec = db.create_api_key(auth["tenant_id"], body.name, prefix, khash, agent_id=body.agent_id, role=body.role)
        rec["api_key"] = raw
        return rec

    @app.delete("/v1/keys/{key_id}")
    async def delete_key(key_id: str, auth: dict[str, Any] = Depends(require_role("admin"))) -> dict[str, Any]:
        if not db.revoke_api_key(auth["tenant_id"], key_id):
            raise HTTPException(status_code=404, detail={"code": "invalid_request", "message": "Key not found"})
        return {"revoked": True}

    @app.get("/v1/policies/{name}")
    async def get_policy_endpoint(name: str, auth: dict[str, Any] = Depends(require_role("admin", "operator", "readonly"))) -> dict[str, Any]:
        pol = db.get_policy(auth["tenant_id"], name)
        if not pol:
            return {"name": name, "document": PolicyDocument(name=name).model_dump()}
        return pol

    @app.put("/v1/policies/{name}")
    async def put_policy_endpoint(name: str, document: dict[str, Any], auth: dict[str, Any] = Depends(require_role("admin"))) -> dict[str, Any]:
        document["name"] = name
        validated = PolicyDocument.model_validate(document).model_dump()
        return db.upsert_policy(auth["tenant_id"], name, validated)

    @app.get("/v1/audit")
    async def get_audit(
        agent_id: str | None = Query(default=None),
        tool_name: str | None = Query(default=None),
        verdict: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        auth: dict[str, Any] = Depends(require_role("admin", "operator", "readonly")),
    ) -> dict[str, Any]:
        items, total = db.query_audit_paginated(
            auth["tenant_id"], agent_id=agent_id, tool_name=tool_name, verdict=verdict, limit=limit, offset=offset
        )
        next_offset = offset + limit if (offset + limit) < total else None
        return {"tool_calls": items, "total": total, "limit": limit, "offset": offset, "next_offset": next_offset}

    @app.get("/v1/usage")
    async def get_usage(auth: dict[str, Any] = Depends(require_role("admin", "operator", "readonly"))) -> dict[str, Any]:
        return {"usage": db.get_usage(auth["tenant_id"])}

    @app.post("/v1/webhooks")
    async def create_webhook(body: CreateWebhookRequest, auth: dict[str, Any] = Depends(require_role("admin"))) -> dict[str, Any]:
        return db.create_webhook(auth["tenant_id"], body.url, body.events, hash_secret(body.url))

    @app.get("/v1/webhooks/dlq")
    async def list_webhook_dlq(auth: dict[str, Any] = Depends(require_role("admin", "operator"))) -> dict[str, Any]:
        return {"deliveries": db.list_webhook_dlq(auth["tenant_id"])}

    @app.post("/v1/webhooks/dlq/{delivery_id}/replay")
    async def replay_webhook_dlq(delivery_id: str, auth: dict[str, Any] = Depends(require_role("admin", "operator"))) -> dict[str, Any]:
        res = approvals.replay_dlq(auth["tenant_id"], delivery_id)
        if not res:
            raise HTTPException(status_code=404, detail={"code": "invalid_request", "message": "Delivery not found"})
        return res

    return app


app = create_app()
