"""FastAPI application exposing Content Guard, MCP Action Gate, Approvals, and Management APIs."""

from __future__ import annotations

import html
from typing import Any, Literal

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from agentgate.approvals.service import ApprovalService
from agentgate.config import Settings, get_settings
from agentgate.detectors.guard import ContentGuard
from agentgate.gateway.mcp_proxy import McpGateway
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


class CreateWebhookRequest(BaseModel):
    url: str
    events: list[str]


def _error_response(status_code: int, code: str, message: str, retry_after: int | None = None) -> JSONResponse:
    err: dict[str, Any] = {"code": code, "message": message}
    if retry_after is not None:
        err["retry_after"] = retry_after
    return JSONResponse(status_code=status_code, content={"error": err})


def create_app(
    settings: Settings | None = None,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    cfg = settings or get_settings()
    db = Database(cfg.db_path)
    db.ensure_default_tenant_and_key(cfg.bootstrap_admin_key)

    guard = ContentGuard()
    approvals = ApprovalService(db=db, token_secret=cfg.token_secret)
    rate_limiter = RateLimiter()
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

    @app.exception_handler(HTTPException)
    async def http_exc_handler(_req: Request, exc: HTTPException) -> JSONResponse:
        detail = exc.detail
        if isinstance(detail, dict) and "code" in detail:
            return _error_response(exc.status_code, detail["code"], detail.get("message", ""))
        return _error_response(exc.status_code, "invalid_request", str(detail))

    def require_auth(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail={"code": "unauthorized", "message": "Missing Bearer API key"})
        raw_key = authorization.split(" ", 1)[1].strip()
        key_rec = db.authenticate_key(raw_key)
        if not key_rec:
            raise HTTPException(status_code=401, detail={"code": "unauthorized", "message": "Invalid API key"})
        return key_rec

    def load_policy(tenant_id: str, policy_name: str = "default") -> PolicyDocument:
        rec = db.get_policy(tenant_id, policy_name)
        if not rec:
            return PolicyDocument(name=policy_name)
        return merge_policies(rec["document"])

    # ---- Health probes ----
    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz() -> dict[str, str]:
        return {"status": "ready"}

    # ---- Content Guard ----
    @app.post("/v1/scan/input")
    async def scan_input(body: ScanTextRequest, auth: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
        policy = load_policy(auth["tenant_id"], body.policy_name)
        try:
            res = guard.scan_input(body.text, policy)
            db.record_scan(res["scan_id"], auth["tenant_id"], "input", res["verdict"], res["reasons"], res["latency_ms"])
            return res
        except Exception as exc:
            if policy.content.on_error == "fail_closed":
                raise HTTPException(status_code=500, detail={"code": "internal", "message": str(exc)})
            return {"scan_id": "scn_failopen", "verdict": "allow", "reasons": ["fail_open"], "redacted_text": body.text, "latency_ms": 0.0}

    @app.post("/v1/scan/output")
    async def scan_output(body: ScanTextRequest, auth: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
        policy = load_policy(auth["tenant_id"], body.policy_name)
        try:
            res = guard.scan_output(body.text, policy)
            db.record_scan(res["scan_id"], auth["tenant_id"], "output", res["verdict"], res["reasons"], res["latency_ms"])
            return res
        except Exception as exc:
            if policy.content.on_error == "fail_closed":
                raise HTTPException(status_code=500, detail={"code": "internal", "message": str(exc)})
            return {"scan_id": "scn_failopen", "verdict": "allow", "reasons": ["fail_open"], "redacted_text": body.text, "latency_ms": 0.0}

    @app.post("/v1/scan/tool-call")
    async def scan_tool_call(body: ScanToolCallRequest, auth: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
        policy = load_policy(auth["tenant_id"], body.policy_name)
        return gateway.evaluate_tool_call(
            tenant_id=auth["tenant_id"],
            agent_id=body.agent_id,
            tool_name=body.tool_name,
            arguments=body.arguments,
            policy=policy,
            session_id=body.session_id,
            approval_id=body.approval_id,
        )

    # ---- MCP Action Gate ----
    @app.post("/mcp/{agent_id}")
    async def mcp_proxy(
        agent_id: str,
        request: Request,
        auth: dict[str, Any] = Depends(require_auth),
        x_policy_name: str = Header(default="default"),
        x_session_id: str | None = Header(default=None),
        x_approval_id: str | None = Header(default=None),
    ) -> JSONResponse:
        try:
            rpc_payload = await request.json()
            policy = load_policy(auth["tenant_id"], x_policy_name)
            res = await gateway.handle_mcp_request(
                tenant_id=auth["tenant_id"],
                agent_id=agent_id,
                rpc_payload=rpc_payload,
                policy=policy,
                session_id=x_session_id,
                approval_id=x_approval_id,
            )
            return JSONResponse(status_code=200, content=res)
        except Exception as exc:
            # Action gate fails closed by default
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
    async def create_upstream(body: UpstreamCreateRequest, auth: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
        return gateway.register_upstream(auth["tenant_id"], body.name, body.url, body.auth_header)

    @app.get("/v1/upstreams")
    async def list_upstreams(auth: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
        return {"upstreams": db.list_upstreams(auth["tenant_id"])}

    @app.post("/v1/upstreams/{upstream_id}/refresh")
    async def refresh_upstream(upstream_id: str, auth: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
        try:
            return await gateway.refresh_upstream(auth["tenant_id"], upstream_id)
        except KeyError:
            raise HTTPException(status_code=404, detail={"code": "invalid_request", "message": "Upstream not found"})

    @app.post("/v1/upstreams/{upstream_id}/tools/{tool_name}/approve")
    async def approve_tool(upstream_id: str, tool_name: str, auth: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
        ok = db.approve_quarantined_tool(auth["tenant_id"], upstream_id, tool_name)
        if not ok:
            raise HTTPException(status_code=404, detail={"code": "invalid_request", "message": "Tool not found"})
        return {"status": "approved", "tool_name": tool_name}

    @app.delete("/v1/upstreams/{upstream_id}")
    async def delete_upstream(upstream_id: str, auth: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
        ok = db.delete_upstream(auth["tenant_id"], upstream_id)
        if not ok:
            raise HTTPException(status_code=404, detail={"code": "invalid_request", "message": "Upstream not found"})
        return {"deleted": True}

    # ---- Approvals ----
    @app.get("/v1/approvals")
    async def list_approvals(
        status: str | None = Query(default=None),
        auth: dict[str, Any] = Depends(require_auth),
    ) -> dict[str, Any]:
        return {"approvals": db.list_approvals(auth["tenant_id"], status=status)}

    @app.post("/v1/approvals/{approval_id}/decision")
    async def decide_approval(
        approval_id: str,
        body: ApprovalDecisionRequest,
        auth: dict[str, Any] = Depends(require_auth),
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
            f"""<!doctype html><html><body style="font-family:sans-serif;max-width:480px;margin:40px auto">
            <h2>AgentGate Approval Request</h2>
            <p>Approval ID: <code>{safe_aid}</code></p>
            <form method="post" action="/a/{safe_token}">
              <button name="decision" value="approve" style="padding:10px 20px;background:#16a34a;color:#fff;border:0;border-radius:6px">Approve</button>
              <button name="decision" value="deny" style="padding:10px 20px;background:#dc2626;color:#fff;border:0;border-radius:6px;margin-left:8px">Deny</button>
            </form></body></html>"""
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

    # ---- Management ----
    @app.post("/v1/keys")
    async def create_key(body: CreateKeyRequest, auth: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
        raw, prefix, khash = generate_api_key()
        rec = db.create_api_key(auth["tenant_id"], body.name, prefix, khash, agent_id=body.agent_id)
        rec["api_key"] = raw
        return rec

    @app.delete("/v1/keys/{key_id}")
    async def delete_key(key_id: str, auth: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
        if not db.revoke_api_key(auth["tenant_id"], key_id):
            raise HTTPException(status_code=404, detail={"code": "invalid_request", "message": "Key not found"})
        return {"revoked": True}

    @app.get("/v1/policies/{name}")
    async def get_policy_endpoint(name: str, auth: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
        pol = db.get_policy(auth["tenant_id"], name)
        if not pol:
            return {"name": name, "document": PolicyDocument(name=name).model_dump()}
        return pol

    @app.put("/v1/policies/{name}")
    async def put_policy_endpoint(name: str, document: dict[str, Any], auth: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
        document["name"] = name
        validated = PolicyDocument.model_validate(document).model_dump()
        return db.upsert_policy(auth["tenant_id"], name, validated)

    @app.get("/v1/audit")
    async def get_audit(
        agent_id: str | None = Query(default=None),
        tool_name: str | None = Query(default=None),
        verdict: str | None = Query(default=None),
        limit: int = Query(default=100, le=500),
        auth: dict[str, Any] = Depends(require_auth),
    ) -> dict[str, Any]:
        return {"tool_calls": db.query_audit(auth["tenant_id"], agent_id=agent_id, tool_name=tool_name, verdict=verdict, limit=limit)}

    @app.get("/v1/usage")
    async def get_usage(auth: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
        return {"usage": db.get_usage(auth["tenant_id"])}

    @app.post("/v1/webhooks")
    async def create_webhook(body: CreateWebhookRequest, auth: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
        return db.create_webhook(auth["tenant_id"], body.url, body.events, hash_secret(body.url))

    return app


app = create_app()
