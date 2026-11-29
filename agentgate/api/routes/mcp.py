"""MCP proxy and upstream registry endpoints."""

from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse

from agentgate.api.deps import check_idempotency, load_policy, require_role, save_idempotency
from agentgate.api.schemas import UpstreamCreateRequest

router = APIRouter(tags=["mcp"])


@router.post("/mcp/{agent_id}")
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
    cached = check_idempotency(request, auth["tenant_id"], idempotency_key)
    if cached:
        return cached
    try:
        rpc_payload = await request.json()
        policy = load_policy(request, auth["tenant_id"], x_policy_name)
        res = await request.app.state.gateway.handle_mcp_request(
            tenant_id=auth["tenant_id"],
            agent_id=agent_id,
            rpc_payload=rpc_payload,
            policy=policy,
            session_id=x_session_id or mcp_session_id,
            approval_id=x_approval_id,
        )
        if res is None:
            return JSONResponse(status_code=202, content={"accepted": True})
        save_idempotency(request, auth["tenant_id"], idempotency_key, 200, res)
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


@router.post("/v1/upstreams")
async def create_upstream(
    body: UpstreamCreateRequest,
    request: Request,
    auth: dict[str, Any] = Depends(require_role("admin")),
) -> dict[str, Any]:
    return request.app.state.gateway.register_upstream(auth["tenant_id"], body.name, body.url, body.auth_header)


@router.get("/v1/upstreams")
async def list_upstreams(
    request: Request,
    auth: dict[str, Any] = Depends(require_role("admin", "operator", "readonly")),
) -> dict[str, Any]:
    return {"upstreams": request.app.state.db.list_upstreams(auth["tenant_id"])}


@router.post("/v1/upstreams/{upstream_id}/refresh")
async def refresh_upstream(
    upstream_id: str,
    request: Request,
    auth: dict[str, Any] = Depends(require_role("admin", "operator")),
) -> dict[str, Any]:
    try:
        return await request.app.state.gateway.refresh_upstream(auth["tenant_id"], upstream_id)
    except KeyError:
        raise HTTPException(status_code=404, detail={"code": "invalid_request", "message": "Upstream not found"})


@router.post("/v1/upstreams/{upstream_id}/tools/{tool_name}/approve")
async def approve_tool(
    upstream_id: str,
    tool_name: str,
    request: Request,
    auth: dict[str, Any] = Depends(require_role("admin")),
) -> dict[str, Any]:
    if not request.app.state.db.approve_quarantined_tool(auth["tenant_id"], upstream_id, tool_name):
        raise HTTPException(status_code=404, detail={"code": "invalid_request", "message": "Tool not found"})
    return {"status": "approved", "tool_name": tool_name}


@router.delete("/v1/upstreams/{upstream_id}")
async def delete_upstream(
    upstream_id: str,
    request: Request,
    auth: dict[str, Any] = Depends(require_role("admin")),
) -> dict[str, Any]:
    if not request.app.state.db.delete_upstream(auth["tenant_id"], upstream_id):
        raise HTTPException(status_code=404, detail={"code": "invalid_request", "message": "Upstream not found"})
    return {"deleted": True}
