"""Content Guard & stateless tool-call scan endpoints."""

from __future__ import annotations

from typing import Any, Literal
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse

from agentgate.api.deps import check_idempotency, enforce_scan_rate, load_policy, require_role, save_idempotency
from agentgate.api.schemas import ScanTextRequest, ScanToolCallRequest

router = APIRouter(tags=["scans"])


def _run_text_scan(
    request: Request,
    tenant_id: str,
    direction: Literal["input", "output"],
    body: ScanTextRequest,
    idempotency_key: str | None,
) -> JSONResponse:
    enforce_scan_rate(request, tenant_id)
    cached = check_idempotency(request, tenant_id, idempotency_key)
    if cached:
        return cached

    policy = load_policy(request, tenant_id, body.policy_name)
    guard = request.app.state.guard
    scanner = guard.scan_input if direction == "input" else guard.scan_output
    try:
        res = scanner(body.text, policy)
        request.app.state.db.record_scan(res["scan_id"], tenant_id, direction, res["verdict"], res["reasons"], res["latency_ms"])
    except Exception as exc:
        if policy.content.on_error == "fail_closed":
            raise HTTPException(status_code=500, detail={"code": "internal", "message": str(exc)})
        res = {"scan_id": "scn_failopen", "verdict": "allow", "reasons": ["fail_open"], "redacted_text": body.text, "latency_ms": 0.0}

    save_idempotency(request, tenant_id, idempotency_key, 200, res)
    return JSONResponse(status_code=200, content=res)


@router.post("/v1/scan/input")
async def scan_input(
    body: ScanTextRequest,
    request: Request,
    idempotency_key: str | None = Header(default=None),
    auth: dict[str, Any] = Depends(require_role("admin", "operator", "agent")),
) -> JSONResponse:
    return _run_text_scan(request, auth["tenant_id"], "input", body, idempotency_key)


@router.post("/v1/scan/output")
async def scan_output(
    body: ScanTextRequest,
    request: Request,
    idempotency_key: str | None = Header(default=None),
    auth: dict[str, Any] = Depends(require_role("admin", "operator", "agent")),
) -> JSONResponse:
    return _run_text_scan(request, auth["tenant_id"], "output", body, idempotency_key)


@router.post("/v1/scan/tool-call")
async def scan_tool_call(
    body: ScanToolCallRequest,
    request: Request,
    idempotency_key: str | None = Header(default=None),
    auth: dict[str, Any] = Depends(require_role("admin", "operator", "agent")),
) -> JSONResponse:
    cached = check_idempotency(request, auth["tenant_id"], idempotency_key)
    if cached:
        return cached
    policy = load_policy(request, auth["tenant_id"], body.policy_name)
    res = request.app.state.gateway.evaluate_tool_call(
        tenant_id=auth["tenant_id"],
        agent_id=body.agent_id,
        tool_name=body.tool_name,
        arguments=body.arguments,
        policy=policy,
        session_id=body.session_id,
        approval_id=body.approval_id,
    )
    save_idempotency(request, auth["tenant_id"], idempotency_key, 200, res)
    return JSONResponse(status_code=200, content=res)
