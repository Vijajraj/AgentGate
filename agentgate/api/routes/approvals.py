"""Human-in-the-loop approval API and one-tap responsive UI routes."""

from __future__ import annotations

import html
from typing import Any
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse

from agentgate.api.deps import error_response, require_role
from agentgate.api.schemas import ApprovalDecisionRequest

router = APIRouter(tags=["approvals"])


@router.get("/v1/approvals")
async def list_approvals(
    request: Request,
    status: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    auth: dict[str, Any] = Depends(require_role("admin", "operator", "readonly")),
) -> dict[str, Any]:
    all_rows = request.app.state.db.list_approvals(auth["tenant_id"], status=status)
    page = all_rows[offset : offset + limit]
    next_offset = offset + limit if (offset + limit) < len(all_rows) else None
    return {"approvals": page, "total": len(all_rows), "limit": limit, "offset": offset, "next_offset": next_offset}


@router.post("/v1/approvals/{approval_id}/decision")
async def decide_approval(
    approval_id: str,
    body: ApprovalDecisionRequest,
    request: Request,
    auth: dict[str, Any] = Depends(require_role("admin", "operator")),
) -> dict[str, Any]:
    res = request.app.state.approvals.decide_by_id(
        auth["tenant_id"], approval_id, body.decision, decided_by=body.decided_by, note=body.note
    )
    if not res:
        raise HTTPException(status_code=404, detail={"code": "invalid_request", "message": "Approval not found"})
    if res.get("already_decided"):
        raise HTTPException(status_code=409, detail={"code": "invalid_request", "message": f"Approval already {res['status']}"})
    return res


@router.get("/a/{signed_token}", response_class=HTMLResponse)
async def approval_page(signed_token: str, request: Request) -> HTMLResponse:
    aid = request.app.state.approvals.resolve_token(signed_token)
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


@router.post("/a/{signed_token}")
async def approval_submit(signed_token: str, request: Request) -> JSONResponse:
    ctype = request.headers.get("content-type", "")
    if "application/json" in ctype:
        data = await request.json()
        decision = data.get("decision", "deny")
    else:
        form = await request.form()
        decision = str(form.get("decision", "deny"))
    if decision not in ("approve", "deny"):
        return error_response(400, "invalid_request", "Decision must be approve or deny")
    res = request.app.state.approvals.decide_by_token(signed_token, decision, decided_by="one_tap_link")
    if not res:
        return error_response(400, "invalid_request", "Invalid or expired approval token")
    if res.get("already_decided"):
        return error_response(409, "invalid_request", f"Approval already {res['status']}")
    return JSONResponse(status_code=200, content={"id": res["id"], "status": res["status"]})
