"""Management, OAuth 2.1, audit, usage, and webhook DLQ endpoints."""

from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Depends, HTTPException, Query, Request

from agentgate.api.deps import require_role
from agentgate.api.schemas import (
    CreateKeyRequest,
    CreateTenantRequest,
    CreateWebhookRequest,
    OAuthAuthorizeRequest,
    OAuthTokenRequest,
)
from agentgate.policies.schema import PolicyDocument
from agentgate.security import generate_api_key, hash_secret

router = APIRouter(tags=["admin"])


@router.post("/oauth/authorize")
async def oauth_authorize(
    body: OAuthAuthorizeRequest,
    request: Request,
    auth: dict[str, Any] = Depends(require_role("admin", "operator")),
) -> dict[str, str]:
    code = request.app.state.oauth.issue_authorization_code(
        tenant_id=auth["tenant_id"],
        client_id=body.client_id,
        code_challenge=body.code_challenge,
        scope=body.scope,
        role=body.role,
    )
    return {"code": code}


@router.post("/oauth/token")
async def oauth_token(body: OAuthTokenRequest, request: Request) -> dict[str, Any]:
    oauth = request.app.state.oauth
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


@router.post("/v1/tenants")
async def create_tenant(
    body: CreateTenantRequest,
    request: Request,
    auth: dict[str, Any] = Depends(require_role("admin")),
) -> dict[str, Any]:
    db = request.app.state.db
    tenant = db.create_tenant(body.name, body.tier)
    raw, prefix, khash = generate_api_key()
    db.create_api_key(tenant["id"], "tenant-admin", prefix, khash, role="admin")
    tenant["api_key"] = raw
    return tenant


@router.post("/v1/keys")
async def create_key(
    body: CreateKeyRequest,
    request: Request,
    auth: dict[str, Any] = Depends(require_role("admin")),
) -> dict[str, Any]:
    raw, prefix, khash = generate_api_key()
    rec = request.app.state.db.create_api_key(
        auth["tenant_id"], body.name, prefix, khash, agent_id=body.agent_id, role=body.role
    )
    rec["api_key"] = raw
    return rec


@router.delete("/v1/keys/{key_id}")
async def delete_key(
    key_id: str,
    request: Request,
    auth: dict[str, Any] = Depends(require_role("admin")),
) -> dict[str, Any]:
    if not request.app.state.db.revoke_api_key(auth["tenant_id"], key_id):
        raise HTTPException(status_code=404, detail={"code": "invalid_request", "message": "Key not found"})
    return {"revoked": True}


@router.get("/v1/policies/{name}")
async def get_policy_endpoint(
    name: str,
    request: Request,
    auth: dict[str, Any] = Depends(require_role("admin", "operator", "readonly")),
) -> dict[str, Any]:
    pol = request.app.state.db.get_policy(auth["tenant_id"], name)
    if not pol:
        return {"name": name, "document": PolicyDocument(name=name).model_dump()}
    return pol


@router.put("/v1/policies/{name}")
async def put_policy_endpoint(
    name: str,
    document: dict[str, Any],
    request: Request,
    auth: dict[str, Any] = Depends(require_role("admin")),
) -> dict[str, Any]:
    document["name"] = name
    validated = PolicyDocument.model_validate(document).model_dump()
    return request.app.state.db.upsert_policy(auth["tenant_id"], name, validated)


@router.get("/v1/audit")
async def get_audit(
    request: Request,
    agent_id: str | None = Query(default=None),
    tool_name: str | None = Query(default=None),
    verdict: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    auth: dict[str, Any] = Depends(require_role("admin", "operator", "readonly")),
) -> dict[str, Any]:
    items, total = request.app.state.db.query_audit_paginated(
        auth["tenant_id"], agent_id=agent_id, tool_name=tool_name, verdict=verdict, limit=limit, offset=offset
    )
    next_offset = offset + limit if (offset + limit) < total else None
    return {"tool_calls": items, "total": total, "limit": limit, "offset": offset, "next_offset": next_offset}


@router.get("/v1/usage")
async def get_usage(
    request: Request,
    auth: dict[str, Any] = Depends(require_role("admin", "operator", "readonly")),
) -> dict[str, Any]:
    return {"usage": request.app.state.db.get_usage(auth["tenant_id"])}


@router.post("/v1/webhooks")
async def create_webhook(
    body: CreateWebhookRequest,
    request: Request,
    auth: dict[str, Any] = Depends(require_role("admin")),
) -> dict[str, Any]:
    return request.app.state.db.create_webhook(auth["tenant_id"], body.url, body.events, hash_secret(body.url))


@router.get("/v1/webhooks/dlq")
async def list_webhook_dlq(
    request: Request,
    auth: dict[str, Any] = Depends(require_role("admin", "operator")),
) -> dict[str, Any]:
    return {"deliveries": request.app.state.db.list_webhook_dlq(auth["tenant_id"])}


@router.post("/v1/webhooks/dlq/{delivery_id}/replay")
async def replay_webhook_dlq(
    delivery_id: str,
    request: Request,
    auth: dict[str, Any] = Depends(require_role("admin", "operator")),
) -> dict[str, Any]:
    res = request.app.state.approvals.replay_dlq(auth["tenant_id"], delivery_id)
    if not res:
        raise HTTPException(status_code=404, detail={"code": "invalid_request", "message": "Delivery not found"})
    return res
