"""Shared FastAPI dependencies for auth, RBAC, policy loading, rate limits, and idempotency."""

from __future__ import annotations

from typing import Any, Callable
from fastapi import Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse

from agentgate.policies.engine import merge_policies
from agentgate.policies.schema import PolicyDocument


def error_response(status_code: int, code: str, message: str, retry_after: int | None = None) -> JSONResponse:
    err: dict[str, Any] = {"code": code, "message": message}
    if retry_after is not None:
        err["retry_after"] = retry_after
    headers = {"Retry-After": str(retry_after)} if retry_after is not None else None
    return JSONResponse(status_code=status_code, content={"error": err}, headers=headers)


def require_auth(request: Request, authorization: str | None = Header(default=None)) -> dict[str, Any]:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail={"code": "unauthorized", "message": "Missing Bearer API key"})
    raw_key = authorization.split(" ", 1)[1].strip()
    key_rec = request.app.state.db.authenticate_key(raw_key)
    if key_rec:
        return key_rec
    oauth_rec = request.app.state.oauth.authenticate_bearer(raw_key)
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


def load_policy(request: Request, tenant_id: str, policy_name: str = "default") -> PolicyDocument:
    rec = request.app.state.db.get_policy(tenant_id, policy_name)
    if not rec:
        return PolicyDocument(name=policy_name)
    return merge_policies(rec["document"])


def check_idempotency(request: Request, tenant_id: str, idem_key: str | None) -> JSONResponse | None:
    if not idem_key:
        return None
    cached = request.app.state.db.get_idempotency(tenant_id, idem_key, request.method, request.url.path)
    if cached:
        return JSONResponse(status_code=cached["status_code"], content=cached["body"])
    return None


def save_idempotency(request: Request, tenant_id: str, idem_key: str | None, status_code: int, body: Any) -> None:
    if idem_key:
        request.app.state.db.save_idempotency(tenant_id, idem_key, request.method, request.url.path, status_code, body)


def enforce_scan_rate(request: Request, tenant_id: str) -> None:
    ok, _ = request.app.state.scan_limiter.check_and_record(
        tenant_id, "__scan__", request.app.state.scan_rate_limit_per_min, 100_000
    )
    if not ok:
        raise HTTPException(
            status_code=429,
            detail={"code": "rate_limited", "message": "Scan rate limit exceeded", "retry_after": 60},
        )
