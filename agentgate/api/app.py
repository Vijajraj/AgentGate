"""FastAPI application factory wiring AgentGate services and routers."""

from __future__ import annotations

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from agentgate.api.deps import error_response
from agentgate.api.routes import admin, approvals as approvals_routes, mcp, scans
from agentgate.approvals.service import ApprovalService
from agentgate.config import Settings, get_settings
from agentgate.detectors.guard import ContentGuard
from agentgate.gateway.mcp_proxy import McpGateway
from agentgate.gateway.oauth import OAuthService
from agentgate.gateway.rate_limit import RateLimiter
from agentgate.storage.db import Database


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
    approvals_svc = ApprovalService(db=db, token_secret=cfg.token_secret, webhook_transport=webhook_transport)
    oauth = OAuthService(db=db)
    gateway = McpGateway(
        db=db,
        guard=guard,
        approvals=approvals_svc,
        rate_limiter=RateLimiter(),
        master_key=cfg.master_key,
        http_transport=upstream_transport,
    )

    app = FastAPI(title="AgentGate", version="0.2.0")
    app.state.db = db
    app.state.guard = guard
    app.state.approvals = approvals_svc
    app.state.gateway = gateway
    app.state.oauth = oauth
    app.state.scan_limiter = RateLimiter()
    app.state.scan_rate_limit_per_min = scan_rate_limit_per_min

    @app.exception_handler(HTTPException)
    async def http_exc_handler(_req: Request, exc: HTTPException) -> JSONResponse:
        detail = exc.detail
        if isinstance(detail, dict) and "code" in detail:
            return error_response(exc.status_code, detail["code"], detail.get("message", ""), detail.get("retry_after"))
        return error_response(exc.status_code, "invalid_request", str(detail))

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz() -> dict[str, str]:
        return {"status": "ready"}

    app.include_router(scans.router)
    app.include_router(mcp.router)
    app.include_router(approvals_routes.router)
    app.include_router(admin.router)
    return app


app = create_app()
