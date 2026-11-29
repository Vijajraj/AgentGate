"""Pydantic request schemas for the AgentGate REST API."""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field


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
