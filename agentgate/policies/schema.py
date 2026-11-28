"""Pydantic schemas for AgentGate unified content + action policies."""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field

ActionType = Literal["allow", "flag", "redact", "block"]
RiskLevel = Literal["low", "medium", "high"]
FailMode = Literal["fail_open", "fail_closed"]


class InjectionRule(BaseModel):
    threshold: float = 0.85
    action: ActionType = "block"


class PiiRule(BaseModel):
    entities: list[str] = Field(
        default_factory=lambda: [
            "PHONE_NUMBER",
            "EMAIL_ADDRESS",
            "IN_AADHAAR",
            "IN_PAN",
            "IN_GSTIN",
            "UPI_ID",
            "CREDIT_CARD",
        ]
    )
    action: ActionType = "redact"


class SecretsRule(BaseModel):
    action: ActionType = "block"


class InputContentPolicy(BaseModel):
    injection: InjectionRule = Field(default_factory=InjectionRule)
    max_length: int = 4000


class OutputContentPolicy(BaseModel):
    pii: PiiRule = Field(default_factory=PiiRule)
    secrets: SecretsRule = Field(default_factory=SecretsRule)


class ToolResultsPolicy(BaseModel):
    scan: bool = True
    injection_threshold: float = 0.70
    action: ActionType = "flag"


class ContentPolicy(BaseModel):
    input: InputContentPolicy = Field(default_factory=InputContentPolicy)
    output: OutputContentPolicy = Field(default_factory=OutputContentPolicy)
    tool_results: ToolResultsPolicy = Field(default_factory=ToolResultsPolicy)
    on_error: FailMode = "fail_open"


class ArgConstraint(BaseModel):
    enum: list[Any] | None = None
    min: float | None = None
    max: float | None = None
    domain_allowlist: list[str] | None = None
    max_length: int | None = None


class ApprovalConfig(BaseModel):
    via: list[str] = Field(default_factory=lambda: ["slack"])
    approvers: list[str] = Field(default_factory=lambda: ["owner"])
    timeout_s: int = 900


class ToolPolicy(BaseModel):
    allow: bool = False
    risk: RiskLevel = "medium"
    args: dict[str, ArgConstraint] = Field(default_factory=dict)
    approval: ApprovalConfig | None = None


class RateLimitConfig(BaseModel):
    calls_per_minute: int = 20
    calls_per_session: int = 100


class AgentPolicy(BaseModel):
    tools: dict[str, ToolPolicy] = Field(default_factory=dict)
    default: Literal["allow", "deny"] = "deny"
    rate_limit: RateLimitConfig = Field(default_factory=RateLimitConfig)


class PolicyDocument(BaseModel):
    name: str = "default-policy"
    version: int = 1
    content: ContentPolicy = Field(default_factory=ContentPolicy)
    agents: dict[str, AgentPolicy] = Field(default_factory=dict)
    on_gate_error: FailMode = "fail_closed"
