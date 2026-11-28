"""Approval workflow service: pending actions, signed single-use links, webhook alerts."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any

import httpx

from agentgate.security import hash_secret, sign_approval_token, verify_approval_token
from agentgate.storage.db import Database


class ApprovalService:
    def __init__(self, db: Database, token_secret: str) -> None:
        self.db = db
        self.token_secret = token_secret

    def request_approval(
        self,
        tenant_id: str,
        tool_call_id: str,
        agent_id: str,
        tool_name: str,
        args_redacted: dict[str, Any],
        risk_reason: str,
        timeout_s: int = 900,
    ) -> dict[str, Any]:
        # Create a placeholder approval first to get its ID, or sign after creation
        temp_hash = hash_secret(f"{tool_call_id}:{time.time()}")
        approval = self.db.create_approval(
            tenant_id=tenant_id,
            tool_call_id=tool_call_id,
            agent_id=agent_id,
            tool_name=tool_name,
            args_redacted=args_redacted,
            risk_reason=risk_reason,
            token_hash=temp_hash,
            timeout_s=timeout_s,
        )
        token = sign_approval_token(approval["id"], self.token_secret, ttl_s=timeout_s)
        approval["approval_token"] = token
        approval["approval_url"] = f"/a/{token}"
        self.emit_webhook(
            tenant_id,
            "approval.requested",
            {
                "approval_id": approval["id"],
                "agent_id": agent_id,
                "tool_name": tool_name,
                "args_redacted": args_redacted,
                "risk_reason": risk_reason,
                "approval_url": approval["approval_url"],
            },
        )
        return approval

    def decide_by_id(
        self,
        tenant_id: str,
        approval_id: str,
        decision: str,
        decided_by: str = "api",
        note: str = "",
    ) -> dict[str, Any] | None:
        return self.db.decide_approval(
            approval_id=approval_id,
            decision=decision,
            decided_by=decided_by,
            note=note,
            tenant_id=tenant_id,
        )

    def resolve_token(self, token: str) -> str | None:
        return verify_approval_token(token, self.token_secret)

    def decide_by_token(
        self,
        token: str,
        decision: str,
        decided_by: str = "link",
        note: str = "",
    ) -> dict[str, Any] | None:
        approval_id = self.resolve_token(token)
        if not approval_id:
            return None
        return self.db.decide_approval(
            approval_id=approval_id,
            decision=decision,
            decided_by=decided_by,
            note=note,
            tenant_id=None,
        )

    def emit_webhook(self, tenant_id: str, event: str, payload: dict[str, Any]) -> None:
        hooks = self.db.list_webhooks_for_event(tenant_id, event)
        if not hooks:
            return
        body = json.dumps({"event": event, "tenant_id": tenant_id, "data": payload, "ts": int(time.time())})
        for h in hooks:
            sig = hmac.new(h["id"].encode("utf-8"), body.encode("utf-8"), hashlib.sha256).hexdigest()
            try:
                httpx.post(
                    h["url"],
                    content=body,
                    headers={"Content-Type": "application/json", "X-AgentGate-Signature": sig},
                    timeout=2.0,
                )
            except Exception:
                # Webhook delivery is best-effort in the sync path
                pass
