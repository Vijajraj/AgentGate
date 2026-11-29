"""Approval workflow service: pending actions, signed single-use links, webhook retries + DLQ."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any

import httpx

from agentgate.security import hash_secret, sign_approval_token, verify_approval_token
from agentgate.storage.db import Database


def sign_webhook_payload(body: str, secret: str, ts: int | None = None) -> str:
    timestamp = ts if ts is not None else int(time.time())
    signed = f"{timestamp}.{body}".encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={digest}"


def verify_webhook_signature(body: str, header_value: str, secret: str, max_age_s: int = 300) -> bool:
    try:
        parts = dict(item.split("=", 1) for item in header_value.split(","))
        ts = int(parts["t"])
        sig = parts["v1"]
    except Exception:
        return False
    if abs(int(time.time()) - ts) > max_age_s:
        return False
    signed = f"{ts}.{body}".encode("utf-8")
    expected = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


class ApprovalService:
    def __init__(
        self,
        db: Database,
        token_secret: str,
        webhook_transport: httpx.BaseTransport | None = None,
        max_webhook_attempts: int = 3,
    ) -> None:
        self.db = db
        self.token_secret = token_secret
        self.webhook_transport = webhook_transport
        self.max_webhook_attempts = max_webhook_attempts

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

    def _deliver_once(self, url: str, body: str, secret: str) -> tuple[bool, str | None]:
        sig_header = sign_webhook_payload(body, secret)
        try:
            with httpx.Client(transport=self.webhook_transport, timeout=2.0) as client:
                resp = client.post(
                    url,
                    content=body,
                    headers={"Content-Type": "application/json", "X-AgentGate-Signature": sig_header},
                )
            if 200 <= resp.status_code < 300:
                return True, None
            return False, f"HTTP {resp.status_code}"
        except Exception as exc:
            return False, str(exc)

    def emit_webhook(self, tenant_id: str, event: str, payload: dict[str, Any]) -> None:
        hooks = self.db.list_webhooks_for_event(tenant_id, event)
        if not hooks:
            return
        body = json.dumps({"event": event, "tenant_id": tenant_id, "data": payload, "ts": int(time.time())})
        for h in hooks:
            last_err: str | None = None
            delivered = False
            attempts = 0
            for _ in range(self.max_webhook_attempts):
                attempts += 1
                ok, err = self._deliver_once(h["url"], body, h["id"])
                if ok:
                    delivered = True
                    last_err = None
                    break
                last_err = err
            self.db.record_webhook_delivery(
                webhook_id=h["id"],
                tenant_id=tenant_id,
                event=event,
                url=h["url"],
                payload=body,
                status="delivered" if delivered else "dlq",
                attempts=attempts,
                last_error=last_err,
            )

    def replay_dlq(self, tenant_id: str, delivery_id: str) -> dict[str, Any] | None:
        rec = self.db.get_webhook_delivery(tenant_id, delivery_id)
        if not rec:
            return None
        ok, err = self._deliver_once(rec["url"], rec["payload"], rec["webhook_id"])
        new_status = "delivered" if ok else "dlq"
        attempts = int(rec["attempts"]) + 1
        self.db.update_webhook_delivery(delivery_id, new_status, attempts, err)
        return {"id": delivery_id, "status": new_status, "attempts": attempts, "last_error": err}
