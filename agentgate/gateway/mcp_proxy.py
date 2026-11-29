"""MCP Action Gate: upstream registry, tool pinning, policy/arg checks, and proxy."""

from __future__ import annotations

import json
import time
import uuid
from typing import Any
from urllib.parse import urlparse

import httpx

from agentgate.approvals.service import ApprovalService
from agentgate.detectors.guard import ContentGuard
from agentgate.detectors.injection import score_injection
from agentgate.detectors.pii import redact_pii
from agentgate.detectors.secrets import detect_secrets
from agentgate.gateway.rate_limit import RateLimiter
from agentgate.policies.schema import AgentPolicy, PolicyDocument, ToolPolicy
from agentgate.security import decrypt_secret, encrypt_secret, hash_secret
from agentgate.storage.db import Database


def _extract_domain(value: str) -> str | None:
    if "@" in value and "://" not in value:
        return value.rsplit("@", 1)[-1].strip().lower()
    if "://" in value:
        parsed = urlparse(value)
        if parsed.hostname:
            return parsed.hostname.lower()
    return None


def _redact_args(arguments: dict[str, Any], entities: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in arguments.items():
        if isinstance(v, str):
            redacted, _ = redact_pii(v, entities)
            out[k] = redacted
        elif isinstance(v, dict):
            out[k] = _redact_args(v, entities)
        else:
            out[k] = v
    return out


class McpGateway:
    """Enforces policy, argument checks, tool pinning, approvals, and result scanning."""

    def __init__(
        self,
        db: Database,
        guard: ContentGuard,
        approvals: ApprovalService,
        rate_limiter: RateLimiter,
        master_key: str,
        http_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.db = db
        self.guard = guard
        self.approvals = approvals
        self.rate_limiter = rate_limiter
        self.master_key = master_key
        self.http_transport = http_transport

    def register_upstream(
        self,
        tenant_id: str,
        name: str,
        url: str,
        auth_header: str | None = None,
    ) -> dict[str, Any]:
        auth_enc = encrypt_secret(auth_header, self.master_key) if auth_header else None
        return self.db.create_upstream(tenant_id=tenant_id, name=name, url=url, auth_encrypted=auth_enc)

    async def _rpc_upstream(
        self,
        url: str,
        auth_encrypted: bytes | None,
        method: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        headers = {"Content-Type": "application/json"}
        if auth_encrypted:
            headers["Authorization"] = decrypt_secret(auth_encrypted, self.master_key)
        payload = {"jsonrpc": "2.0", "id": uuid.uuid4().hex[:8], "method": method, "params": params or {}}
        async with httpx.AsyncClient(transport=self.http_transport, timeout=10.0) as client:
            resp = await client.post(url, json=payload, headers=headers)
            resp.raise_for_status()
            return resp.json()

    async def refresh_upstream(self, tenant_id: str, upstream_id: str) -> dict[str, Any]:
        upstream = self.db.get_upstream(tenant_id, upstream_id)
        if not upstream:
            raise KeyError("Upstream not found")
        rpc_res = await self._rpc_upstream(upstream["url"], upstream["auth_encrypted"], "tools/list")
        tools = rpc_res.get("result", {}).get("tools", [])
        results: list[dict[str, Any]] = []
        for t in tools:
            name = t["name"]
            desc = t.get("description", "")
            schema_str = json.dumps(t.get("inputSchema", {}), sort_keys=True)
            desc_hash = hash_secret(desc)
            schema_hash = hash_secret(schema_str)
            entry = self.db.upsert_tool_registry(
                upstream_id=upstream_id,
                tool_name=name,
                description=desc,
                schema_json=schema_str,
                desc_hash=desc_hash,
                schema_hash=schema_hash,
            )
            if entry["changed"]:
                self.approvals.emit_webhook(
                    tenant_id,
                    "upstream.changed",
                    {"upstream_id": upstream_id, "tool_name": name, "status": entry["status"]},
                )
            results.append(entry)
        return {"upstream_id": upstream_id, "tools": results}

    def _validate_args(
        self,
        arguments: dict[str, Any],
        tool_policy: ToolPolicy,
        policy: PolicyDocument,
    ) -> list[str]:
        reasons: list[str] = []
        for arg_name, constraint in tool_policy.args.items():
            if arg_name not in arguments:
                continue
            val = arguments[arg_name]
            if constraint.enum is not None and val not in constraint.enum:
                reasons.append(f"arg:{arg_name}:not_in_enum")
            if constraint.min is not None and isinstance(val, (int, float)) and val < constraint.min:
                reasons.append(f"arg:{arg_name}:below_min({val}<{constraint.min})")
            if constraint.max is not None and isinstance(val, (int, float)) and val > constraint.max:
                reasons.append(f"arg:{arg_name}:exceeds_max({val}>{constraint.max})")
            if constraint.max_length is not None and isinstance(val, str) and len(val) > constraint.max_length:
                reasons.append(f"arg:{arg_name}:exceeds_max_length")
            if constraint.domain_allowlist is not None and isinstance(val, str):
                domain = _extract_domain(val)
                allowed = {d.lower() for d in constraint.domain_allowlist}
                if not domain or domain not in allowed:
                    reasons.append(f"arg:{arg_name}:domain_not_allowed({domain})")

        # Reuse content detectors on string arguments (exfiltration / secret / injection defense)
        for arg_name, val in arguments.items():
            if isinstance(val, str):
                sec = detect_secrets(val)
                if sec:
                    reasons.extend([f"arg:{arg_name}:{s}" for s in sec])
                score, inj = score_injection(val)
                if score >= policy.content.input.injection.threshold:
                    reasons.extend([f"arg:{arg_name}:{i}" for i in inj])
        return reasons

    def evaluate_tool_call(
        self,
        tenant_id: str,
        agent_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        policy: PolicyDocument,
        session_id: str | None = None,
        approval_id: str | None = None,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        call_id = f"tc_{uuid.uuid4().hex[:12]}"
        args_hash = hash_secret(json.dumps(arguments, sort_keys=True, default=str))
        args_redacted = _redact_args(arguments, policy.content.output.pii.entities)

        agent_policy = policy.agents.get(agent_id, AgentPolicy())
        ok_rate, rate_reason = self.rate_limiter.check_and_record(
            tenant_id=tenant_id,
            agent_id=agent_id,
            calls_per_minute=agent_policy.rate_limit.calls_per_minute,
            calls_per_session=agent_policy.rate_limit.calls_per_session,
            session_id=session_id,
        )
        if not ok_rate and rate_reason:
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
            self.db.record_tool_call(
                call_id, tenant_id, agent_id, session_id, tool_name, args_hash, args_redacted, "block", "high", [rate_reason], None, latency_ms
            )
            return {"call_id": call_id, "verdict": "block", "risk": "high", "reasons": [rate_reason], "latency_ms": latency_ms}

        # Check tool registry for quarantine status
        registered = {t["tool_name"]: t for t in self.db.list_tools_for_tenant(tenant_id)}
        if tool_name in registered and registered[tool_name]["status"] == "quarantined":
            reasons = ["tool:quarantined_description_changed"]
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
            self.db.record_tool_call(
                call_id, tenant_id, agent_id, session_id, tool_name, args_hash, args_redacted, "block", "high", reasons, None, latency_ms
            )
            self.approvals.emit_webhook(tenant_id, "tool.denied", {"agent_id": agent_id, "tool_name": tool_name, "reasons": reasons})
            return {"call_id": call_id, "verdict": "block", "risk": "high", "reasons": reasons, "latency_ms": latency_ms}

        tool_policy = agent_policy.tools.get(tool_name)
        if tool_policy is None:
            if agent_policy.default == "deny":
                reasons = [f"policy:tool_not_allowed({tool_name})"]
                latency_ms = round((time.perf_counter() - t0) * 1000, 2)
                self.db.record_tool_call(
                    call_id, tenant_id, agent_id, session_id, tool_name, args_hash, args_redacted, "block", "high", reasons, None, latency_ms
                )
                self.approvals.emit_webhook(tenant_id, "tool.denied", {"agent_id": agent_id, "tool_name": tool_name, "reasons": reasons})
                return {"call_id": call_id, "verdict": "block", "risk": "high", "reasons": reasons, "latency_ms": latency_ms}
            tool_policy = ToolPolicy(allow=True, risk="low")

        if not tool_policy.allow:
            reasons = [f"policy:tool_explicitly_denied({tool_name})"]
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
            self.db.record_tool_call(
                call_id, tenant_id, agent_id, session_id, tool_name, args_hash, args_redacted, "block", "high", reasons, None, latency_ms
            )
            self.approvals.emit_webhook(tenant_id, "tool.denied", {"agent_id": agent_id, "tool_name": tool_name, "reasons": reasons})
            return {"call_id": call_id, "verdict": "block", "risk": "high", "reasons": reasons, "latency_ms": latency_ms}

        arg_reasons = self._validate_args(arguments, tool_policy, policy)
        if arg_reasons:
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
            self.db.record_tool_call(
                call_id, tenant_id, agent_id, session_id, tool_name, args_hash, args_redacted, "block", "high", arg_reasons, None, latency_ms
            )
            self.approvals.emit_webhook(tenant_id, "tool.denied", {"agent_id": agent_id, "tool_name": tool_name, "reasons": arg_reasons})
            return {"call_id": call_id, "verdict": "block", "risk": "high", "reasons": arg_reasons, "latency_ms": latency_ms}

        risk = tool_policy.risk
        if risk == "high":
            if approval_id:
                existing = [a for a in self.db.list_approvals(tenant_id) if a["id"] == approval_id]
                if existing and existing[0]["status"] == "approved" and existing[0]["tool_name"] == tool_name:
                    latency_ms = round((time.perf_counter() - t0) * 1000, 2)
                    self.db.record_tool_call(
                        call_id, tenant_id, agent_id, session_id, tool_name, args_hash, args_redacted, "allow", risk, ["approval:approved"], approval_id, latency_ms
                    )
                    return {"call_id": call_id, "verdict": "allow", "risk": risk, "reasons": ["approval:approved"], "approval_id": approval_id, "latency_ms": latency_ms}
                if existing and existing[0]["status"] in ("denied", "expired"):
                    latency_ms = round((time.perf_counter() - t0) * 1000, 2)
                    reasons = [f"approval:{existing[0]['status']}"]
                    self.db.record_tool_call(
                        call_id, tenant_id, agent_id, session_id, tool_name, args_hash, args_redacted, "block", risk, reasons, approval_id, latency_ms
                    )
                    return {"call_id": call_id, "verdict": "block", "risk": risk, "reasons": reasons, "approval_id": approval_id, "latency_ms": latency_ms}

            timeout_s = tool_policy.approval.timeout_s if tool_policy.approval else 900
            apr = self.approvals.request_approval(
                tenant_id=tenant_id,
                tool_call_id=call_id,
                agent_id=agent_id,
                tool_name=tool_name,
                args_redacted=args_redacted,
                risk_reason=f"high_risk_tool:{tool_name}",
                timeout_s=timeout_s,
            )
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
            self.db.record_tool_call(
                call_id, tenant_id, agent_id, session_id, tool_name, args_hash, args_redacted, "approval_required", risk, ["risk:high_requires_approval"], apr["id"], latency_ms
            )
            return {
                "call_id": call_id,
                "verdict": "approval_required",
                "risk": risk,
                "reasons": ["risk:high_requires_approval"],
                "approval_id": apr["id"],
                "approval_url": apr["approval_url"],
                "approval_token": apr["approval_token"],
                "latency_ms": latency_ms,
            }

        verdict = "flag" if risk == "medium" else "allow"
        reasons = ["risk:medium_flagged"] if risk == "medium" else []
        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        self.db.record_tool_call(
            call_id, tenant_id, agent_id, session_id, tool_name, args_hash, args_redacted, verdict, risk, reasons, None, latency_ms
        )
        return {"call_id": call_id, "verdict": verdict, "risk": risk, "reasons": reasons, "latency_ms": latency_ms}

    async def handle_mcp_request(
        self,
        tenant_id: str,
        agent_id: str,
        rpc_payload: dict[str, Any],
        policy: PolicyDocument,
        session_id: str | None = None,
        approval_id: str | None = None,
    ) -> dict[str, Any] | None:
        if not isinstance(rpc_payload, dict) or rpc_payload.get("jsonrpc") != "2.0":
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: jsonrpc must be '2.0'"}}
        rpc_id = rpc_payload.get("id")
        method = rpc_payload.get("method")
        if not isinstance(method, str) or not method:
            return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32600, "message": "Invalid Request: missing method"}}
        raw_params = rpc_payload.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32602, "message": "Invalid params: must be an object"}}
        params = raw_params or {}

        if method == "notifications/initialized":
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "agentgate-mcp-proxy", "version": "0.2.0"},
                },
            }

        agent_policy = policy.agents.get(agent_id, AgentPolicy())
        if method == "tools/list":
            all_tools = self.db.list_tools_for_tenant(tenant_id)
            visible = []
            for t in all_tools:
                if t["status"] != "approved":
                    continue
                tpol = agent_policy.tools.get(t["tool_name"])
                allowed = tpol.allow if tpol is not None else (agent_policy.default == "allow")
                if allowed:
                    visible.append(
                        {
                            "name": t["tool_name"],
                            "description": t["description"],
                            "inputSchema": json.loads(t["schema_json"]),
                        }
                    )
            return {"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": visible}}

        if method == "tools/call":
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or not tool_name:
                return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32602, "message": "Invalid params: 'name' must be a non-empty string"}}
            arguments = params.get("arguments")
            if arguments is None:
                arguments = {}
            if not isinstance(arguments, dict):
                return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32602, "message": "Invalid params: 'arguments' must be an object"}}
            decision = self.evaluate_tool_call(
                tenant_id=tenant_id,
                agent_id=agent_id,
                tool_name=tool_name,
                arguments=arguments,
                policy=policy,
                session_id=session_id,
                approval_id=approval_id,
            )
            if decision["verdict"] == "block":
                return {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": f"Blocked by AgentGate: {', '.join(decision['reasons'])}"}],
                    },
                }
            if decision["verdict"] == "approval_required":
                return {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "isError": True,
                        "content": [
                            {
                                "type": "text",
                                "text": f"Approval required (id={decision['approval_id']}). Approve at {decision['approval_url']}",
                            }
                        ],
                        "meta": {
                            "code": "approval_required",
                            "approval_id": decision["approval_id"],
                            "approval_url": decision["approval_url"],
                        },
                    },
                }

            # Forward to upstream MCP server
            tools_map = {t["tool_name"]: t for t in self.db.list_tools_for_tenant(tenant_id)}
            target = tools_map.get(tool_name)
            if not target:
                return {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {"isError": True, "content": [{"type": "text", "text": f"Upstream tool '{tool_name}' not registered"}]},
                }
            upstream_res = await self._rpc_upstream(
                target["url"],
                target["auth_encrypted"],
                "tools/call",
                {"name": tool_name, "arguments": arguments},
            )
            result_obj = upstream_res.get("result", {})
            # Indirect prompt injection defense on tool result
            content_items = result_obj.get("content", [])
            for item in content_items:
                if item.get("type") == "text" and isinstance(item.get("text"), str):
                    scan = self.guard.scan_tool_result(item["text"], policy)
                    if scan["verdict"] == "block":
                        return {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "isError": True,
                                "content": [{"type": "text", "text": "Tool result blocked by AgentGate (indirect injection detected)"}],
                            },
                        }
                    if scan["verdict"] == "flag":
                        result_obj.setdefault("meta", {})["agentgate_flagged"] = scan["reasons"]
            return {"jsonrpc": "2.0", "id": rpc_id, "result": result_obj}

        return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
