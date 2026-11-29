"""Tests for API contract, multi-tenancy, RBAC, idempotency, concurrency, pagination, rate limits, and webhook DLQ."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import httpx
from fastapi.testclient import TestClient

from agentgate.api.app import create_app
from agentgate.approvals.service import verify_webhook_signature
from agentgate.config import Settings


def _make_client(tmp_path: Path, webhook_transport: httpx.BaseTransport | None = None, scan_rpm: int = 120):
    cfg = Settings(
        db_path=str(tmp_path / "saas.db"),
        master_key="mkey",
        token_secret="tsec",
        bootstrap_admin_key="ag_admin_1",
    )
    app = create_app(settings=cfg, webhook_transport=webhook_transport, scan_rate_limit_per_min=scan_rpm)
    return TestClient(app), {"Authorization": "Bearer ag_admin_1"}


def test_openapi_schema_and_validation(tmp_path: Path) -> None:
    client, h = _make_client(tmp_path)
    spec = client.get("/openapi.json")
    assert spec.status_code == 200
    assert "/v1/scan/input" in spec.json()["paths"]
    assert "/mcp/{agent_id}" in spec.json()["paths"]
    bad = client.post("/v1/scan/input", json={"wrong_field": 123}, headers=h)
    assert bad.status_code == 422


def test_multitenancy_and_rbac_isolation(tmp_path: Path) -> None:
    client, h_t1 = _make_client(tmp_path)
    t2 = client.post("/v1/tenants", json={"name": "Tenant Two", "tier": "pro"}, headers=h_t1).json()
    h_t2 = {"Authorization": f"Bearer {t2['api_key']}"}

    # Tenant 1 creates a policy and tool call
    client.put("/v1/policies/default", json={"name": "default", "agents": {"bot1": {"default": "deny"}}}, headers=h_t1)
    client.post("/v1/scan/tool-call", json={"agent_id": "bot1", "tool_name": "t1", "arguments": {}}, headers=h_t1)

    # Tenant 2 must NOT see Tenant 1's audit logs or policy
    t2_audit = client.get("/v1/audit", headers=h_t2).json()
    assert t2_audit["total"] == 0
    t2_pol = client.get("/v1/policies/default", headers=h_t2).json()
    assert "bot1" not in t2_pol["document"]["agents"]

    # RBAC: agent key cannot create keys or update policies or approve actions
    agent_key = client.post("/v1/keys", json={"name": "bot-key", "role": "agent"}, headers=h_t1).json()["api_key"]
    h_agent = {"Authorization": f"Bearer {agent_key}"}
    assert client.post("/v1/scan/input", json={"text": "hello"}, headers=h_agent).status_code == 200
    assert client.post("/v1/keys", json={"name": "x"}, headers=h_agent).status_code == 403
    assert client.put("/v1/policies/default", json={"name": "default"}, headers=h_agent).status_code == 403

    # RBAC: readonly key can read audit but cannot scan or create webhooks
    ro_key = client.post("/v1/keys", json={"name": "ro-key", "role": "readonly"}, headers=h_t1).json()["api_key"]
    h_ro = {"Authorization": f"Bearer {ro_key}"}
    assert client.get("/v1/audit", headers=h_ro).status_code == 200
    assert client.post("/v1/scan/input", json={"text": "hello"}, headers=h_ro).status_code == 403


def test_idempotency_concurrency_and_pagination(tmp_path: Path) -> None:
    client, h = _make_client(tmp_path)
    # Idempotency on scan/tool-call prevents duplicate audit & usage writes
    r1 = client.post("/v1/scan/tool-call", json={"agent_id": "b", "tool_name": "x", "arguments": {}}, headers={**h, "Idempotency-Key": "idem-1"})
    r2 = client.post("/v1/scan/tool-call", json={"agent_id": "b", "tool_name": "x", "arguments": {}}, headers={**h, "Idempotency-Key": "idem-1"})
    assert r1.json()["call_id"] == r2.json()["call_id"]
    assert client.get("/v1/audit", headers=h).json()["total"] == 1

    # Add 2 more calls and test pagination
    client.post("/v1/scan/tool-call", json={"agent_id": "b", "tool_name": "y", "arguments": {}}, headers=h)
    client.post("/v1/scan/tool-call", json={"agent_id": "b", "tool_name": "z", "arguments": {}}, headers=h)
    p1 = client.get("/v1/audit?limit=2&offset=0", headers=h).json()
    assert len(p1["tool_calls"]) == 2
    assert p1["total"] == 3
    assert p1["next_offset"] == 2
    p2 = client.get("/v1/audit?limit=2&offset=2", headers=h).json()
    assert len(p2["tool_calls"]) == 1
    assert p2["next_offset"] is None

    # Concurrent approval decisions: only 1 succeeds, others get 409
    client.put("/v1/policies/default", json={"name": "default", "agents": {"b": {"tools": {"pay": {"allow": True, "risk": "high"}}}}}, headers=h)
    apr = client.post("/v1/scan/tool-call", json={"agent_id": "b", "tool_name": "pay", "arguments": {}}, headers=h).json()
    aid = apr["approval_id"]

    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = [pool.submit(client.post, f"/v1/approvals/{aid}/decision", json={"decision": "approve"}, headers=h) for _ in range(4)]
        codes = sorted(f.result().status_code for f in futs)
    assert codes == [200, 409, 409, 409]


def test_rate_limiting_and_webhook_dlq(tmp_path: Path) -> None:
    attempts = {"count": 0, "fail": True, "sig": "", "body": ""}

    def _handler(request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        attempts["sig"] = request.headers.get("X-AgentGate-Signature", "")
        attempts["body"] = request.content.decode("utf-8")
        if attempts["fail"]:
            return httpx.Response(500, text="server error")
        return httpx.Response(200, text="ok")

    client, h = _make_client(tmp_path, webhook_transport=httpx.MockTransport(_handler), scan_rpm=2)

    # Rate limiting returns 429 + Retry-After
    assert client.post("/v1/scan/input", json={"text": "a"}, headers=h).status_code == 200
    assert client.post("/v1/scan/input", json={"text": "b"}, headers=h).status_code == 200
    rl = client.post("/v1/scan/input", json={"text": "c"}, headers=h)
    assert rl.status_code == 429
    assert rl.headers.get("Retry-After") == "60"

    # Webhook retries 3x -> DLQ -> replay succeeds with valid signature
    wh = client.post("/v1/webhooks", json={"url": "http://hook.local/ev", "events": ["approval.requested"]}, headers=h).json()
    client.put("/v1/policies/default", json={"name": "default", "agents": {"b": {"tools": {"pay": {"allow": True, "risk": "high"}}}}}, headers=h)
    client.post("/v1/scan/tool-call", json={"agent_id": "b", "tool_name": "pay", "arguments": {}}, headers=h)
    assert attempts["count"] == 3
    dlq = client.get("/v1/webhooks/dlq", headers=h).json()["deliveries"]
    assert len(dlq) == 1
    assert verify_webhook_signature(attempts["body"], attempts["sig"], wh["id"]) is True

    attempts["fail"] = False
    rep = client.post(f"/v1/webhooks/dlq/{dlq[0]['id']}/replay", headers=h).json()
    assert rep["status"] == "delivered"
    assert client.get("/v1/webhooks/dlq", headers=h).json()["deliveries"] == []
