"""Tests for MCP JSON-RPC conformance, stdio transport, OAuth 2.1 PKCE, and retry-burst resiliency."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from agentgate.api.app import create_app
from agentgate.config import Settings
from agentgate.gateway.stdio_server import serve_stdio
from agentgate.policies.schema import PolicyDocument
from demo.vulnerable_mcp_server import create_demo_mcp_app


def _setup(tmp_path: Path):
    demo_app = create_demo_mcp_app()
    cfg = Settings(db_path=str(tmp_path / "mcp.db"), bootstrap_admin_key="ag_mcp_admin")
    app = create_app(settings=cfg, upstream_transport=httpx.ASGITransport(app=demo_app))
    return TestClient(app), app, {"Authorization": "Bearer ag_mcp_admin"}


def test_mcp_protocol_conformance_and_stdio(tmp_path: Path) -> None:
    client, app, h = _setup(tmp_path)
    # Invalid jsonrpc version -> -32600
    r1 = client.post("/mcp/bot", json={"jsonrpc": "1.0", "id": 1, "method": "tools/list"}, headers=h).json()
    assert r1["error"]["code"] == -32600

    # Unknown method -> -32601
    r2 = client.post("/mcp/bot", json={"jsonrpc": "2.0", "id": 2, "method": "unknown/method"}, headers=h).json()
    assert r2["error"]["code"] == -32601

    # Invalid params on tools/call -> -32602
    r3 = client.post("/mcp/bot", json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"arguments": "bad"}}, headers=h).json()
    assert r3["error"]["code"] == -32602

    # Notification -> 202 Accepted
    r4 = client.post("/mcp/bot", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=h)
    assert r4.status_code == 202

    # Streamable HTTP Mcp-Session-Id preserved
    r5 = client.post("/mcp/bot", json={"jsonrpc": "2.0", "id": 5, "method": "initialize"}, headers={**h, "Mcp-Session-Id": "sess-99"})
    assert r5.headers.get("Mcp-Session-Id") == "sess-99"

    # Stdio transport test
    stdin = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "id": 10, "method": "initialize"}) + "\n" + "{invalid json\n"
    )
    stdout = io.StringIO()
    asyncio.run(serve_stdio(app.state.gateway, "default", "bot", PolicyDocument(), stdin=stdin, stdout=stdout))
    lines = [json.loads(line) for line in stdout.getvalue().strip().splitlines()]
    assert lines[0]["result"]["serverInfo"]["name"] == "agentgate-mcp-proxy"
    assert lines[1]["error"]["code"] == -32700


def test_oauth_pkce_refresh_and_burst_resiliency(tmp_path: Path) -> None:
    client, _, h = _setup(tmp_path)
    verifier = "my-super-secret-pkce-verifier-string-12345"
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()

    code = client.post(
        "/oauth/authorize",
        json={"client_id": "mcp-client-1", "code_challenge": challenge, "role": "agent"},
        headers=h,
    ).json()["code"]

    # Wrong verifier fails
    bad = client.post(
        "/oauth/token",
        json={"grant_type": "authorization_code", "client_id": "mcp-client-1", "code": code, "code_verifier": "wrong"},
    )
    assert bad.status_code == 400

    # Valid exchange -> access + refresh tokens
    tok = client.post(
        "/oauth/token",
        json={"grant_type": "authorization_code", "client_id": "mcp-client-1", "code": code, "code_verifier": verifier},
    ).json()
    h_oauth = {"Authorization": f"Bearer {tok['access_token']}"}
    assert client.post("/v1/scan/input", json={"text": "hello"}, headers=h_oauth).status_code == 200

    # Refresh rotation + replay rejection
    tok2 = client.post(
        "/oauth/token",
        json={"grant_type": "refresh_token", "client_id": "mcp-client-1", "refresh_token": tok["refresh_token"]},
    )
    assert tok2.status_code == 200
    replay_refresh = client.post(
        "/oauth/token",
        json={"grant_type": "refresh_token", "client_id": "mcp-client-1", "refresh_token": tok["refresh_token"]},
    )
    assert replay_refresh.status_code == 400

    # Retry burst on /mcp/{agent_id} hits rate limit cleanly without crashing
    client.put("/v1/policies/default", json={"name": "default", "agents": {"burst-bot": {"rate_limit": {"calls_per_minute": 3}, "tools": {"ping": {"allow": True, "risk": "low"}}}}}, headers=h)
    verdicts = []
    for i in range(5):
        res = client.post("/v1/scan/tool-call", json={"agent_id": "burst-bot", "tool_name": "ping", "arguments": {}}, headers=h).json()
        verdicts.append(res["verdict"])
    assert verdicts[:3] == ["allow", "allow", "allow"]
    assert verdicts[3:] == ["block", "block"]
