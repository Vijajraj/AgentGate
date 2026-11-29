"""Stdio MCP transport wrapping McpGateway for local stdio clients."""

from __future__ import annotations

import asyncio
import json
import sys
from typing import TextIO

from agentgate.gateway.mcp_proxy import McpGateway
from agentgate.policies.schema import PolicyDocument


async def serve_stdio(
    gateway: McpGateway,
    tenant_id: str,
    agent_id: str,
    policy: PolicyDocument,
    stdin: TextIO = sys.stdin,
    stdout: TextIO = sys.stdout,
) -> None:
    """Process newline-delimited JSON-RPC 2.0 frames over stdio."""
    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
            continue

        resp = await gateway.handle_mcp_request(
            tenant_id=tenant_id,
            agent_id=agent_id,
            rpc_payload=payload,
            policy=policy,
        )
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()


def run_stdio_sync(
    gateway: McpGateway,
    tenant_id: str,
    agent_id: str,
    policy: PolicyDocument,
    stdin: TextIO = sys.stdin,
    stdout: TextIO = sys.stdout,
) -> None:
    asyncio.run(serve_stdio(gateway, tenant_id, agent_id, policy, stdin=stdin, stdout=stdout))
