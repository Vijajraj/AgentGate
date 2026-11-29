# AgentGate Threat Model

AgentGate is a high-value target because it holds upstream MCP credentials, inspects prompts/responses, and gates agent actions.

## Trust Boundaries
1. **Client -> Content Guard / MCP Gateway**: Untrusted callers authenticated via scoped Bearer API keys (stored as SHA-256 hashes) or OAuth 2.1 PKCE tokens.
2. **Gateway -> Upstream MCP Servers**: Upstream credentials are encrypted at rest using **AES-256-GCM** AEAD (`aes-gcm` crate, 96-bit random nonce, SHA-256 key derivation from `AGENTGATE_MASTER_KEY`) and injected only at the gateway; never exposed to agents.
3. **Approver -> Approval Endpoint (`/a/{token}`)**: Single-use HMAC-SHA256 signed tokens with short TTL (default 15m), bound to a specific `approval_id`, invalidated upon first decision.
4. **Approved Tool Execution**: Each `approval_id` is bound to `(tenant_id, agent_id, tool_name, args_hash)` and marked consumed on first use so it cannot be replayed or applied to modified arguments.

## Key Mitigations
- **Fail-closed action gate**: If policy lookup or approval state fails, tool calls are denied.
- **Startup secret enforcement**: Non-dev or non-loopback binds (`0.0.0.0`) reject default development secrets and bootstrap keys.
- **OAuth role escalation guard**: Non-admin callers cannot mint `admin` OAuth authorization codes.
- **Privacy by default**: Audit logs store `args_hash` and `args_redacted`, never raw secrets or API keys.
- **Tool-poisoning defense**: Upstream tool description and schema hashes are pinned; any mutation quarantines the tool until re-approved.
