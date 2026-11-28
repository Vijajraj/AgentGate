# AgentGate Threat Model

AgentGate is a high-value target because it holds upstream MCP credentials, inspects prompts/responses, and gates agent actions.

## Trust Boundaries
1. **Client -> Content Guard / MCP Gateway**: Untrusted callers authenticated via scoped Bearer API keys (stored as SHA-256 hashes).
2. **Gateway -> Upstream MCP Servers**: Upstream credentials are encrypted at rest (XOR/HMAC-authenticated envelope or AES-GCM in prod) and injected only at the gateway; never exposed to agents.
3. **Approver -> Approval Endpoint (`/a/{token}`)**: Single-use HMAC-signed tokens with short TTL (default 15m), bound to a specific `approval_id` and invalidated upon first decision.

## Key Mitigations
- **Fail-closed action gate**: If policy lookup or approval state fails, tool calls are denied.
- **Privacy by default**: Audit logs store `args_hash` and `args_redacted`, never raw secrets or API keys.
- **Tool-poisoning defense**: Upstream tool description and schema hashes are pinned; any mutation quarantines the tool until re-approved.
