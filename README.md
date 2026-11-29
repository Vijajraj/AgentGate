# AgentGate (Rust)

**Drop-in security layer for AI chatbots and agents: Content Guardrails + MCP Action Gate.**

> Built in Rust (`axum`, `tokio`, `rusqlite`) for SMEs and agencies, with first-class Indian PII detection (Aadhaar with Verhoeff checksum, PAN, GSTIN, UPI IDs, phone numbers), human-in-the-loop approvals, tool-poisoning quarantine, OAuth 2.1 PKCE, RBAC, idempotency, and webhook DLQ.

## Quickstart

```bash
cargo run --release
# or MCP stdio mode:
cargo run --release -- --stdio
```

Run tests:

```bash
cargo test
```

See [SPEC-combined.md](SPEC-combined.md) for the full architecture and API specification.
