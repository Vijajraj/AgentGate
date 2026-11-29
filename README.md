# AgentGate

Headless, API-first security layer for AI chatbots and agents, combining **Content Guardrails** and an **MCP Action Gate** in a single Rust service (`axum`, `tokio`, `rusqlite`).

Designed for SMEs and agencies with first-class Indian PII detection, tighten-only multi-layer policies, tool-poisoning protection, and human-in-the-loop approvals for high-risk agent actions.

---

## Core Capabilities

### 1. Content Guard
- **Prompt Injection & Jailbreak Detection**: Multi-signal L1-L2 rules with zero-width character stripping and Base64 payload normalization.
- **Indian & Standard PII Redaction**:
  - `IN_AADHAAR` (12-digit Verhoeff checksum validated)
  - `IN_PAN`, `IN_GSTIN`, `UPI_ID`
  - `PHONE_NUMBER` (`+91` / 10-digit Indian mobile formats), `EMAIL_ADDRESS`
  - `CREDIT_CARD` (Luhn checksum validated)
- **Secret Leakage Prevention**: Detects AWS access keys, GitHub tokens, `sk-*` API keys, PEM private keys, Bearer tokens, and inline credentials.

### 2. MCP Action Gate
- **Protocol & Transports**: JSON-RPC 2.0 compliant MCP proxy over Streamable HTTP (`POST /mcp/{agent_id}` with `Mcp-Session-Id`) and `stdio` (`--stdio`).
- **Default-Deny Tool Allowlists & `tools/list` Filtering**: Agents only see and invoke tools explicitly permitted by policy.
- **Argument & Exfiltration Checks**: Enforces `enum`, `min`/`max`, `max_length`, and `domain_allowlist` constraints, plus secret/injection scanning on string arguments.
- **Tool-Poisoning ("Rug Pull") Quarantine**: Pins upstream tool description and input schema hashes; any mutation automatically quarantines the tool until re-approved.
- **Indirect Injection Defense**: Scans upstream tool results before returning them to the agent.
- **Fail-Closed by Default**: Unhandled gate errors deny tool execution rather than failing open.

### 3. Human-in-the-Loop Approvals & Webhooks
- High-risk tool calls pause with `approval_required` and generate single-use, HMAC-signed, expiring approval links (`/a/{signed_token}`) with responsive light/dark HTML UI.
- Webhook notifications signed with `X-AgentGate-Signature: t=<ts>,v1=<hmac_sha256>`, automatic retries (3 attempts), Dead-Letter Queue (`GET /v1/webhooks/dlq`), and replay (`POST /v1/webhooks/dlq/{id}/replay`).

### 4. Multi-Tenancy, RBAC, Idempotency & OAuth 2.1
- **Multi-Tenant Isolation**: Per-tenant policies, upstreams, approvals, audit logs, and usage counters.
- **RBAC**: Scoped API keys and OAuth tokens supporting `admin`, `operator`, `agent`, and `readonly` roles.
- **Idempotency & Rate Limits**: `Idempotency-Key` deduplication on mutating endpoints and sliding-window rate limiting (`429 rate_limited` with `Retry-After`).
- **OAuth 2.1 PKCE**: `S256` authorization code exchange (`/oauth/authorize`, `/oauth/token`) with rotating refresh tokens.
- **Tighten-Only Policy Merging**: Lower policy layers (`system -> agency -> tenant -> agent`) can only restrict rules, never loosen them.

---

## Repository Layout

```text
src/
  main.rs                 # HTTP server & --stdio MCP entrypoint
  lib.rs                  # Crate exports
  config.rs               # Environment configuration
  security.rs             # SHA-256 hashing, envelope encryption, signed approval tokens
  detectors/              # PII, secrets, injection rules, ContentGuard
  policies/               # Policy schema & tighten-only merge engine
  storage/                # SQLite schema & thread-safe persistence
  approvals/              # Approval workflow, HMAC webhooks, retries & DLQ
  gateway/                # MCP proxy, stdio transport, OAuth 2.1 PKCE, rate limiter
  plugins/                # Plugin manifest validation, lifecycle & sandboxed credentials
  api/                    # Axum router, schemas, auth/RBAC deps, route handlers
tests/                    # Integration & unit tests (detectors, SaaS, MCP/OAuth, plugins/evals)
sdk-js/                   # TypeScript/JS client SDK
deploy/                   # Dockerfile, docker-compose.yml, Caddyfile
docs/                     # OWASP LLM Top 10 mapping, threat model, third-party licenses
bench/                    # Published benchmark results
```

---

## Quickstart (No Docker Required)

AgentGate compiles to a single standalone native binary with embedded SQLite (zero external database or container runtime needed).

### 1. Run Locally (Development)

```bash
cargo run --release
```

By default in `dev` mode (`AGENTGATE_ENV=dev`), the server binds to `http://127.0.0.1:8000`.

### 2. Build Standalone Binary (Production / Direct Deployment)

```bash
cargo build --release
```

Run the compiled binary directly (`./target/release/agentgate` on Linux/macOS or `.\target\release\agentgate.exe` on Windows):

```bash
export AGENTGATE_ENV=production
export AGENTGATE_LISTEN=0.0.0.0:8000
export AGENTGATE_MASTER_KEY="your-random-32-char-master-key"
export AGENTGATE_TOKEN_SECRET="your-random-32-char-token-secret"
export AGENTGATE_BOOTSTRAP_KEY="your-random-32-char-admin-key"
./target/release/agentgate
```

### 3. Run in MCP Stdio Mode

```bash
./target/release/agentgate --stdio
```

### 4. Optional: Docker Compose

```bash
cd deploy
docker compose up --build
```

### Environment Variables

| Variable | Default | Description |
|---|---|---|
| `AGENTGATE_LISTEN` | `0.0.0.0:8000` | HTTP bind address |
| `AGENTGATE_DB_PATH` | `agentgate.db` | SQLite database file path |
| `AGENTGATE_MASTER_KEY` | `dev-master-key-change-in-prod` | Master key for encrypting upstream credentials |
| `AGENTGATE_TOKEN_SECRET` | `dev-token-secret-change-in-prod` | HMAC secret for signed approval tokens |
| `AGENTGATE_BOOTSTRAP_KEY` | `ag_dev_admin_key` | Initial admin API key for the `default` tenant |
| `AGENTGATE_APPROVAL_TIMEOUT_S` | `900` | Default approval link TTL in seconds |
| `AGENTGATE_SCAN_RPM` | `120` | Per-tenant scan requests per minute |

---

## API Endpoints

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/v1/scan/input` | Scan user input for prompt injection and length limits |
| `POST` | `/v1/scan/output` | Scan model output for secrets and PII (with redaction) |
| `POST` | `/v1/scan/tool-call` | Stateless policy & argument evaluation for a tool call |
| `POST` | `/mcp/{agent_id}` | MCP Streamable HTTP proxy (`initialize`, `tools/list`, `tools/call`) |
| `POST` / `GET` | `/v1/upstreams` | Register or list upstream MCP servers |
| `POST` | `/v1/upstreams/{id}/refresh` | Refresh upstream tools and quarantine changed definitions |
| `GET` | `/v1/approvals` | List approval requests (paginated) |
| `POST` | `/v1/approvals/{id}/decision` | Approve or deny a pending action |
| `GET` / `POST` | `/a/{signed_token}` | One-tap responsive approval page and decision submission |
| `POST` | `/v1/tenants` | Provision an isolated tenant and admin key |
| `POST` / `DELETE` | `/v1/keys` | Create or revoke role-scoped API keys |
| `GET` / `PUT` | `/v1/policies/{name}` | Read or update a tenant policy |
| `GET` | `/v1/audit` | Paginated, filterable tool-call audit log |
| `GET` | `/v1/usage` | Tenant scan and tool-call usage counters |
| `POST` | `/v1/webhooks` | Subscribe to security events |
| `GET` / `POST` | `/v1/webhooks/dlq` | Inspect or replay failed webhook deliveries |
| `POST` | `/oauth/authorize`, `/oauth/token` | OAuth 2.1 PKCE authorization & token refresh |
| `GET` | `/healthz`, `/readyz`, `/openapi.json` | Health probes and OpenAPI spec |

---

## Testing

```bash
cargo test
```

Test suites in `tests/`:
- `detectors_and_policy.rs`: Indian PII (Verhoeff/Luhn), secrets, Base64-obfuscated injection, tighten-only policy merging.
- `saas_compliance.rs`: OpenAPI schema, multi-tenancy, RBAC, idempotency, concurrent approvals, pagination, rate limiting, webhook DLQ.
- `mcp_and_oauth.rs`: JSON-RPC 2.0 conformance, stdio transport, full MCP gateway flow, tool-poisoning quarantine, OAuth 2.1 PKCE.
- `plugins_and_evals.rs`: Plugin manifest validation, lifecycle, credential sandboxing, responsive dark/light UI, AI evals and content benchmarks.

---

## Documentation & License

- [SPEC-combined.md](SPEC-combined.md) -- Full product and architecture specification
- [docs/owasp-mapping.md](docs/owasp-mapping.md) -- OWASP LLM Top 10 coverage and honest non-coverage
- [docs/threat-model.md](docs/threat-model.md) -- Service trust boundaries and mitigations
- [docs/THIRD_PARTY.md](docs/THIRD_PARTY.md) -- Third-party dependencies and licenses
- [bench/RESULTS.md](bench/RESULTS.md) -- Benchmark results and known bypasses

Licensed under the [Apache-2.0 License](LICENSE).
