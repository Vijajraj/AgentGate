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
- **OAuth 2.1 PKCE**: `S256` authorization code exchange (`/oauth/authorize`, `/oauth/token`) with rotating refresh tokens and role-escalation guards.
- **Tighten-Only Policy Merging**: Lower policy layers (`system -> agency -> tenant -> agent`) can only restrict rules, never loosen them.
- **AES-256-GCM & Automatic Migrations**: Upstream credentials are encrypted at rest with `aes-gcm` (with backward-compatible legacy decryption and automatic startup migration), and SQLite schema migrations run automatically on startup.

### 5. Coding Agent & IDE Integrations (`agentgate-cli`)
- **Two Enforcement Paths**:
  - **MCP Gateway**: Point Claude Code, Codex, Antigravity, or VS Code/Cursor/Windsurf at `/mcp/{agent_id}`.
  - **Hooks + CLI (`agentgate-cli`)**: Local-first `PreToolUse` / `PostToolUse` hooks for built-in tools (shell, file edits, reads, web fetch) with fast local evaluation (asserted `< 20 ms` for the 8-case warm rule-pack suite in `tests/cli_hooks.rs`; actual latency depends on the machine) and optional cloud policy fallback.
- **Coding-Agent Rule Pack**: Blocks destructive shell commands (`rm -rf ~/...`, `mkfs`, `dd`, force pushes to protected branches), protected credential paths (`.env`, `.ssh`, `id_rsa`, `.aws/credentials`, `.kube/config`, browser profiles), and self-modification of agent hooks/MCP configs; prompts approval for pipe-to-shell patterns; scans `PostToolUse` outputs for indirect prompt injection.
- **Configurable Offline Failure Modes**: `dev_default`, `strict`, and `locked`.
- **CLI Commands**: `agentgate-cli login`, `agentgate-cli hook --host <claude-code|codex>`, `agentgate-cli doctor`, and `agentgate-cli policy pull`.

---

## Repository Layout

```text
src/
  main.rs                 # HTTP server, --stdio MCP mode & --healthcheck entrypoint
  bin/agentgate-cli.rs    # CLI binary for IDE/coding-agent hooks, login, doctor & policy pull
  lib.rs                  # Crate exports
  config.rs               # Environment & startup secret enforcement
  security.rs             # SHA-256 hashing, AES-256-GCM AEAD, signed approval tokens
  domain/                 # Unified enums, pagination & Validate trait
  services/               # Framework-agnostic ScanService & AdminService
  detectors/              # PII, secrets, injection rules, ContentGuard
  policies/               # Policy schema & tighten-only merge engine
  storage/                # SQLite schema, automatic migrations & thread-safe persistence
  approvals/              # Approval workflow, HMAC webhooks, retries & DLQ
  gateway/                # MCP proxy, stdio transport, OAuth 2.1 PKCE, stateless rate limiter
  plugins/                # Plugin manifest validation, lifecycle & sandboxed credentials
  cli/                    # Local coding-agent rule pack, host adapters & decision cache
  api/                    # Axum router, schemas, auth/RBAC deps, thin route adapters
integrations/             # Packages for claude-code, codex, antigravity & vscode
tests/                    # 6 integration & unit test suites (19 tests)
sdk-js/                   # TypeScript/JS client SDK
deploy/                   # Dockerfile, docker-compose.yml, Caddyfile
docs/                     # OWASP LLM Top 10 mapping, threat model, data handling, licenses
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
| `AGENTGATE_ENV` | `dev` | Runtime mode (`dev` or `production`) |
| `AGENTGATE_LISTEN` | `127.0.0.1:8000` (`dev`) / `0.0.0.0:8000` (`production`) | HTTP bind address |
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

Test suites in `tests/` (19 tests total):
- `detectors_and_policy.rs`: Indian PII (Verhoeff/Luhn), secrets, Base64-obfuscated injection, tighten-only policy merging.
- `saas_compliance.rs`: OpenAPI schema, multi-tenancy, RBAC, idempotency (with payload-conflict detection), concurrent approvals, pagination, stateless rate limiting, webhook DLQ.
- `mcp_and_oauth.rs`: JSON-RPC 2.0 conformance, stdio transport, full MCP gateway flow, first-run & rug-pull tool-poisoning quarantine, single-use argument-bound approvals, OAuth 2.1 PKCE & role-escalation guards.
- `plugins_and_evals.rs`: Plugin manifest & path-traversal validation, lifecycle, credential sandboxing, responsive dark/light approval intent UI, AI evals and content benchmarks.
- `cli_hooks.rs`: Coding-agent local rule pack (asserted `< 20 ms` warm in tests; actual latency depends on the machine), `PostToolUse` injection detection, `claude-code`/`codex` adapters, and `dev_default`/`strict`/`locked` offline failure modes.
- `migrations_and_e2e.rs`: Legacy SQLite `ALTER TABLE` schema migrations, legacy v1 credential decryption & AES-256-GCM upgrade, live TCP HTTP E2E, and `agentgate-cli` subprocess tests.

---

## Documentation & License

- [SPEC-combined.md](SPEC-combined.md) -- Full product and architecture specification
- [SECURITY.md](SECURITY.md) -- Supply-chain guarantees and vulnerability reporting
- [docs/data-handling.md](docs/data-handling.md) -- CLI/IDE data handling and privacy defaults
- [docs/owasp-mapping.md](docs/owasp-mapping.md) -- OWASP LLM Top 10 coverage and honest non-coverage
- [docs/threat-model.md](docs/threat-model.md) -- Service trust boundaries and mitigations
- [docs/THIRD_PARTY.md](docs/THIRD_PARTY.md) -- Third-party Rust crate dependencies and licenses
- [bench/RESULTS.md](bench/RESULTS.md) -- Benchmark results and known bypasses

Licensed under the [Apache-2.0 License](LICENSE).
