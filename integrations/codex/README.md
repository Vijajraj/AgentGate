# AgentGate for Codex

## End-to-End Setup

1. **Start the AgentGate server** (from the repo root):
   ```bash
   cargo run --release --bin agentgate
   ```
   In local dev mode, the bootstrap key is `ag_dev_admin_key` (or set `AGENTGATE_BOOTSTRAP_KEY`).

2. **Install `agentgate-cli` onto your `PATH` and log in**:
   ```bash
   cargo install --path . --bin agentgate-cli
   agentgate-cli login --key ag_dev_admin_key
   ```

3. **Connect Codex**:
   - **Option A (Plugin Marketplace)**: Install `agentgate` from `.agents/plugins/marketplace.json`. When Codex prompts for authentication (`ON_INSTALL`), enter your AgentGate API key (e.g. `ag_dev_admin_key`), and **approve the hook trust prompt** so Codex runs `PreToolUse` and `PostToolUse` hooks via `agentgate-cli`.
   - **Option B (Codex CLI `mcp add` with env var)**: If your Codex CLI build prefers environment-variable bearer auth over plugin `api_key` prompts:
     ```bash
     export AGENTGATE_API_KEY=ag_dev_admin_key
     codex mcp add agentgate --url http://127.0.0.1:8000/mcp/codex --bearer-token-env-var AGENTGATE_API_KEY
     ```

4. **Verify**:
   - `tools/list` exposes built-in guardrail tools (`agentgate_scan_text`, `agentgate_check_tool_call`) immediately with no upstream required.
   - To proxy external MCP servers through AgentGate, register an upstream via `POST /v1/upstreams` and `POST /v1/upstreams/{id}/refresh`.
