# AgentGate for Codex

## Prerequisites

1. Install `agentgate-cli` onto your `PATH`:
   ```bash
   cargo install --path ../.. --bin agentgate-cli
   ```
2. Log in (or export `AGENTGATE_API_KEY` for the `mcp.json` bearer token):
   ```bash
   agentgate-cli login --key "$AGENTGATE_API_KEY"
   ```

## Install Plugin

Install `agentgate` from this repository's `.agents/plugins/marketplace.json` in Codex, and **approve the hook trust prompt** so Codex executes `PreToolUse` and `PostToolUse` hooks via `agentgate-cli`.
