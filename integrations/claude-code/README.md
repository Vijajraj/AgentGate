# AgentGate for Claude Code

## Install (2 steps)

1. Install `agentgate-cli` and log in:
   ```bash
   cargo install --path ../.. --bin agentgate-cli
   agentgate-cli login --key "$AGENTGATE_API_KEY"
   ```
2. Add the marketplace and install the plugin in Claude Code:
   ```text
   /plugin marketplace add Vijajraj/AgentGate
   /plugin install agentgate@agentgate-marketplace
   ```
