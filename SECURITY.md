# Security Policy

## Reporting a Vulnerability

Please report security issues privately to the repository maintainers before public disclosure.

## Supply-Chain & Trust Guarantees for IDE / CLI Integrations

- **No telemetry by default**: `agentgate-cli` sends zero analytics or background telemetry.
- **Local-first evaluation**: Destructive shell rules, protected path checks, and secret detection run locally with no network calls (asserted `< 20 ms` for the 8-case warm rule-pack suite in `tests/cli_hooks.rs`; actual latency depends on the machine).
- **Minimal cloud payload**: When cloud evaluation is invoked, arguments are PII-redacted and hashed before leaving the machine.
- **Self-protection**: `agentgate-cli` blocks agent edits to `.claude/`, `.codex/`, `.mcp.json`, `mcp_config.json`, `hooks.json`, and `~/.agentgate/`.
- **Inspection**: Run `agentgate-cli doctor` at any time to inspect installed config paths, failure mode, and data-handling behavior.
