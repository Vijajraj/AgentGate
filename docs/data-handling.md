# Data Handling & Privacy

- **Telemetry**: Disabled by default.
- **Local-only rules**: Destructive command checks, protected credential path checks, and PostToolUse injection scans execute locally without transmitting data.
- **Cloud calls (`/v1/scan/tool-call`)**: Only invoked for ambiguous high-risk calls when configured; string arguments are PII-redacted locally before transmission, and the server stores `args_hash` and `args_redacted` rather than raw secrets.
- **Decision cache**: Stored locally in `~/.agentgate/decision_cache.json` with short TTL (60s).
