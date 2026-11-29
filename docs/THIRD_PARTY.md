# Third-Party Dependencies & Licenses

| Component | Crate | License | Purpose |
|---|---|---|---|
| Web API | `axum`, `tower` | MIT | REST API, routing, and MCP HTTP endpoint |
| Async Runtime | `tokio`, `async-trait` | MIT | Async I/O and trait abstractions |
| Serialization | `serde`, `serde_json` | MIT OR Apache-2.0 | JSON & policy serialization |
| Database | `rusqlite` (bundled SQLite) | MIT | Embedded persistence & audit log |
| HTTP Client | `reqwest` (`rustls-tls`) | MIT OR Apache-2.0 | Upstream MCP forwarding, webhooks & healthcheck |
| Encryption | `aes-gcm` | MIT OR Apache-2.0 | AES-256-GCM AEAD for upstream credentials |
| Hashing & HMAC | `sha2`, `hmac`, `hex`, `base64` | MIT OR Apache-2.0 | API key hashing, PKCE, signed tokens, webhook HMAC |
| Detection & Parsing | `regex`, `url` | MIT OR Apache-2.0 | PII/secrets/injection matching and URL validation |
| IDs & Randomness | `uuid`, `rand` | MIT OR Apache-2.0 | Request IDs, API keys, nonces |
| Test Utilities | `tempfile` (dev) | MIT OR Apache-2.0 | Ephemeral test databases |
