# OWASP LLM Top 10 Mapping

| OWASP Risk | AgentGate Control | Status |
|---|---|---|
| LLM01: Prompt Injection | Content Guard L1-L2 rules + tool-result scanning | Implemented (MVP) |
| LLM02: Insecure Output Handling | Output PII/secrets scanning and redaction | Implemented (MVP) |
| LLM06: Sensitive Information Disclosure | Indian PII (Aadhaar, PAN, GSTIN, UPI) + secrets redaction | Implemented (MVP) |
| LLM07: Insecure Plugin / Tool Design | MCP Action Gate: description hashing, rug-pull quarantine, arg validation | Implemented (MVP) |
| LLM08: Excessive Agency | Default-deny tool allowlists, risk tiers, human approval workflow | Implemented (MVP) |
| LLM10: Unbounded Consumption | Per-agent rate limits and input length caps | Implemented (MVP) |

## Honest Non-Coverage
- Model-level jailbreak robustness guarantees
- Compromised upstream MCP servers beyond description/schema pinning and result scanning
- Endpoint or host network compromise
- Adversarial evasion of heuristic/classifier detectors
