# AgentGate

**Drop-in security layer for AI chatbots and agents: Content Guardrails + MCP Action Gate.**

> Built for SMEs and agencies (with first-class Indian PII detection for Aadhaar, PAN, GSTIN, UPI, and phone numbers), featuring human-in-the-loop approvals for risky MCP tool calls, tool-poisoning protection, and a unified policy & audit engine.

## Quickstart

```bash
pip install -e ".[dev]"
uvicorn agentgate.api.app:app --reload --port 8000
```

Run tests and the attack-and-defend benchmark:

```bash
pytest -q
python -m bench.run_bench
```

See [SPEC-combined.md](SPEC-combined.md) for the full architecture and API specification.
