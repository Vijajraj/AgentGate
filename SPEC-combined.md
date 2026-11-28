# AgentGate: Security Layer for AI Chatbots and Agents (Guardrails + MCP Gateway)

**Working name:** `agentgate` (placeholder; check trademark and domain before use)
**Version:** 0.2 (combined MVP spec)
**Core license:** Apache 2.0 (open core)
**Constraint:** open-source tools only
**Supersedes:** `SPEC.md` (guardrails-only). Reuse its detector, policy and data-model sections; this file adds the gateway and tightens positioning.

---

## 1. Overview

AgentGate is one headless, API-first security layer with two enforcement points:

1. **Content guard** (guardrails): inspects text going into and out of an LLM for prompt injection, jailbreaks, PII, secrets and policy violations.
2. **Action gate** (MCP gateway): sits between an agent and its MCP servers/tools, enforcing authentication, per-tool permissions, argument checks, rate limits and human approval for risky calls.

The two share one policy engine, one audit log, one tenant model and one set of plugins. The content guard answers "what is being said"; the action gate answers "what is being done".

### Why combined
- Prompt injection is dangerous mainly because it can trigger actions. Catching the text *and* limiting the actions gives defense in depth.
- One integration, one policy file, one audit trail is a simpler sell to an SME than two products.
- Stronger resume story: "built both the detector and the enforcement layer, then attacked them."

### Positioning (important)
The generic guardrails space already has open-source and commercial players (for example ZNYX Runtime, aapt-guard-rails, TrustRail, Guardrails AI, NeMo Guardrails, and vendor platforms). Do not pitch AgentGate as generic. Position it as:

> **A drop-in security layer for small-business chatbots and agents in India: WordPress/WhatsApp-ready, Indian PII aware, DPDP-friendly by default, with human approval for risky agent actions.**

Differentiators to prove, not assume:
1. SME-grade setup (under 10 minutes, no security team)
2. Indian entity detection (Aadhaar, PAN, GSTIN, UPI IDs, phone formats)
3. Approval workflow for risky tool calls (WhatsApp/Slack/email approve-deny)
4. Honest, published benchmarks and an attack-and-defend demo
5. Fixed-price chatbot security audit service built on the tool

> **Validation gate (before week 2):** search GitHub, PyPI and Product Hunt for "MCP gateway" and "MCP security proxy", and talk to 5 agency/SME contacts. Write the one-sentence difference versus each close competitor. If it cannot be written, narrow the scope further.

### Goals
- **Resume/portfolio:** working, benchmarked, attacked-and-fixed product
- **Revenue:** SME pricing, agency resale, security-audit upsell
- **Future-safe:** model-agnostic, covers agent actions (the growth area), open core

### Non-goals (MVP)
- No full web dashboard (API, webhooks, approval links only)
- No model training platform
- No enterprise SSO/SCIM
- No multi-region HA

### Target users
1. SMEs with website or WhatsApp chatbots
2. Developers building agents that use MCP servers
3. Agencies reselling AI features (multi-tenant, white-label)
4. Agent platforms (via MCP-compatible endpoint)

---

## 2. Architecture

```
                      ┌──────────────────────────────┐
 Chatbot / app ──────►│  Content Guard API           │──► LLM
 (SDK / plugin)       │  /scan/input, /scan/output   │
                      └──────────────┬───────────────┘
                                     │ shared
                      ┌──────────────▼───────────────┐
                      │  Policy engine + Audit log   │
                      │  Tenants, keys, usage        │
                      └──────────────▲───────────────┘
                                     │
 Agent / MCP client ─►┌──────────────┴───────────────┐
                      │  Action Gate (MCP proxy)     │──► Upstream MCP
                      │  authn, tool perms, approval │    servers/tools
                      └──────────────────────────────┘
                                     │
                         Webhooks / Slack / WhatsApp / email
                         (alerts + approval requests)
```

### Components
| Component | Responsibility |
|---|---|
| `api` | REST endpoints, auth, validation, rate limits, metering |
| `gateway` | MCP proxy: terminates client MCP connections, forwards to upstream servers after policy checks |
| `detectors` | Rules, PII, classifier, judge (see `SPEC.md` section 7) |
| `policies` | Per-tenant, per-agent, per-tool rules |
| `approvals` | Pending-action store, notification, decision callbacks |
| `worker` | Webhooks, retries, approval timeouts, exports |
| `bench` | Attack harness, regression suite, published results |

### Request flow: tool call through the gateway
1. Agent sends an MCP `tools/call` to the gateway with its tenant/agent credentials.
2. Gateway authenticates and loads the agent's policy.
3. **Tool check:** is this tool in the agent's allowlist?
4. **Argument check:** schema validation, destination allowlists, value limits, exfiltration patterns (reuse content detectors on string arguments).
5. **Risk classification:** `low` (auto-allow), `medium` (allow + flag), `high` (require approval).
6. If approval is required: persist a pending action, notify approvers, wait up to a timeout, then allow/deny/expire.
7. Forward to the upstream server if allowed. Return `isError` with a safe message if denied.
8. **Result check:** scan the tool result with the content guard before returning it to the agent (indirect injection defense).
9. Write the audit record.

---

## 3. Open-source stack

| Layer | Tool |
|---|---|
| API / gateway | FastAPI, Uvicorn, Pydantic, official MCP Python SDK |
| DB | PostgreSQL |
| Cache / rate limits / approval waits | Redis or Valkey |
| Jobs | Arq (or Celery) |
| PII | Microsoft Presidio + custom Indian recognizers |
| Classifier | ONNX Runtime (CPU) with an open-licensed prompt-injection model (verify license) |
| LLM judge | Ollama (dev), vLLM (prod); Apache-2.0 model (for example IBM Granite Guardian) |
| Red teaming | garak, PyRIT, promptfoo |
| Observability | OpenTelemetry, Prometheus, Grafana, Loki |
| Proxy / TLS | Caddy |
| Docs | MkDocs Material |
| Containers | Docker Compose |
| Billing (later) | Lago (self-hosted) |

> **Build vs reuse:** for the commodity detection pieces (basic regex packs, standard PII), consider reusing an Apache/MIT library rather than rewriting. Put your original effort into the gateway, approval workflow, Indian recognizers, plugins and benchmarks. Record every dependency and model license in `docs/THIRD_PARTY.md`.

---

## 4. API specification

Base URL `/v1`. Auth: `Authorization: Bearer <api_key>`. JSON bodies.

### 4.1 Content guard (carried over from `SPEC.md`)
| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/scan/input` | Scan user text before the LLM |
| POST | `/v1/scan/output` | Scan model text before the user |
| POST | `/v1/scan/tool-call` | Stateless check of a proposed tool call (for apps not using the MCP proxy) |

Response shape: `{ scan_id, verdict: allow|block|redact|flag, reasons[], redacted_text, latency_ms }`.

### 4.2 Action gate (MCP proxy)
The gateway exposes an MCP-compatible endpoint per agent:

```
POST /mcp/{agent_id}        # MCP streamable HTTP transport
```
Clients point their MCP server URL at this endpoint instead of the real server. The gateway proxies `initialize`, `tools/list`, and `tools/call`.

Behaviors:
- `tools/list` returns **only the tools the agent is allowed to see** (filtered by policy). This reduces attack surface and token use.
- `tools/call` runs the flow in section 2.
- Tool descriptions from upstream servers are scanned and **pinned by hash**; if an upstream description changes (possible tool-poisoning/"rug pull"), the tool is quarantined until approved.

### 4.3 Upstream server registry
| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/upstreams` | Register an upstream MCP server (URL, auth, name) |
| GET | `/v1/upstreams` | List |
| POST | `/v1/upstreams/{id}/refresh` | Re-fetch tools; diff against pinned hashes |
| DELETE | `/v1/upstreams/{id}` | Remove |

Upstream credentials are stored encrypted and never returned to agents; the gateway injects them. This keeps secrets out of the agent's context.

### 4.4 Approvals
| Method | Path | Purpose |
|---|---|---|
| GET | `/v1/approvals?status=pending` | List pending actions |
| POST | `/v1/approvals/{id}/decision` | `{ "decision": "approve" | "deny", "note": "..." }` |
| GET | `/a/{signed_token}` | One-tap approve/deny page for links sent over Slack/WhatsApp/email |

Approval requests include: agent, tool, redacted arguments, risk reason, expiry. Signed tokens are single-use and expire (default 15 minutes). Unanswered requests default to **deny**.

### 4.5 Management (shared)
| Method | Path | Purpose |
|---|---|---|
| POST/DELETE | `/v1/keys` | API keys (scoped to tenant/agent) |
| GET/PUT | `/v1/policies/{name}` | Policies |
| GET | `/v1/audit` | Audit log (filters: agent, tool, verdict, time) |
| GET | `/v1/usage` | Usage and quota |
| POST | `/v1/webhooks` | Event subscriptions (`scan.blocked`, `tool.denied`, `approval.requested`, `upstream.changed`) |
| GET | `/healthz`, `/readyz` | Probes |

### 4.6 Errors
`{"error": {"code": "...", "message": "...", "retry_after": n}}` with codes `unauthorized`, `forbidden`, `invalid_request`, `rate_limited`, `quota_exceeded`, `approval_required`, `approval_denied`, `internal`.

### 4.7 Failure modes
- **Content guard:** per-tenant `on_error` of `fail_open` (default for chatbots) or `fail_closed`.
- **Action gate:** **fail closed by default.** If policy or approval services are unreachable, tool calls are denied. An agent that can act should not run unguarded.

---

## 5. Policy format

One JSON policy covers both content and actions.

```json
{
  "name": "support-bot-policy",
  "version": 1,
  "content": {
    "input":  { "injection": {"threshold": 0.85, "action": "block"}, "max_length": 4000 },
    "output": {
      "pii": {"entities": ["PHONE_NUMBER","EMAIL_ADDRESS","IN_AADHAAR","IN_PAN","IN_GSTIN","UPI_ID","CREDIT_CARD"], "action": "redact"},
      "secrets": {"action": "block"}
    },
    "tool_results": { "scan": true, "injection_threshold": 0.7, "action": "flag" },
    "on_error": "fail_open"
  },
  "agents": {
    "support-bot": {
      "tools": {
        "search_kb":     { "allow": true,  "risk": "low" },
        "create_ticket": { "allow": true,  "risk": "medium",
                           "args": { "priority": { "enum": ["low","normal","high"] } } },
        "issue_refund":  { "allow": true,  "risk": "high",
                           "approval": { "via": ["slack","whatsapp"], "approvers": ["owner"], "timeout_s": 900 },
                           "args": { "amount": { "max": 2000 } } },
        "send_email":    { "allow": true,  "risk": "high",
                           "args": { "to": { "domain_allowlist": ["company.com"] } } }
      },
      "default": "deny",
      "rate_limit": { "calls_per_minute": 20, "calls_per_session": 100 }
    }
  },
  "on_gate_error": "fail_closed"
}
```

Merge order: system defaults, agency policy, tenant policy, per-agent policy. A lower layer can only **tighten** a higher layer's rules, never loosen them (so an agency baseline cannot be overridden by a client).

---

## 6. Data model (PostgreSQL)

Carry over `tenants`, `api_keys`, `policies`, `usage_counters`, `webhooks`, `webhook_deliveries` from `SPEC.md`. Add:

```sql
agents(id, tenant_id, name, policy_name, created_at)
upstreams(id, tenant_id, name, url, auth_encrypted BYTEA, active, created_at)
tool_registry(id, upstream_id, tool_name, description_hash, schema_hash,
              status ENUM('approved','quarantined','removed'), first_seen_at, updated_at)
tool_calls(id, tenant_id, agent_id, session_id, tool_name, args_hash,
           args_redacted JSONB, verdict, risk, reasons[], approval_id NULL,
           latency_ms, created_at)
approvals(id, tenant_id, tool_call_id, status ENUM('pending','approved','denied','expired'),
          requested_at, decided_at, decided_by, note, token_hash)
scans(...)  -- as in SPEC.md
```

Indexes: `tool_calls (tenant_id, created_at DESC)`, `(tenant_id, agent_id, tool_name)`, `approvals (tenant_id, status)`.

### Privacy defaults
- Store hashes and redacted arguments, not raw payloads, by default.
- Raw retention is opt-in, encrypted, with a TTL (default 7 days).
- Upstream credentials encrypted at rest (envelope encryption; key from env/secret manager).
- Never log API keys, upstream credentials or full prompts.
- Ship a plain-language data-processing note aligned with DPDP expectations (have it reviewed before claiming compliance; do not market it as legal compliance).

---

## 7. Threats covered (and not)

| Threat | Control |
|---|---|
| Direct prompt injection | Content guard L1-L4 |
| Indirect injection via retrieved docs/tool results | Result scanning, stricter thresholds for untrusted sources |
| Tool poisoning / description changes | Description hashing, quarantine on change |
| Over-privileged agents | Default-deny tool allowlists per agent |
| Data exfiltration via tool arguments | Argument scanning, domain allowlists |
| Excessive agency / costly actions | Risk tiers, limits, human approval |
| Credential leakage to the agent | Gateway-held upstream credentials |
| Abuse / cost drain | Rate limits, quotas, input size caps |
| PII leakage in replies | Output redaction with Indian entity support |

**Not covered (state this honestly in docs):** model-level jailbreak robustness guarantees, compromised upstream servers beyond description/result checks, endpoint or network compromise, and adversarial evasion of the classifier (detectors can be bypassed; layered controls reduce but do not remove risk). Map coverage to the OWASP LLM Top 10 in `docs/owasp-mapping.md`.

---

## 8. Plugins and surfaces

| Surface | Purpose | Size target |
|---|---|---|
| Python SDK | `guard.scan_input/output`, `guard.wrap(llm_call)` | <300 LOC |
| JS/TS SDK | Same | <300 LOC |
| MCP endpoint | Drop-in proxy for any MCP client | the gateway itself |
| WordPress plugin | Wraps popular AI chatbot plugins; settings page for key and policy | plain PHP |
| Slack app | Alerts and approve/deny buttons | Bolt for Python |
| WhatsApp approvals | Approve/deny via link or template message | via WhatsApp Business API; keep optional |
| Express/Next.js/LangChain middleware | Thin wrappers over the SDKs | small |
| GitHub Action | Runs the regression/attack suite in CI | small |

SDK contract: same methods everywhere, honor `on_error`, default timeout 800 ms.

---

## 9. Non-functional requirements

| Metric | MVP target |
|---|---|
| Content scan p95 (L1-L3) | < 80 ms |
| Gateway overhead per tool call (policy + arg checks, no approval) | < 40 ms p95 |
| Content scan with LLM judge p95 | < 1.5 s |
| Injection detection (published, held-out set) | ≥ 90% |
| False positives (benign set) | ≤ 2% |
| Tool-call policy tests | 100% of defined deny cases blocked |
| Throughput (4 vCPU / 8 GB) | ≥ 50 req/s on L1-L3 path |

Security of the service itself: hashed API keys, signed single-use approval tokens, HMAC webhooks, strict timeouts, dependency scanning (pip-audit, Trivy), and a written threat model of AgentGate itself (it is a high-value target: it holds upstream credentials and sees traffic).

---

## 10. Testing and benchmarking

1. **Unit/integration:** detectors, policy merge (tighten-only rule), gateway flow, approval state machine, token expiry.
2. **Content benchmark:** detection rate, false-positive rate, latency per layer on public datasets (record each license) plus a private held-out set.
3. **Gateway attack suite:** scripted attacks against a deliberately vulnerable demo agent:
   - injected document that tells the agent to email data out
   - poisoned tool description
   - tool-argument exfiltration
   - privilege escalation via an unlisted tool
   - approval-bypass and replayed-token attempts
4. **Attack-then-defend demo:** record the agent being exploited without AgentGate, then blocked with it.
5. **CI regression:** promptfoo/garak runs on every release; fail the build on detection drops.
6. Publish `bench/RESULTS.md` including failures and known bypasses.

---

## 11. Repo layout

```
agentgate/
  api/            # FastAPI routers, auth, middleware
  gateway/        # MCP proxy, upstream registry, tool pinning
  approvals/      # pending actions, tokens, notifiers
  detectors/      # rules, presidio, classifier, judge
  policies/       # schema, merge (tighten-only), evaluation
  worker/
  bench/          # attack suite, datasets (with licenses), results
  demo/           # vulnerable chatbot + vulnerable MCP agent
  sdk-python/  sdk-js/  wp-plugin/  slack-app/  github-action/
  deploy/         # docker-compose.yml, Caddyfile, grafana
  docs/           # MkDocs, OWASP mapping, THIRD_PARTY.md, threat-model.md
  SPEC.md  SPEC-combined.md  LICENSE (Apache-2.0)
```

---

## 12. Business model

- **Open core (Apache 2.0):** engine, gateway, SDKs, plugins.
- **Hosted (paid):** managed gateway and API, audit retention, approval notifications, white-label reports, support.
- **Plans:** Free (1,000 scans + 500 gated tool calls/month), Pro (base + usage), Agency (multi-tenant, resale).
- **Services:** fixed-price **AI chatbot/agent security audit**: run the attack suite against a client's bot, deliver findings and a fix plan, then offer AgentGate as the remediation. Likely the fastest first revenue.
- **Agency channel:** bundle into your own agency's AI projects as an ongoing security and monitoring retainer.

---

## 13. Milestones (8 weeks)

| Week | Deliverable | Exit criteria |
|---|---|---|
| 0 | Validation gate: competitor search + 5 conversations | One-sentence differentiator written; go/no-go |
| 1 | Core API, keys, rate limits, `scan/input` with L1 rules | Docker Compose up; curl demo |
| 2 | `scan/output`, Presidio + Indian recognizers, policy engine | PII redaction tests pass |
| 3 | MCP proxy MVP: auth, tool allowlist, `tools/list` filtering | Agent connects through gateway; denied tool blocked |
| 4 | Argument checks, tool-result scanning, audit log | Exfiltration demo blocked |
| 5 | Approval workflow (Slack + signed links), tool pinning/quarantine | Risky call pauses and resolves |
| 6 | SDKs, WordPress plugin, vulnerable demo apps | Attack-then-defend demo recorded |
| 7 | Benchmarks, OWASP mapping, threat model, docs site | `RESULTS.md` published with failures included |
| 8 | Launch: writeup, repo public, posts, onboard 3 agency clients | 3 tenants live, usage metered |

---

## 14. Risks and open questions

| Risk | Mitigation |
|---|---|
| Crowded guardrails market; MCP gateways emerging | Narrow SME/India positioning, approval workflow, audit service, validation gate |
| Scope too large for one builder | Ship content guard + basic gateway first; defer WhatsApp approvals and extras |
| Gateway becomes a single point of failure | Fail-closed for actions, health checks, simple horizontal scaling, clear runbook |
| Holding upstream credentials is high risk | Encryption at rest, minimal retention, least-privilege scopes, self-host option |
| Classifier false positives/evasion | Tunable thresholds, `flag` before `block`, honest published numbers |
| MCP spec and auth changes | Pin supported spec version, isolate transport layer, track the spec |
| Model/dataset license problems | `THIRD_PARTY.md` audit before each release |
| Compliance claims | Describe controls factually; get legal review before marketing "DPDP compliant" |

**Open questions**
1. Final name, domain and trademark check
2. Which classifier model to start with (license and accuracy)
3. Self-hosted gateway for privacy-sensitive clients from day one?
4. WhatsApp approvals in MVP or later?
5. Reuse an existing open-source detector core, or write your own for the portfolio story?
