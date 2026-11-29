use async_trait::async_trait;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Instant;
use url::Url;
use uuid::Uuid;

use crate::approvals::ApprovalService;
use crate::detectors::guard::ContentGuard;
use crate::detectors::injection::score_injection;
use crate::detectors::pii::redact_pii;
use crate::detectors::secrets::detect_secrets;
use crate::gateway::rate_limit::RateLimiter;
use crate::policies::schema::{AgentPolicy, DefaultAccess, PolicyDocument, RiskLevel, ToolPolicy};
use crate::security::{decrypt_secret, encrypt_secret, hash_secret};
use crate::storage::db::{Database, UpstreamRecord};

#[async_trait]
pub trait UpstreamRpcClient: Send + Sync {
    async fn call(&self, url: &str, auth_header: Option<&str>, payload: Value) -> Result<Value, String>;
}

pub struct ReqwestRpcClient {
    client: reqwest::Client,
}

impl Default for ReqwestRpcClient {
    fn default() -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
        }
    }
}

#[async_trait]
impl UpstreamRpcClient for ReqwestRpcClient {
    async fn call(&self, url: &str, auth_header: Option<&str>, payload: Value) -> Result<Value, String> {
        let mut req = self.client.post(url).json(&payload);
        if let Some(auth) = auth_header {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await.map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("Upstream HTTP {}", resp.status()));
        }
        resp.json::<Value>().await.map_err(|e| e.to_string())
    }
}

fn extract_domain(value: &str) -> Option<String> {
    if value.contains('@') && !value.contains("://") {
        return value.rsplit_once('@').map(|(_, d)| d.trim().to_lowercase());
    }
    if value.contains("://") {
        return Url::parse(value)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_lowercase()));
    }
    None
}

fn redact_args(args: &Value, entities: &[String]) -> Value {
    match args {
        Value::String(s) => Value::String(redact_pii(s, Some(entities)).0),
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                out.insert(k.clone(), redact_args(v, entities));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn canonical_json(val: &Value) -> String {
    match val {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let items: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{}:{}", serde_json::to_string(k).unwrap(), canonical_json(&map[k])))
                .collect();
            format!("{{{}}}", items.join(","))
        }
        Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(canonical_json).collect();
            format!("[{}]", items.join(","))
        }
        _ => serde_json::to_string(val).unwrap(),
    }
}

pub struct McpGateway {
    pub db: Arc<Database>,
    pub guard: ContentGuard,
    pub approvals: Arc<ApprovalService>,
    pub rate_limiter: RateLimiter,
    pub master_key: String,
    pub rpc_client: Arc<dyn UpstreamRpcClient>,
}

impl McpGateway {
    pub fn new(
        db: Arc<Database>,
        approvals: Arc<ApprovalService>,
        master_key: String,
        rpc_client: Arc<dyn UpstreamRpcClient>,
    ) -> Self {
        Self {
            db: Arc::clone(&db),
            guard: ContentGuard,
            approvals,
            rate_limiter: RateLimiter::new(db),
            master_key,
            rpc_client,
        }
    }

    pub fn register_upstream(
        &self,
        tenant_id: &str,
        name: &str,
        url: &str,
        auth_header: Option<&str>,
    ) -> UpstreamRecord {
        let enc = auth_header.map(|h| encrypt_secret(h, &self.master_key));
        self.db.create_upstream(tenant_id, name, url, enc.as_deref())
    }

    async fn rpc_upstream(
        &self,
        url: &str,
        auth_encrypted: Option<&[u8]>,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        let auth = match auth_encrypted {
            Some(blob) => Some(decrypt_secret(blob, &self.master_key).map_err(|e| e.to_string())?),
            None => None,
        };
        let payload = json!({
            "jsonrpc": "2.0",
            "id": &Uuid::new_v4().simple().to_string()[..8],
            "method": method,
            "params": params,
        });
        self.rpc_client.call(url, auth.as_deref(), payload).await
    }

    pub async fn refresh_upstream(&self, tenant_id: &str, upstream_id: &str) -> Result<Value, String> {
        let upstream = self
            .db
            .get_upstream(tenant_id, upstream_id)
            .ok_or_else(|| "Upstream not found".to_string())?;
        let rpc_res = self
            .rpc_upstream(&upstream.url, upstream.auth_encrypted.as_deref(), "tools/list", json!({}))
            .await?;
        let tools = rpc_res
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(|t| t.as_array())
            .cloned()
            .unwrap_or_default();

        let mut results = Vec::new();
        for t in tools {
            let name = t.get("name").and_then(|v| v.as_str()).unwrap_or_default();
            let desc = t.get("description").and_then(|v| v.as_str()).unwrap_or("");
            let schema_val = t.get("inputSchema").cloned().unwrap_or_else(|| json!({}));
            let schema_str = canonical_json(&schema_val);
            let desc_hash = hash_secret(desc);
            let schema_hash = hash_secret(&schema_str);
            let (inj_score, _) = score_injection(desc);
            let sec_hits = detect_secrets(desc);
            let initial_status = if inj_score >= 0.70 || !sec_hits.is_empty() {
                "quarantined"
            } else {
                "approved"
            };
            let entry = self
                .db
                .upsert_tool_registry(upstream_id, name, desc, &schema_str, &desc_hash, &schema_hash, initial_status);
            if entry.get("changed").and_then(|v| v.as_bool()).unwrap_or(false) || initial_status == "quarantined" {
                self.approvals
                    .emit_webhook(
                        tenant_id,
                        "upstream.changed",
                        json!({
                            "upstream_id": upstream_id,
                            "tool_name": name,
                            "status": entry["status"],
                        }),
                    )
                    .await;
            }
            results.push(entry);
        }
        Ok(json!({ "upstream_id": upstream_id, "tools": results }))
    }

    fn validate_args(
        &self,
        arguments: &serde_json::Map<String, Value>,
        tool_policy: &ToolPolicy,
        policy: &PolicyDocument,
    ) -> Vec<String> {
        let mut reasons = Vec::new();
        for (arg_name, constraint) in &tool_policy.args {
            let Some(val) = arguments.get(arg_name) else {
                continue;
            };
            if let Some(enum_vals) = &constraint.enum_values {
                if !enum_vals.contains(val) {
                    reasons.push(format!("arg:{arg_name}:not_in_enum"));
                }
            }
            if let Some(min_v) = constraint.min {
                if let Some(num) = val.as_f64() {
                    if num < min_v {
                        reasons.push(format!("arg:{arg_name}:below_min({num}<{min_v})"));
                    }
                }
            }
            if let Some(max_v) = constraint.max {
                if let Some(num) = val.as_f64() {
                    if num > max_v {
                        reasons.push(format!("arg:{arg_name}:exceeds_max({num}>{max_v})"));
                    }
                }
            }
            if let Some(max_len) = constraint.max_length {
                if let Some(s) = val.as_str() {
                    if s.chars().count() > max_len {
                        reasons.push(format!("arg:{arg_name}:exceeds_max_length"));
                    }
                }
            }
            if let Some(allowlist) = &constraint.domain_allowlist {
                if let Some(s) = val.as_str() {
                    let domain = extract_domain(s);
                    let ok = domain
                        .as_ref()
                        .map(|d| allowlist.iter().any(|a| a.eq_ignore_ascii_case(d)))
                        .unwrap_or(false);
                    if !ok {
                        reasons.push(format!(
                            "arg:{arg_name}:domain_not_allowed({})",
                            domain.unwrap_or_else(|| "none".into())
                        ));
                    }
                }
            }
        }

        for (arg_name, val) in arguments {
            if let Some(s) = val.as_str() {
                for sec in detect_secrets(s) {
                    reasons.push(format!("arg:{arg_name}:{sec}"));
                }
                let (score, inj) = score_injection(s);
                if score >= policy.content.input.injection.threshold {
                    for i in inj {
                        reasons.push(format!("arg:{arg_name}:{i}"));
                    }
                }
            }
        }
        reasons
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_evaluation(
        &self,
        t0: Instant,
        call_id: &str,
        tenant_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        tool_name: &str,
        args_hash: &str,
        args_redacted: &Value,
        verdict: &str,
        risk: &str,
        reasons: Vec<String>,
        approval_id: Option<&str>,
        emit_denied_hook: bool,
        extra: Option<Value>,
    ) -> Value {
        let latency_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
        self.db.record_tool_call(
            call_id,
            tenant_id,
            agent_id,
            session_id,
            tool_name,
            args_hash,
            args_redacted,
            verdict,
            risk,
            &reasons,
            approval_id,
            latency_ms,
        );
        if emit_denied_hook {
            self.approvals
                .emit_webhook(
                    tenant_id,
                    "tool.denied",
                    json!({ "agent_id": agent_id, "tool_name": tool_name, "reasons": reasons }),
                )
                .await;
        }
        let mut out = json!({
            "call_id": call_id,
            "verdict": verdict,
            "risk": risk,
            "reasons": reasons,
            "latency_ms": latency_ms,
        });
        if let Some(aid) = approval_id {
            out["approval_id"] = Value::String(aid.to_string());
        }
        if let Some(Value::Object(map)) = extra {
            for (k, v) in map {
                out[k] = v;
            }
        }
        out
    }

    pub async fn evaluate_tool_call(
        &self,
        tenant_id: &str,
        agent_id: &str,
        tool_name: &str,
        arguments: &Value,
        policy: &PolicyDocument,
        session_id: Option<&str>,
        approval_id: Option<&str>,
    ) -> Value {
        let t0 = Instant::now();
        let call_id = format!("tc_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let args_hash = hash_secret(&canonical_json(arguments));
        let args_redacted = redact_args(arguments, &policy.content.output.pii.entities);

        let agent_policy = policy.agents.get(agent_id).cloned().unwrap_or_else(AgentPolicy::default);
        if let Err(rate_reason) = self.rate_limiter.check_and_record(
            tenant_id,
            agent_id,
            agent_policy.rate_limit.calls_per_minute,
            agent_policy.rate_limit.calls_per_session,
            session_id,
        ) {
            return self
                .finish_evaluation(
                    t0, &call_id, tenant_id, agent_id, session_id, tool_name, &args_hash, &args_redacted,
                    "block", "high", vec![rate_reason], None, false, None,
                )
                .await;
        }

        if let Some(reg) = self.db.get_tool_for_tenant(tenant_id, tool_name) {
            if reg.status == "quarantined" {
                return self
                    .finish_evaluation(
                        t0, &call_id, tenant_id, agent_id, session_id, tool_name, &args_hash, &args_redacted,
                        "block", "high", vec!["tool:quarantined_description_changed".into()], None, true, None,
                    )
                    .await;
            }
        }

        let tool_policy = match agent_policy.tools.get(tool_name) {
            Some(tp) => tp.clone(),
            None => {
                if agent_policy.default == DefaultAccess::Deny && !Self::is_builtin_tool(tool_name) {
                    return self
                        .finish_evaluation(
                            t0, &call_id, tenant_id, agent_id, session_id, tool_name, &args_hash, &args_redacted,
                            "block", "high", vec![format!("policy:tool_not_allowed({tool_name})")], None, true, None,
                        )
                        .await;
                }
                ToolPolicy {
                    allow: true,
                    risk: RiskLevel::Low,
                    ..Default::default()
                }
            }
        };

        if !tool_policy.allow {
            return self
                .finish_evaluation(
                    t0, &call_id, tenant_id, agent_id, session_id, tool_name, &args_hash, &args_redacted,
                    "block", "high", vec![format!("policy:tool_explicitly_denied({tool_name})")], None, true, None,
                )
                .await;
        }

        if tool_name != "agentgate_scan_text" {
            if let Some(arg_map) = arguments.as_object() {
                let arg_reasons = self.validate_args(arg_map, &tool_policy, policy);
                if !arg_reasons.is_empty() {
                    return self
                        .finish_evaluation(
                            t0, &call_id, tenant_id, agent_id, session_id, tool_name, &args_hash, &args_redacted,
                            "block", "high", arg_reasons, None, true, None,
                        )
                        .await;
                }
            }
        }

        let risk = tool_policy.risk;
        if risk == RiskLevel::High {
            if let Some(aid) = approval_id {
                return match self
                    .db
                    .consume_approval(tenant_id, aid, agent_id, tool_name, &args_hash)
                {
                    Ok(()) => {
                        self.finish_evaluation(
                            t0, &call_id, tenant_id, agent_id, session_id, tool_name, &args_hash, &args_redacted,
                            "allow", risk.as_str(), vec!["approval:approved".into()], Some(aid), false, None,
                        )
                        .await
                    }
                    Err(reason) => {
                        self.finish_evaluation(
                            t0, &call_id, tenant_id, agent_id, session_id, tool_name, &args_hash, &args_redacted,
                            "block", risk.as_str(), vec![reason.into()], Some(aid), false, None,
                        )
                        .await
                    }
                };
            }
            let timeout_s = tool_policy.approval.as_ref().map(|a| a.timeout_s).unwrap_or(900);
            let apr = self
                .approvals
                .request_approval(
                    tenant_id,
                    &call_id,
                    agent_id,
                    tool_name,
                    &args_hash,
                    &args_redacted,
                    &format!("high_risk_tool:{tool_name}"),
                    timeout_s,
                )
                .await;
            let apr_id = apr["id"].as_str().unwrap_or("").to_string();
            return self
                .finish_evaluation(
                    t0, &call_id, tenant_id, agent_id, session_id, tool_name, &args_hash, &args_redacted,
                    "approval_required", risk.as_str(), vec!["risk:high_requires_approval".into()], Some(&apr_id), false,
                    Some(json!({
                        "approval_url": apr["approval_url"],
                        "approval_token": apr["approval_token"],
                    })),
                )
                .await;
        }

        let verdict = if risk == RiskLevel::Medium { "flag" } else { "allow" };
        let reasons = if risk == RiskLevel::Medium {
            vec!["risk:medium_flagged".into()]
        } else {
            Vec::new()
        };
        self.finish_evaluation(
            t0, &call_id, tenant_id, agent_id, session_id, tool_name, &args_hash, &args_redacted,
            verdict, risk.as_str(), reasons, None, false, None,
        )
        .await
    }

    fn mcp_tool_error(rpc_id: Value, message: impl Into<String>) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "isError": true,
                "content": [{ "type": "text", "text": message.into() }],
            },
        })
    }

    fn is_builtin_tool(name: &str) -> bool {
        matches!(name, "agentgate_scan_text" | "agentgate_check_tool_call")
    }

    fn builtin_tools() -> Vec<Value> {
        vec![
            json!({
                "name": "agentgate_scan_text",
                "description": "Scan text (prompt, file content, or tool output) for prompt injection, secrets, and PII using the active AgentGate policy.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "text": { "type": "string", "description": "Text to scan" },
                        "direction": { "type": "string", "enum": ["input", "output"], "default": "input" }
                    },
                    "required": ["text"]
                }
            }),
            json!({
                "name": "agentgate_check_tool_call",
                "description": "Dry-run policy and argument safety check for a planned tool call.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tool_name": { "type": "string" },
                        "arguments": { "type": "object" }
                    },
                    "required": ["tool_name"]
                }
            }),
        ]
    }

    async fn handle_builtin_tool(
        &self,
        tenant_id: &str,
        agent_id: &str,
        rpc_id: Value,
        tool_name: &str,
        arguments: &Value,
        policy: &PolicyDocument,
    ) -> Option<Value> {
        match tool_name {
            "agentgate_scan_text" => {
                let text = arguments.get("text").and_then(|v| v.as_str()).unwrap_or("");
                let dir = arguments.get("direction").and_then(|v| v.as_str()).unwrap_or("input");
                let scan = if dir == "output" {
                    self.guard.scan_output(text, policy)
                } else {
                    self.guard.scan_input(text, policy)
                };
                let body = serde_json::to_string_pretty(&scan).unwrap_or_default();
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "content": [{ "type": "text", "text": body }]
                    }
                }))
            }
            "agentgate_check_tool_call" => {
                let target_tool = arguments
                    .get("tool_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let target_args = arguments.get("arguments").cloned().unwrap_or_else(|| json!({}));
                let res = self
                    .evaluate_tool_call(tenant_id, agent_id, target_tool, &target_args, policy, None, None)
                    .await;
                let body = serde_json::to_string_pretty(&res).unwrap_or_default();
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "content": [{ "type": "text", "text": body }]
                    }
                }))
            }
            _ => None,
        }
    }

    fn handle_tools_list(&self, tenant_id: &str, agent_id: &str, rpc_id: Value, policy: &PolicyDocument) -> Value {
        let agent_policy = policy.agents.get(agent_id).cloned().unwrap_or_else(AgentPolicy::default);
        let is_visible = |name: &str| -> bool {
            agent_policy
                .tools
                .get(name)
                .map(|tp| tp.allow)
                .unwrap_or(agent_policy.default == DefaultAccess::Allow)
        };
        let mut visible: Vec<Value> = self
            .db
            .list_tools_for_tenant(tenant_id)
            .into_iter()
            .filter(|t| t.status == "approved")
            .filter(|t| is_visible(&t.tool_name))
            .map(|t| {
                json!({
                    "name": t.tool_name,
                    "description": t.description,
                    "inputSchema": serde_json::from_str::<Value>(&t.schema_json).unwrap_or_else(|_| json!({})),
                })
            })
            .collect();
        for bt in Self::builtin_tools() {
            if let Some(name) = bt.get("name").and_then(|v| v.as_str()) {
                let already_present = visible.iter().any(|v| v.get("name").and_then(|n| n.as_str()) == Some(name));
                let allowed_builtin = agent_policy.tools.get(name).map(|tp| tp.allow).unwrap_or(true);
                if !already_present && allowed_builtin {
                    visible.push(bt);
                }
            }
        }
        json!({ "jsonrpc": "2.0", "id": rpc_id, "result": { "tools": visible } })
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_tools_call(
        &self,
        tenant_id: &str,
        agent_id: &str,
        rpc_id: Value,
        params: &Value,
        policy: &PolicyDocument,
        session_id: Option<&str>,
        approval_id: Option<&str>,
    ) -> Value {
        let Some(tool_name) = params.get("name").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
            return json!({ "jsonrpc": "2.0", "id": rpc_id, "error": { "code": -32602, "message": "Invalid params: 'name' must be a non-empty string" } });
        };
        let arguments = match params.get("arguments") {
            None | Some(Value::Null) => json!({}),
            Some(v) if v.is_object() => v.clone(),
            Some(_) => {
                return json!({ "jsonrpc": "2.0", "id": rpc_id, "error": { "code": -32602, "message": "Invalid params: 'arguments' must be an object" } });
            }
        };

        let decision = self
            .evaluate_tool_call(tenant_id, agent_id, tool_name, &arguments, policy, session_id, approval_id)
            .await;
        match decision["verdict"].as_str().unwrap_or("block") {
            "block" => {
                let reasons = decision["reasons"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(", "))
                    .unwrap_or_default();
                return Self::mcp_tool_error(rpc_id, format!("Blocked by AgentGate: {reasons}"));
            }
            "approval_required" => {
                let aid = decision["approval_id"].as_str().unwrap_or("");
                let aurl = decision["approval_url"].as_str().unwrap_or("");
                return json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "isError": true,
                        "content": [{ "type": "text", "text": format!("Approval required (id={aid}). Approve at {aurl}") }],
                        "meta": { "code": "approval_required", "approval_id": aid, "approval_url": aurl },
                    },
                });
            }
            _ => {}
        }

        let Some(t) = self.db.get_tool_for_tenant(tenant_id, tool_name) else {
            if let Some(builtin_res) = self
                .handle_builtin_tool(tenant_id, agent_id, rpc_id.clone(), tool_name, &arguments, policy)
                .await
            {
                return builtin_res;
            }
            return Self::mcp_tool_error(rpc_id, format!("Upstream tool '{tool_name}' not registered"));
        };
        let upstream_res = match self
            .rpc_upstream(&t.url, t.auth_encrypted.as_deref(), "tools/call", json!({ "name": tool_name, "arguments": arguments }))
            .await
        {
            Ok(v) => v,
            Err(e) => return Self::mcp_tool_error(rpc_id, format!("Upstream error: {e}")),
        };

        if let Some(err) = upstream_res.get("error") {
            return json!({ "jsonrpc": "2.0", "id": rpc_id, "error": err });
        }
        let mut result_obj = upstream_res.get("result").cloned().unwrap_or_else(|| json!({}));
        if let Some(items) = result_obj.get("content").and_then(|c| c.as_array()) {
            let mut flagged_reasons: Option<Vec<String>> = None;
            for item in items {
                if item.get("type").and_then(|v| v.as_str()) == Some("text") {
                    if let Some(txt) = item.get("text").and_then(|v| v.as_str()) {
                        let scan = self.guard.scan_tool_result(txt, policy);
                        if scan.verdict == "block" {
                            return Self::mcp_tool_error(rpc_id, "Tool result blocked by AgentGate (indirect injection detected)");
                        }
                        if scan.verdict == "flag" {
                            flagged_reasons = Some(scan.reasons);
                        }
                    }
                }
            }
            if let Some(reasons) = flagged_reasons {
                if let Some(obj) = result_obj.as_object_mut() {
                    let meta = obj.entry("meta").or_insert_with(|| json!({}));
                    if let Some(meta_obj) = meta.as_object_mut() {
                        meta_obj.insert("agentgate_flagged".into(), json!(reasons));
                    }
                }
            }
        }
        json!({ "jsonrpc": "2.0", "id": rpc_id, "result": result_obj })
    }

    pub async fn handle_mcp_request(
        &self,
        tenant_id: &str,
        agent_id: &str,
        rpc_payload: &Value,
        policy: &PolicyDocument,
        session_id: Option<&str>,
        approval_id: Option<&str>,
    ) -> Option<Value> {
        let Some(obj) = rpc_payload.as_object() else {
            return Some(json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32600, "message": "Invalid Request" } }));
        };
        if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
            return Some(json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32600, "message": "Invalid Request: jsonrpc must be '2.0'" } }));
        }
        let rpc_id = obj.get("id").cloned().unwrap_or(Value::Null);
        let Some(method) = obj.get("method").and_then(|v| v.as_str()) else {
            return Some(json!({ "jsonrpc": "2.0", "id": rpc_id, "error": { "code": -32600, "message": "Invalid Request: missing method" } }));
        };
        let params = match obj.get("params") {
            None | Some(Value::Null) => Value::Object(Default::default()),
            Some(v) if v.is_object() => v.clone(),
            Some(_) => {
                return Some(json!({ "jsonrpc": "2.0", "id": rpc_id, "error": { "code": -32602, "message": "Invalid params: must be an object" } }));
            }
        };

        if method.starts_with("notifications/") || !obj.contains_key("id") {
            return None;
        }
        match method {
            "ping" => Some(json!({ "jsonrpc": "2.0", "id": rpc_id, "result": {} })),
            "initialize" => Some(json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "agentgate-mcp-proxy", "version": "0.2.0" },
                },
            })),
            "tools/list" => Some(self.handle_tools_list(tenant_id, agent_id, rpc_id, policy)),
            "tools/call" => Some(
                self.handle_tools_call(tenant_id, agent_id, rpc_id, &params, policy, session_id, approval_id)
                    .await,
            ),
            _ => Some(json!({ "jsonrpc": "2.0", "id": rpc_id, "error": { "code": -32601, "message": format!("Method not found: {method}") } })),
        }
    }
}
