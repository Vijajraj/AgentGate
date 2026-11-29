use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthContext {
    pub id: String,
    pub tenant_id: String,
    pub agent_id: Option<String>,
    pub role: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub url: String,
    #[serde(skip_serializing)]
    pub auth_encrypted: Option<Vec<u8>>,
    pub active: bool,
    pub created_at: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolRegistryEntry {
    pub upstream_id: String,
    pub tool_name: String,
    pub description: String,
    pub schema_json: String,
    pub status: String,
    pub url: String,
    #[serde(skip_serializing)]
    pub auth_encrypted: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub id: String,
    pub tenant_id: String,
    pub tool_call_id: String,
    pub agent_id: String,
    pub tool_name: String,
    pub args_hash: String,
    pub args_redacted: Value,
    pub risk_reason: String,
    pub status: String,
    pub requested_at: f64,
    pub expires_at: f64,
    pub decided_at: Option<f64>,
    pub decided_by: Option<String>,
    pub note: Option<String>,
    pub consumed: bool,
    #[serde(skip_serializing)]
    pub already_decided: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCallRecord {
    pub id: String,
    pub tenant_id: String,
    pub agent_id: String,
    pub session_id: Option<String>,
    pub tool_name: String,
    pub args_hash: String,
    pub args_redacted: Value,
    pub verdict: String,
    pub risk: String,
    pub reasons: Vec<String>,
    pub approval_id: Option<String>,
    pub latency_ms: f64,
    pub created_at: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageRecord {
    pub tenant_id: String,
    pub period: String,
    pub scans_count: i64,
    pub tool_calls_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookDeliveryRecord {
    pub id: String,
    pub webhook_id: String,
    pub tenant_id: String,
    pub event: String,
    pub url: String,
    pub payload: String,
    pub status: String,
    pub attempts: i64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone)]
pub enum IdempotencyLookup {
    Miss,
    Hit(u16, Value),
    Conflict,
}

pub fn map_tool_entry_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ToolRegistryEntry> {
    Ok(ToolRegistryEntry {
        upstream_id: r.get(0)?,
        tool_name: r.get(1)?,
        description: r.get(2)?,
        schema_json: r.get(3)?,
        status: r.get(4)?,
        url: r.get(5)?,
        auth_encrypted: r.get(6)?,
    })
}

pub fn map_approval_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ApprovalRecord> {
    let args_str: String = r.get(6)?;
    Ok(ApprovalRecord {
        id: r.get(0)?,
        tenant_id: r.get(1)?,
        tool_call_id: r.get(2)?,
        agent_id: r.get(3)?,
        tool_name: r.get(4)?,
        args_hash: r.get(5)?,
        args_redacted: serde_json::from_str(&args_str).unwrap_or(Value::Null),
        risk_reason: r.get(7)?,
        status: r.get(8)?,
        requested_at: r.get(9)?,
        expires_at: r.get(10)?,
        decided_at: r.get(11)?,
        decided_by: r.get(12)?,
        note: r.get(13)?,
        consumed: r.get::<_, i64>(14)? != 0,
        already_decided: false,
    })
}
