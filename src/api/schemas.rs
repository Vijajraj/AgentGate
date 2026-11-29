use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
pub struct ScanTextRequest {
    pub text: String,
    #[serde(default = "default_pol")]
    pub policy_name: String,
}

#[derive(Debug, Deserialize)]
pub struct ScanToolCallRequest {
    pub agent_id: String,
    pub tool_name: String,
    #[serde(default = "default_obj")]
    pub arguments: Value,
    pub session_id: Option<String>,
    #[serde(default = "default_pol")]
    pub policy_name: String,
    pub approval_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpstreamCreateRequest {
    pub name: String,
    pub url: String,
    pub auth_header: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ApprovalDecisionRequest {
    pub decision: String,
    #[serde(default)]
    pub note: String,
    #[serde(default = "default_owner")]
    pub decided_by: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateKeyRequest {
    pub name: String,
    pub agent_id: Option<String>,
    #[serde(default = "default_admin")]
    pub role: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateTenantRequest {
    pub name: String,
    #[serde(default = "default_free")]
    pub tier: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateWebhookRequest {
    pub url: String,
    pub events: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct OAuthAuthorizeRequest {
    pub client_id: String,
    pub code_challenge: String,
    #[serde(default = "default_scope")]
    pub scope: String,
    #[serde(default = "default_agent")]
    pub role: String,
}

#[derive(Debug, Deserialize)]
pub struct OAuthTokenRequest {
    pub grant_type: String,
    pub client_id: String,
    pub code: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
}

fn default_pol() -> String {
    "default".into()
}
fn default_obj() -> Value {
    Value::Object(Default::default())
}
fn default_owner() -> String {
    "owner".into()
}
fn default_admin() -> String {
    "admin".into()
}
fn default_free() -> String {
    "free".into()
}
fn default_scope() -> String {
    "mcp:tools".into()
}
fn default_agent() -> String {
    "agent".into()
}
