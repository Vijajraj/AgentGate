use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::domain::types::{
    validate_http_url, ApprovalDecision, OAuthGrantType, Role, TenantTier, Validate,
};

#[derive(Debug, Serialize, Deserialize)]
pub struct ScanTextRequest {
    pub text: String,
    #[serde(default = "default_pol")]
    pub policy_name: String,
}

#[derive(Debug, Serialize, Deserialize)]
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

#[derive(Debug, Serialize, Deserialize)]
pub struct UpstreamCreateRequest {
    pub name: String,
    pub url: String,
    pub auth_header: Option<String>,
}

impl Validate for UpstreamCreateRequest {
    fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("Upstream name cannot be empty".into());
        }
        validate_http_url(&self.url)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ApprovalDecisionRequest {
    pub decision: ApprovalDecision,
    #[serde(default)]
    pub note: String,
    #[serde(default = "default_owner")]
    pub decided_by: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateKeyRequest {
    pub name: String,
    pub agent_id: Option<String>,
    #[serde(default)]
    pub role: Role,
}

impl Validate for CreateKeyRequest {
    fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("Key name cannot be empty".into());
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateTenantRequest {
    pub name: String,
    #[serde(default)]
    pub tier: TenantTier,
}

impl Validate for CreateTenantRequest {
    fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("Tenant name cannot be empty".into());
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateWebhookRequest {
    pub url: String,
    pub events: Vec<String>,
}

impl Validate for CreateWebhookRequest {
    fn validate(&self) -> Result<(), String> {
        validate_http_url(&self.url)?;
        if self.events.is_empty() {
            return Err("At least one webhook event is required".into());
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OAuthAuthorizeRequest {
    pub client_id: String,
    pub code_challenge: String,
    #[serde(default = "default_scope")]
    pub scope: String,
    #[serde(default = "default_agent_role")]
    pub role: Role,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OAuthTokenRequest {
    pub grant_type: OAuthGrantType,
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
fn default_scope() -> String {
    "mcp:tools".into()
}
fn default_agent_role() -> Role {
    Role::Agent
}
