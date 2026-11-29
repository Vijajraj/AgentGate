use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ActionType {
    #[default]
    Allow,
    Flag,
    Redact,
    Block,
}

impl ActionType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Flag => "flag",
            Self::Redact => "redact",
            Self::Block => "block",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    #[default]
    Medium,
    High,
}

impl RiskLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FailMode {
    #[default]
    FailOpen,
    FailClosed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DefaultAccess {
    Allow,
    #[default]
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct InjectionRule {
    pub threshold: f64,
    pub action: ActionType,
}

impl Default for InjectionRule {
    fn default() -> Self {
        Self {
            threshold: 0.85,
            action: ActionType::Block,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PiiRule {
    pub entities: Vec<String>,
    pub action: ActionType,
}

impl Default for PiiRule {
    fn default() -> Self {
        Self {
            entities: vec![
                "PHONE_NUMBER".into(),
                "EMAIL_ADDRESS".into(),
                "IN_AADHAAR".into(),
                "IN_PAN".into(),
                "IN_GSTIN".into(),
                "UPI_ID".into(),
                "CREDIT_CARD".into(),
            ],
            action: ActionType::Redact,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecretsRule {
    pub action: ActionType,
}

impl Default for SecretsRule {
    fn default() -> Self {
        Self {
            action: ActionType::Block,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct InputContentPolicy {
    pub injection: InjectionRule,
    pub max_length: usize,
}

impl Default for InputContentPolicy {
    fn default() -> Self {
        Self {
            injection: InjectionRule::default(),
            max_length: 4000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct OutputContentPolicy {
    pub pii: PiiRule,
    pub secrets: SecretsRule,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolResultsPolicy {
    pub scan: bool,
    pub injection_threshold: f64,
    pub action: ActionType,
}

impl Default for ToolResultsPolicy {
    fn default() -> Self {
        Self {
            scan: true,
            injection_threshold: 0.70,
            action: ActionType::Flag,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ContentPolicy {
    pub input: InputContentPolicy,
    pub output: OutputContentPolicy,
    pub tool_results: ToolResultsPolicy,
    pub on_error: FailMode,
}

impl Default for ContentPolicy {
    fn default() -> Self {
        Self {
            input: InputContentPolicy::default(),
            output: OutputContentPolicy::default(),
            tool_results: ToolResultsPolicy::default(),
            on_error: FailMode::FailOpen,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ArgConstraint {
    #[serde(rename = "enum")]
    pub enum_values: Option<Vec<Value>>,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub domain_allowlist: Option<Vec<String>>,
    pub max_length: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ApprovalConfig {
    pub via: Vec<String>,
    pub approvers: Vec<String>,
    pub timeout_s: i64,
}

impl Default for ApprovalConfig {
    fn default() -> Self {
        Self {
            via: vec!["slack".into()],
            approvers: vec!["owner".into()],
            timeout_s: 900,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolPolicy {
    pub allow: bool,
    pub risk: RiskLevel,
    pub args: HashMap<String, ArgConstraint>,
    pub approval: Option<ApprovalConfig>,
}

impl Default for ToolPolicy {
    fn default() -> Self {
        Self {
            allow: false,
            risk: RiskLevel::Medium,
            args: HashMap::new(),
            approval: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RateLimitConfig {
    pub calls_per_minute: usize,
    pub calls_per_session: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            calls_per_minute: 20,
            calls_per_session: 100,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentPolicy {
    pub tools: HashMap<String, ToolPolicy>,
    pub default: DefaultAccess,
    pub rate_limit: RateLimitConfig,
}

impl Default for AgentPolicy {
    fn default() -> Self {
        Self {
            tools: HashMap::new(),
            default: DefaultAccess::Deny,
            rate_limit: RateLimitConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyDocument {
    pub name: String,
    pub version: u32,
    pub content: ContentPolicy,
    pub agents: HashMap<String, AgentPolicy>,
    pub on_gate_error: FailMode,
}

impl Default for PolicyDocument {
    fn default() -> Self {
        Self {
            name: "default-policy".into(),
            version: 1,
            content: ContentPolicy::default(),
            agents: HashMap::new(),
            on_gate_error: FailMode::FailClosed,
        }
    }
}
