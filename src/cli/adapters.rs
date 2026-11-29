use serde_json::{json, Value};

use crate::cli::rules::HookDecision;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    ClaudeCode,
    Codex,
}

impl HostKind {
    pub fn parse_str(s: &str) -> Result<Self, String> {
        match s {
            "claude-code" => Ok(Self::ClaudeCode),
            "codex" => Ok(Self::Codex),
            other => Err(format!("Unsupported host '{other}', expected claude-code or codex")),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
        }
    }
}

pub fn format_host_output(
    host: HostKind,
    event_name: &str,
    decision: HookDecision,
    reason: &str,
) -> Value {
    match host {
        HostKind::ClaudeCode => json!({
            "hookSpecificOutput": {
                "hookEventName": event_name,
                "permissionDecision": decision.as_str(),
                "permissionDecisionReason": reason,
            }
        }),
        HostKind::Codex => json!({
            "decision": decision.as_str(),
            "reason": reason,
            "event": event_name,
        }),
    }
}
