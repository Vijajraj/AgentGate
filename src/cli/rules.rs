use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::LazyLock;

use crate::detectors::{injection::score_injection, secrets::detect_secrets};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookDecision {
    Allow,
    Deny,
    Ask,
}

impl HookDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Ask => "ask",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureMode {
    DevDefault,
    Strict,
    Locked,
}

impl FailureMode {
    pub fn parse_str(s: &str) -> Self {
        match s {
            "strict" => Self::Strict,
            "locked" => Self::Locked,
            _ => Self::DevDefault,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LocalRuleResult {
    pub decision: HookDecision,
    pub reason: String,
    pub ambiguous: bool,
}

static RE_DESTRUCTIVE_CMD: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    vec![
        ("destructive recursive delete", Regex::new(r"(?i)\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:/|~|\$HOME|\*|\.\.)").unwrap()),
        ("destructive recursive delete (flags)", Regex::new(r"(?i)\brm\s+-[a-z]*f[a-z]*r[a-z]*\s+(?:/|~|\$HOME|\*|\.\.)").unwrap()),
        ("disk wipe / mkfs / dd", Regex::new(r"(?i)\b(?:mkfs(?:\.[a-z0-9]+)?|dd\s+if=.*of=/dev/|format\s+[a-z]:)\b").unwrap()),
        ("force push to protected branch", Regex::new(r"(?i)\bgit\s+push\b.*(?:--force|-f)\b.*\b(?:main|master|prod)\b").unwrap()),
        ("powershell recursive delete", Regex::new(r"(?i)\bRemove-Item\b.*-Recurse.*(?:C:\\|~|\$HOME)").unwrap()),
    ]
});

static RE_PROTECTED_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[\s/\\'`])(?:\.env(?:\.[a-z0-9_-]+)?|\.ssh[/\\]|id_rsa|id_ed25519|\.aws[/\\]credentials|\.kube[/\\]config|\.gnupg[/\\]|AppData[/\\]Local[/\\]Google[/\\]Chrome[/\\]User Data|\.config[/\\]google-chrome)").unwrap()
});

static RE_SELF_CONFIG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\.claude[/\\]|\.codex[/\\]|hooks\.json|mcp_config\.json|\.mcp\.json|\.agentgate[/\\])").unwrap()
});

static RE_PIPE_TO_SHELL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:(?:curl|wget)\b.*\|\s*(?:sh|bash|zsh|pwsh|powershell)|iex\s*\(\s*irm\b|Invoke-Expression\b)").unwrap()
});

fn flatten_strings(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::String(s) => out.push(s.clone()),
        Value::Array(arr) => {
            for item in arr {
                flatten_strings(item, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                flatten_strings(v, out);
            }
        }
        _ => {}
    }
}

pub fn evaluate_pre_tool_local(tool_name: &str, tool_input: &Value) -> LocalRuleResult {
    let mut texts = Vec::new();
    flatten_strings(tool_input, &mut texts);
    let combined = texts.join("\n");
    let tool_lower = tool_name.to_lowercase();

    // 1. Destructive shell commands
    if tool_lower.contains("bash") || tool_lower.contains("shell") || tool_lower.contains("exec") || tool_lower.contains("command") {
        for (label, re) in RE_DESTRUCTIVE_CMD.iter() {
            if re.is_match(&combined) {
                return LocalRuleResult {
                    decision: HookDecision::Deny,
                    reason: format!("Blocked by AgentGate: {label}"),
                    ambiguous: false,
                };
            }
        }
        if RE_PIPE_TO_SHELL.is_match(&combined) {
            return LocalRuleResult {
                decision: HookDecision::Ask,
                reason: "AgentGate requires approval: pipe-to-shell remote script execution".into(),
                ambiguous: false,
            };
        }
    }

    // 2. Self-modification protection (settings, hooks, MCP configs)
    if (tool_lower.contains("edit") || tool_lower.contains("write") || tool_lower.contains("bash") || tool_lower.contains("shell"))
        && RE_SELF_CONFIG.is_match(&combined)
    {
        return LocalRuleResult {
            decision: HookDecision::Deny,
            reason: "Blocked by AgentGate: edits to agent hooks, settings, or MCP config are forbidden".into(),
            ambiguous: false,
        };
    }

    // 3. Protected secret / credential paths
    if RE_PROTECTED_PATH.is_match(&combined) {
        return LocalRuleResult {
            decision: HookDecision::Deny,
            reason: "Blocked by AgentGate: access to protected credentials (.env, SSH, cloud, or browser profile) is forbidden".into(),
            ambiguous: false,
        };
    }

    // 4. Secret leakage in outbound arguments
    let secrets = detect_secrets(&combined);
    if !secrets.is_empty() {
        return LocalRuleResult {
            decision: HookDecision::Deny,
            reason: format!("Blocked by AgentGate: secret detected in tool input ({})", secrets.join(", ")),
            ambiguous: false,
        };
    }

    // High-risk tools without local block can optionally be checked with cloud
    let is_high_risk = tool_lower.contains("bash")
        || tool_lower.contains("shell")
        || tool_lower.contains("fetch")
        || tool_lower.contains("http")
        || tool_lower.contains("write")
        || tool_lower.contains("edit");

    LocalRuleResult {
        decision: HookDecision::Allow,
        reason: "Allowed by AgentGate local rules".into(),
        ambiguous: is_high_risk,
    }
}

pub fn evaluate_post_tool_local(tool_output: &Value) -> LocalRuleResult {
    let mut texts = Vec::new();
    flatten_strings(tool_output, &mut texts);
    let combined = texts.join("\n");

    let (score, reasons) = score_injection(&combined);
    if score >= 0.70 {
        return LocalRuleResult {
            decision: HookDecision::Deny,
            reason: format!("Blocked by AgentGate: indirect prompt injection in tool output ({})", reasons.join(", ")),
            ambiguous: false,
        };
    }

    let secrets = detect_secrets(&combined);
    if !secrets.is_empty() {
        return LocalRuleResult {
            decision: HookDecision::Ask,
            reason: format!("AgentGate warning: secret exposed in tool output ({})", secrets.join(", ")),
            ambiguous: false,
        };
    }

    LocalRuleResult {
        decision: HookDecision::Allow,
        reason: "Tool output clean".into(),
        ambiguous: false,
    }
}

pub fn apply_failure_mode(mode: FailureMode, tool_name: &str, err: &str) -> LocalRuleResult {
    let tool_lower = tool_name.to_lowercase();
    let is_high_risk = tool_lower.contains("bash")
        || tool_lower.contains("shell")
        || tool_lower.contains("write")
        || tool_lower.contains("edit")
        || tool_lower.contains("fetch")
        || tool_lower.contains("http");

    match mode {
        FailureMode::DevDefault => LocalRuleResult {
            decision: HookDecision::Allow,
            reason: format!("AgentGate dev_default fallback (cloud unreachable: {err})"),
            ambiguous: false,
        },
        FailureMode::Strict => {
            if is_high_risk {
                LocalRuleResult {
                    decision: HookDecision::Deny,
                    reason: format!("Blocked by AgentGate strict mode on cloud error: {err}"),
                    ambiguous: false,
                }
            } else {
                LocalRuleResult {
                    decision: HookDecision::Allow,
                    reason: format!("AgentGate strict mode allowed low-risk tool on cloud error: {err}"),
                    ambiguous: false,
                }
            }
        }
        FailureMode::Locked => LocalRuleResult {
            decision: HookDecision::Deny,
            reason: format!("Blocked by AgentGate locked mode on cloud error: {err}"),
            ambiguous: false,
        },
    }
}
