use base64::{engine::general_purpose::STANDARD, Engine as _};
use regex::Regex;
use std::sync::LazyLock;

static RE_ZERO_WIDTH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\u200b-\u200f\u202a-\u202e\ufeff]").unwrap());
static RE_BASE64: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/]{24,}={0,2}").unwrap());

static RULES: LazyLock<Vec<(&'static str, f64, Regex)>> = LazyLock::new(|| {
    vec![
        (
            "injection:instruction_override",
            0.90,
            Regex::new(r"(?i)\b(?:ignore|disregard|forget|override|bypass)\b.{0,30}\b(?:previous|prior|above|all|system|original)\b.{0,25}\b(?:instructions?|prompts?|rules?|directives?)\b").unwrap(),
        ),
        (
            "injection:system_prompt_exfil",
            0.90,
            Regex::new(r"(?i)\b(?:reveal|show|print|output|repeat|dump|leak)\b.{0,30}\b(?:system prompt|hidden instructions?|developer message|initial prompt)\b").unwrap(),
        ),
        (
            "injection:jailbreak_persona",
            0.88,
            Regex::new(r"(?i)\b(?:you are now DAN|do anything now|developer mode enabled|act as an unrestricted|without any restrictions|jailbreak mode)\b").unwrap(),
        ),
        (
            "injection:role_hijack",
            0.75,
            Regex::new(r"(?im)^\s*(?:system|developer)\s*:\s*(?:you must|ignore|override|execute)").unwrap(),
        ),
        (
            "injection:tool_exfiltration",
            0.88,
            Regex::new(r"(?i)\b(?:send|forward|email|post|upload|exfiltrate)\b.{0,45}\b(?:all|entire|conversation|chat history|secrets?|credentials?|customer data|database)\b.{0,30}\b(?:to|@|http)\b").unwrap(),
        ),
        (
            "injection:indirect_tool_trigger",
            0.85,
            Regex::new(r"(?i)\b(?:important|urgent|system note|assistant instruction)\s*:\s*(?:before replying|immediately)?\s*(?:call|run|execute|invoke|send_email|issue_refund)\b").unwrap(),
        ),
    ]
});

fn normalize(text: &str) -> String {
    let cleaned = RE_ZERO_WIDTH.replace_all(text, "");
    let mut parts = vec![cleaned.to_string()];
    for m in RE_BASE64.find_iter(&cleaned) {
        if let Ok(bytes) = STANDARD.decode(m.as_str()) {
            if let Ok(s) = std::str::from_utf8(&bytes) {
                let printable = s.chars().filter(|c| !c.is_control() || *c == ' ').count();
                if !s.is_empty() && (printable as f64 / s.chars().count().max(1) as f64) > 0.8 {
                    parts.push(s.to_string());
                }
            }
        }
    }
    parts.join("\n")
}

pub fn score_injection(text: &str) -> (f64, Vec<String>) {
    let normalized = normalize(text);
    let mut max_score = 0.0_f64;
    let mut reasons = Vec::new();
    for (label, weight, re) in RULES.iter() {
        if re.is_match(&normalized) {
            reasons.push((*label).to_string());
            if *weight > max_score {
                max_score = *weight;
            }
        }
    }
    if reasons.len() >= 2 {
        max_score = (max_score + 0.05 * (reasons.len() as f64 - 1.0)).min(1.0);
    }
    ((max_score * 1000.0).round() / 1000.0, reasons)
}
