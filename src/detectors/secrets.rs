use regex::Regex;
use std::sync::LazyLock;

static SECRET_PATTERNS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    vec![
        ("secret:aws_access_key", Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap()),
        ("secret:github_token", Regex::new(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b").unwrap()),
        ("secret:api_key_sk", Regex::new(r"\bsk-[A-Za-z0-9_-]{20,}\b").unwrap()),
        (
            "secret:private_key",
            Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----").unwrap(),
        ),
        (
            "secret:bearer_token",
            Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._-]{20,}\b").unwrap(),
        ),
        (
            "secret:inline_credential",
            Regex::new(r#"(?i)\b(?:api_key|secret_key|password|passwd|auth_token)\s*[:=]\s*['"]?[A-Za-z0-9_.-]{8,}['"]?"#).unwrap(),
        ),
    ]
});

pub fn detect_secrets(text: &str) -> Vec<String> {
    SECRET_PATTERNS
        .iter()
        .filter(|(_, re)| re.is_match(text))
        .map(|(label, _)| (*label).to_string())
        .collect()
}
