use regex::Regex;
use std::sync::LazyLock;

const VERHOEFF_D: [[usize; 10]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

const VERHOEFF_P: [[usize; 10]; 8] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

pub fn verhoeff_valid(number: &str) -> bool {
    let digits: Vec<usize> = number
        .chars()
        .filter(|c| c.is_ascii_digit())
        .map(|c| (c as u8 - b'0') as usize)
        .collect();
    if digits.len() != 12 || digits[0] == 0 || digits[0] == 1 {
        return false;
    }
    let mut c = 0usize;
    for (i, &d) in digits.iter().rev().enumerate() {
        c = VERHOEFF_D[c][VERHOEFF_P[i % 8][d]];
    }
    c == 0
}

pub fn luhn_valid(number: &str) -> bool {
    let digits: Vec<u32> = number
        .chars()
        .filter(|c| c.is_ascii_digit())
        .map(|c| (c as u8 - b'0') as u32)
        .collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let mut checksum = 0u32;
    let parity = digits.len() % 2;
    for (i, &d0) in digits.iter().enumerate() {
        let mut d = d0;
        if i % 2 == parity {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        checksum += d;
    }
    checksum % 10 == 0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PiiMatch {
    pub entity_type: &'static str,
    pub start: usize,
    pub end: usize,
    pub value: String,
}

static RE_AADHAAR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b").unwrap());
static RE_PAN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b").unwrap());
static RE_GSTIN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b").unwrap());
static RE_UPI: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[a-zA-Z0-9._-]{2,128}@(?:okicici|okhdfcbank|okaxis|oksbi|ybl|ibl|axl|paytm|upi|apl|fbl|icici|sbi|hdfcbank|airtel|jio|kotak|pingpay|waaxis|wahdfcbank|wasbi|waicici)\b").unwrap()
});
static RE_PHONE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:\+91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}\b").unwrap());
static RE_EMAIL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap());
static RE_CC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:\d[\s-]?){13,19}\b").unwrap());

const ORDER: [&str; 7] = [
    "IN_GSTIN",
    "IN_AADHAAR",
    "IN_PAN",
    "UPI_ID",
    "CREDIT_CARD",
    "PHONE_NUMBER",
    "EMAIL_ADDRESS",
];

fn pattern_for(entity: &str) -> Option<&'static Regex> {
    match entity {
        "IN_AADHAAR" => Some(&RE_AADHAAR),
        "IN_PAN" => Some(&RE_PAN),
        "IN_GSTIN" => Some(&RE_GSTIN),
        "UPI_ID" => Some(&RE_UPI),
        "PHONE_NUMBER" => Some(&RE_PHONE),
        "EMAIL_ADDRESS" => Some(&RE_EMAIL),
        "CREDIT_CARD" => Some(&RE_CC),
        _ => None,
    }
}

pub fn detect_pii(text: &str, entities: Option<&[String]>) -> Vec<PiiMatch> {
    let mut matches = Vec::new();
    let mut occupied: Vec<(usize, usize)> = Vec::new();

    for &entity in &ORDER {
        if let Some(allowed) = entities {
            if !allowed.iter().any(|e| e == entity) {
                continue;
            }
        }
        let Some(re) = pattern_for(entity) else {
            continue;
        };
        for m in re.find_iter(text) {
            let val = m.as_str();
            if entity == "IN_AADHAAR" && !verhoeff_valid(val) {
                continue;
            }
            if entity == "CREDIT_CARD" && !luhn_valid(val) {
                continue;
            }
            let (s, e) = (m.start(), m.end());
            if entity == "PHONE_NUMBER" && s > 0 {
                let prev = text[..s].chars().last().unwrap_or(' ');
                if prev.is_alphanumeric() || prev == '_' {
                    continue;
                }
            }
            if occupied.iter().any(|&(os, oe)| !(e <= os || s >= oe)) {
                continue;
            }
            occupied.push((s, e));
            matches.push(PiiMatch {
                entity_type: entity,
                start: s,
                end: e,
                value: val.to_string(),
            });
        }
    }
    matches.sort_by_key(|m| m.start);
    matches
}

pub fn redact_pii(text: &str, entities: Option<&[String]>) -> (String, Vec<String>) {
    let matches = detect_pii(text, entities);
    if matches.is_empty() {
        return (text.to_string(), Vec::new());
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut found_types = Vec::new();
    for m in matches {
        out.push_str(&text[cursor..m.start]);
        out.push('[');
        out.push_str(m.entity_type);
        out.push(']');
        cursor = m.end;
        let t = m.entity_type.to_string();
        if !found_types.contains(&t) {
            found_types.push(t);
        }
    }
    out.push_str(&text[cursor..]);
    (out, found_types)
}
