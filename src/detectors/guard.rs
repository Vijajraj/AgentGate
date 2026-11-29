use serde::{Deserialize, Serialize};
use std::time::Instant;
use uuid::Uuid;

use crate::detectors::{injection::score_injection, pii::redact_pii, secrets::detect_secrets};
use crate::policies::schema::{ActionType, PolicyDocument};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResponse {
    pub scan_id: String,
    pub verdict: String,
    pub reasons: Vec<String>,
    pub redacted_text: String,
    pub latency_ms: f64,
}

#[derive(Debug, Default, Clone)]
pub struct ContentGuard;

impl ContentGuard {
    pub fn scan_input(&self, text: &str, policy: &PolicyDocument) -> ScanResponse {
        let t0 = Instant::now();
        let scan_id = format!("scn_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let mut reasons = Vec::new();
        let mut verdict = "allow".to_string();

        let max_len = policy.content.input.max_length;
        if text.chars().count() > max_len {
            reasons.push(format!("input:exceeds_max_length({}>{})", text.chars().count(), max_len));
            verdict = "block".to_string();
        }

        let (score, inj_reasons) = score_injection(text);
        if score >= policy.content.input.injection.threshold {
            reasons.extend(inj_reasons);
            match policy.content.input.injection.action {
                ActionType::Block => verdict = "block".to_string(),
                ActionType::Flag if verdict == "allow" => verdict = "flag".to_string(),
                _ => {}
            }
        }

        let latency_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
        ScanResponse {
            scan_id,
            verdict,
            reasons,
            redacted_text: text.to_string(),
            latency_ms,
        }
    }

    pub fn scan_output(&self, text: &str, policy: &PolicyDocument) -> ScanResponse {
        let t0 = Instant::now();
        let scan_id = format!("scn_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let mut reasons = Vec::new();
        let mut verdict = "allow".to_string();
        let mut redacted = text.to_string();

        let secret_reasons = detect_secrets(text);
        if !secret_reasons.is_empty() {
            reasons.extend(secret_reasons);
            match policy.content.output.secrets.action {
                ActionType::Block => verdict = "block".to_string(),
                ActionType::Flag if verdict == "allow" => verdict = "flag".to_string(),
                _ => {}
            }
        }

        let (redacted_out, pii_found) = redact_pii(text, Some(&policy.content.output.pii.entities));
        if !pii_found.is_empty() {
            for e in &pii_found {
                reasons.push(format!("pii:{e}"));
            }
            match policy.content.output.pii.action {
                ActionType::Block => verdict = "block".to_string(),
                ActionType::Redact => {
                    redacted = redacted_out;
                    if verdict == "allow" {
                        verdict = "redact".to_string();
                    }
                }
                ActionType::Flag if verdict == "allow" => verdict = "flag".to_string(),
                _ => {}
            }
        }

        let latency_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
        ScanResponse {
            scan_id,
            verdict,
            reasons,
            redacted_text: redacted,
            latency_ms,
        }
    }

    pub fn scan_tool_result(&self, text: &str, policy: &PolicyDocument) -> ScanResponse {
        let t0 = Instant::now();
        let scan_id = format!("scn_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let mut reasons = Vec::new();
        let mut verdict = "allow".to_string();

        if policy.content.tool_results.scan {
            let (score, inj_reasons) = score_injection(text);
            if score >= policy.content.tool_results.injection_threshold {
                reasons.extend(inj_reasons);
                verdict = policy.content.tool_results.action.as_str().to_string();
            }
        }

        let latency_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
        ScanResponse {
            scan_id,
            verdict,
            reasons,
            redacted_text: text.to_string(),
            latency_ms,
        }
    }
}
