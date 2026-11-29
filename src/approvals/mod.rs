use async_trait::async_trait;
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use std::sync::Arc;

use crate::security::{hash_secret, now_unix_i64, sign_approval_token, verify_approval_token};
use crate::storage::db::{ApprovalRecord, Database};

type HmacSha256 = Hmac<Sha256>;

#[async_trait]
pub trait WebhookSender: Send + Sync {
    async fn post_webhook(&self, url: &str, body: &str, sig_header: &str) -> Result<u16, String>;
}

pub struct ReqwestWebhookSender {
    client: reqwest::Client,
}

impl Default for ReqwestWebhookSender {
    fn default() -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(2))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
        }
    }
}

#[async_trait]
impl WebhookSender for ReqwestWebhookSender {
    async fn post_webhook(&self, url: &str, body: &str, sig_header: &str) -> Result<u16, String> {
        let resp = self
            .client
            .post(url)
            .header("Content-Type", "application/json")
            .header("X-AgentGate-Signature", sig_header)
            .body(body.to_string())
            .send()
            .await
            .map_err(|e| e.to_string())?;
        Ok(resp.status().as_u16())
    }
}

pub fn sign_webhook_payload(body: &str, secret: &str, ts: Option<i64>) -> String {
    let timestamp = ts.unwrap_or_else(now_unix_i64);
    let signed = format!("{timestamp}.{body}");
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes()).expect("HMAC key");
    mac.update(signed.as_bytes());
    let digest = hex::encode(mac.finalize().into_bytes());
    format!("t={timestamp},v1={digest}")
}

pub fn verify_webhook_signature(body: &str, header_value: &str, secret: &str, max_age_s: i64) -> bool {
    let mut ts_opt = None;
    let mut sig_opt = None;
    for part in header_value.split(',') {
        if let Some((k, v)) = part.split_once('=') {
            if k == "t" {
                ts_opt = v.parse::<i64>().ok();
            } else if k == "v1" {
                sig_opt = Some(v);
            }
        }
    }
    let (Some(ts), Some(sig_hex)) = (ts_opt, sig_opt) else {
        return false;
    };
    if (now_unix_i64() - ts).abs() > max_age_s {
        return false;
    }
    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return false;
    };
    let signed = format!("{ts}.{body}");
    let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(signed.as_bytes());
    mac.verify_slice(&sig_bytes).is_ok()
}

pub struct ApprovalService {
    db: Arc<Database>,
    token_secret: String,
    sender: Arc<dyn WebhookSender>,
    max_attempts: i64,
}

impl ApprovalService {
    pub fn new(db: Arc<Database>, token_secret: String, sender: Arc<dyn WebhookSender>) -> Self {
        Self {
            db,
            token_secret,
            sender,
            max_attempts: 3,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn request_approval(
        &self,
        tenant_id: &str,
        tool_call_id: &str,
        agent_id: &str,
        tool_name: &str,
        args_hash: &str,
        args_redacted: &Value,
        risk_reason: &str,
        timeout_s: i64,
    ) -> Value {
        let temp_hash = hash_secret(&format!("{tool_call_id}:{}", now_unix_i64()));
        let rec = self.db.create_approval(
            tenant_id,
            tool_call_id,
            agent_id,
            tool_name,
            args_hash,
            args_redacted,
            risk_reason,
            &temp_hash,
            timeout_s,
        );
        let token = sign_approval_token(&rec.id, &self.token_secret, timeout_s);
        let approval_url = format!("/a/{token}");
        self.emit_webhook(
            tenant_id,
            "approval.requested",
            serde_json::json!({
                "approval_id": rec.id,
                "agent_id": agent_id,
                "tool_name": tool_name,
                "args_redacted": args_redacted,
                "risk_reason": risk_reason,
                "approval_url": approval_url,
            }),
        )
        .await;
        serde_json::json!({
            "id": rec.id,
            "approval_token": token,
            "approval_url": approval_url,
            "status": rec.status,
        })
    }

    pub fn decide_by_id(
        &self,
        tenant_id: &str,
        approval_id: &str,
        decision: &str,
        decided_by: &str,
        note: &str,
    ) -> Option<ApprovalRecord> {
        self.db
            .decide_approval(approval_id, decision, decided_by, note, Some(tenant_id))
    }

    pub fn resolve_token(&self, token: &str) -> Option<String> {
        verify_approval_token(token, &self.token_secret)
    }

    pub fn decide_by_token(&self, token: &str, decision: &str, decided_by: &str, note: &str) -> Option<ApprovalRecord> {
        let aid = self.resolve_token(token)?;
        self.db.decide_approval(&aid, decision, decided_by, note, None)
    }

    async fn deliver_once(&self, url: &str, body: &str, secret: &str) -> Result<(), String> {
        let sig = sign_webhook_payload(body, secret, None);
        let status = self.sender.post_webhook(url, body, &sig).await?;
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(format!("HTTP {status}"))
        }
    }

    pub async fn emit_webhook(&self, tenant_id: &str, event: &str, payload: Value) {
        let hooks = self.db.list_webhooks_for_event(tenant_id, event);
        if hooks.is_empty() {
            return;
        }
        let body = serde_json::json!({
            "event": event,
            "tenant_id": tenant_id,
            "data": payload,
            "ts": now_unix_i64(),
        })
        .to_string();

        for (wh_id, url) in hooks {
            let mut last_err: Option<String> = None;
            let mut delivered = false;
            let mut attempts = 0;
            for _ in 0..self.max_attempts {
                attempts += 1;
                match self.deliver_once(&url, &body, &wh_id).await {
                    Ok(()) => {
                        delivered = true;
                        last_err = None;
                        break;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            let status = if delivered { "delivered" } else { "dlq" };
            self.db.record_webhook_delivery(
                &wh_id,
                tenant_id,
                event,
                &url,
                &body,
                status,
                attempts,
                last_err.as_deref(),
            );
        }
    }

    pub async fn replay_dlq(&self, tenant_id: &str, delivery_id: &str) -> Option<Value> {
        let rec = self.db.get_webhook_delivery(tenant_id, delivery_id)?;
        let res = self.deliver_once(&rec.url, &rec.payload, &rec.webhook_id).await;
        let (new_status, last_err) = match res {
            Ok(()) => ("delivered", None),
            Err(e) => ("dlq", Some(e)),
        };
        let attempts = rec.attempts + 1;
        self.db
            .update_webhook_delivery(delivery_id, new_status, attempts, last_err.as_deref());
        Some(serde_json::json!({
            "id": delivery_id,
            "status": new_status,
            "attempts": attempts,
            "last_error": last_err,
        }))
    }
}
