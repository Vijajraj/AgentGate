use serde_json::{json, Value};
use std::sync::Arc;

use crate::approvals::ApprovalService;
use crate::domain::types::{
    ApprovalDecision, OAuthGrantType, Paginated, PaginationParams, Role, TenantTier,
};
use crate::gateway::oauth::OAuthService;
use crate::policies::schema::PolicyDocument;
use crate::security::{generate_api_key, hash_secret};
use crate::services::error::DomainError;
use crate::storage::db::{ApprovalRecord, Database, ToolCallRecord};

pub struct AdminService {
    db: Arc<Database>,
    approvals: Arc<ApprovalService>,
    oauth: Arc<OAuthService>,
}

impl AdminService {
    pub fn new(
        db: Arc<Database>,
        approvals: Arc<ApprovalService>,
        oauth: Arc<OAuthService>,
    ) -> Self {
        Self { db, approvals, oauth }
    }

    pub fn create_tenant(&self, name: &str, tier: TenantTier) -> Value {
        let mut tenant = self.db.create_tenant(name, tier.as_str());
        let tid = tenant["id"].as_str().unwrap().to_string();
        let (raw, prefix, khash) = generate_api_key("ag_live_");
        self.db
            .create_api_key(&tid, "tenant-admin", &prefix, &khash, None, Role::Admin.as_str());
        tenant["api_key"] = json!(raw);
        tenant
    }

    pub fn create_key(
        &self,
        tenant_id: &str,
        name: &str,
        agent_id: Option<&str>,
        role: Role,
    ) -> Value {
        let (raw, prefix, khash) = generate_api_key("ag_live_");
        let mut rec = self
            .db
            .create_api_key(tenant_id, name, &prefix, &khash, agent_id, role.as_str());
        rec["api_key"] = json!(raw);
        rec
    }

    pub fn revoke_key(&self, tenant_id: &str, key_id: &str) -> Result<(), DomainError> {
        if !self.db.revoke_api_key(tenant_id, key_id) {
            return Err(DomainError::NotFound("Key not found".into()));
        }
        Ok(())
    }

    pub fn get_policy(&self, tenant_id: &str, name: &str) -> Value {
        if let Some(pol) = self.db.get_policy(tenant_id, name) {
            return pol;
        }
        let def = PolicyDocument {
            name: name.to_string(),
            ..Default::default()
        };
        json!({ "name": name, "document": def })
    }

    pub fn put_policy(&self, tenant_id: &str, name: &str, mut doc: PolicyDocument) -> Value {
        doc.name = name.to_string();
        let val = serde_json::to_value(doc).unwrap();
        self.db.upsert_policy(tenant_id, name, &val)
    }

    pub fn query_audit(
        &self,
        tenant_id: &str,
        agent_id: Option<&str>,
        tool_name: Option<&str>,
        verdict: Option<&str>,
        page: PaginationParams,
    ) -> Paginated<ToolCallRecord> {
        let (items, total) = self.db.query_audit_paginated(
            tenant_id,
            agent_id,
            tool_name,
            verdict,
            page.limit,
            page.offset,
        );
        Paginated {
            items,
            total,
            limit: page.limit,
            offset: page.offset,
            next_offset: page.next_offset(total),
        }
    }

    pub fn list_approvals(
        &self,
        tenant_id: &str,
        status: Option<&str>,
        page: PaginationParams,
    ) -> Paginated<ApprovalRecord> {
        let all = self.db.list_approvals(tenant_id, status);
        let total = all.len();
        let items: Vec<_> = all.into_iter().skip(page.offset).take(page.limit).collect();
        Paginated {
            items,
            total,
            limit: page.limit,
            offset: page.offset,
            next_offset: page.next_offset(total),
        }
    }

    pub fn decide_approval(
        &self,
        tenant_id: &str,
        approval_id: &str,
        decision: ApprovalDecision,
        decided_by: &str,
        note: &str,
    ) -> Result<ApprovalRecord, DomainError> {
        let rec = self
            .approvals
            .decide_by_id(tenant_id, approval_id, decision.as_str(), decided_by, note)
            .ok_or_else(|| DomainError::NotFound("Approval not found".into()))?;
        if rec.already_decided {
            return Err(DomainError::Conflict(format!("Approval already {}", rec.status)));
        }
        Ok(rec)
    }

    pub fn submit_approval_token(
        &self,
        token: &str,
        decision: ApprovalDecision,
    ) -> Result<ApprovalRecord, DomainError> {
        let rec = self
            .approvals
            .decide_by_token(token, decision.as_str(), "one_tap_link", "")
            .ok_or_else(|| DomainError::InvalidRequest("Invalid or expired approval token".into()))?;
        if rec.already_decided {
            return Err(DomainError::Conflict(format!("Approval already {}", rec.status)));
        }
        Ok(rec)
    }

    pub fn render_approval_html(&self, signed_token: &str) -> Result<String, String> {
        let aid = self
            .approvals
            .resolve_token(signed_token)
            .ok_or_else(|| "<h1>Invalid or expired approval link</h1>".to_string())?;
        let apr = self
            .db
            .get_approval_by_id(&aid)
            .ok_or_else(|| "<h1>Approval request not found</h1>".to_string())?;
        let safe_token = html_escape(signed_token);
        let safe_aid = html_escape(&aid);
        let safe_agent = html_escape(&apr.agent_id);
        let safe_tool = html_escape(&apr.tool_name);
        let safe_reason = html_escape(&apr.risk_reason);
        let safe_args = html_escape(&serde_json::to_string_pretty(&apr.args_redacted).unwrap_or_default());
        Ok(format!(
            r#"<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
            <style>
              :root {{ color-scheme: light dark; --bg:#ffffff; --fg:#111827; --card:#f9fafb; --border:#e5e7eb; }}
              @media (prefers-color-scheme: dark) {{ :root {{ --bg:#0f172a; --fg:#f8fafc; --card:#1e293b; --border:#334155; }} }}
              body {{ font-family:system-ui,sans-serif; background:var(--bg); color:var(--fg); max-width:520px; margin:32px auto; padding:16px; }}
              .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:20px; }}
              pre {{ background:rgba(128,128,128,0.12); padding:10px; border-radius:8px; overflow-x:auto; font-size:13px; }}
              button {{ padding:10px 20px; border:0; border-radius:8px; color:#fff; cursor:pointer; font-weight:600; }}
              .approve {{ background:#16a34a; }} .deny {{ background:#dc2626; margin-left:8px; }}
            </style></head>
            <body><div class="card">
            <h2>AgentGate Approval Request</h2>
            <p><strong>Approval ID:</strong> <code>{safe_aid}</code></p>
            <p><strong>Agent:</strong> <code>{safe_agent}</code></p>
            <p><strong>Tool:</strong> <code>{safe_tool}</code></p>
            <p><strong>Reason:</strong> {safe_reason}</p>
            <p><strong>Redacted Arguments:</strong></p>
            <pre>{safe_args}</pre>
            <form method="post" action="/a/{safe_token}">
              <button class="approve" name="decision" value="approve">Approve</button>
              <button class="deny" name="decision" value="deny">Deny</button>
            </form></div></body></html>"#
        ))
    }

    pub fn create_webhook(&self, tenant_id: &str, url: &str, events: &[String]) -> Value {
        self.db
            .create_webhook(tenant_id, url, events, &hash_secret(url))
    }

    pub fn oauth_authorize(
        &self,
        tenant_id: &str,
        caller_role: &str,
        client_id: &str,
        code_challenge: &str,
        scope: &str,
        role: Role,
    ) -> Result<String, DomainError> {
        if role == Role::Admin && caller_role != "admin" {
            return Err(DomainError::Forbidden(
                "Only admin callers can issue admin OAuth tokens".into(),
            ));
        }
        Ok(self.oauth.issue_authorization_code(
            tenant_id,
            client_id,
            code_challenge,
            scope,
            role.as_str(),
        ))
    }

    pub fn oauth_token(
        &self,
        grant_type: OAuthGrantType,
        client_id: &str,
        code: Option<&str>,
        code_verifier: Option<&str>,
        refresh_token: Option<&str>,
    ) -> Result<Value, DomainError> {
        match grant_type {
            OAuthGrantType::AuthorizationCode => {
                let c = code.ok_or_else(|| DomainError::InvalidRequest("missing_code".into()))?;
                let v = code_verifier
                    .ok_or_else(|| DomainError::InvalidRequest("missing_verifier".into()))?;
                self.oauth
                    .exchange_code(c, client_id, v)
                    .map_err(|e| DomainError::InvalidRequest(e.into()))
            }
            OAuthGrantType::RefreshToken => {
                let rt = refresh_token
                    .ok_or_else(|| DomainError::InvalidRequest("missing_refresh_token".into()))?;
                self.oauth
                    .refresh_access_token(rt, client_id)
                    .map_err(|e| DomainError::InvalidRequest(e.into()))
            }
        }
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}
