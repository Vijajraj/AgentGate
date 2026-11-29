use serde_json::Value;
use std::sync::Arc;

use crate::detectors::guard::ContentGuard;
use crate::domain::types::ScanDirection;
use crate::gateway::mcp_proxy::McpGateway;
use crate::gateway::rate_limit::RateLimiter;
use crate::policies::engine::merge_policies;
use crate::policies::schema::PolicyDocument;
use crate::services::error::DomainError;
use crate::storage::db::Database;

pub struct ScanService {
    db: Arc<Database>,
    guard: ContentGuard,
    gateway: Arc<McpGateway>,
    scan_limiter: RateLimiter,
    scan_rate_limit_per_min: usize,
}

impl ScanService {
    pub fn new(
        db: Arc<Database>,
        gateway: Arc<McpGateway>,
        scan_rate_limit_per_min: usize,
    ) -> Self {
        Self {
            scan_limiter: RateLimiter::new(Arc::clone(&db)),
            db,
            guard: ContentGuard,
            gateway,
            scan_rate_limit_per_min,
        }
    }

    pub fn load_policy(&self, tenant_id: &str, policy_name: &str) -> PolicyDocument {
        let Some(rec) = self.db.get_policy(tenant_id, policy_name) else {
            return PolicyDocument {
                name: policy_name.to_string(),
                ..Default::default()
            };
        };
        let parsed: PolicyDocument = serde_json::from_value(rec["document"].clone()).unwrap_or_default();
        merge_policies(&[parsed])
    }

    pub fn scan_text(
        &self,
        tenant_id: &str,
        direction: ScanDirection,
        text: &str,
        policy_name: &str,
    ) -> Result<Value, DomainError> {
        self.scan_limiter
            .check_and_record(tenant_id, "__scan__", self.scan_rate_limit_per_min, 100_000, None)
            .map_err(|_| DomainError::RateLimited(60))?;

        let policy = self.load_policy(tenant_id, policy_name);
        let res = match direction {
            ScanDirection::Input => self.guard.scan_input(text, &policy),
            ScanDirection::Output => self.guard.scan_output(text, &policy),
        };
        self.db.record_scan(
            &res.scan_id,
            tenant_id,
            direction.as_str(),
            &res.verdict,
            &res.reasons,
            res.latency_ms,
        );
        Ok(serde_json::to_value(res).unwrap())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn scan_tool_call(
        &self,
        tenant_id: &str,
        agent_id: &str,
        tool_name: &str,
        arguments: &Value,
        policy_name: &str,
        session_id: Option<&str>,
        approval_id: Option<&str>,
    ) -> Value {
        let policy = self.load_policy(tenant_id, policy_name);
        self.gateway
            .evaluate_tool_call(
                tenant_id,
                agent_id,
                tool_name,
                arguments,
                &policy,
                session_id,
                approval_id,
            )
            .await
    }
}
