use std::sync::Arc;

use crate::storage::db::Database;

pub struct RateLimiter {
    db: Arc<Database>,
}

impl RateLimiter {
    pub fn new(db: Arc<Database>) -> Self {
        Self { db }
    }

    pub fn check_and_record(
        &self,
        tenant_id: &str,
        agent_id: &str,
        calls_per_minute: usize,
        calls_per_session: usize,
        session_id: Option<&str>,
    ) -> Result<(), String> {
        self.db.check_and_record_rate_limit(
            tenant_id,
            agent_id,
            calls_per_minute,
            calls_per_session,
            session_id,
        )
    }
}
