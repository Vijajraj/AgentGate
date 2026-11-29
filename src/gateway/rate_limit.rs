use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use crate::security::now_unix_secs;

#[derive(Default)]
pub struct RateLimiter {
    inner: Mutex<LimiterState>,
}

#[derive(Default)]
struct LimiterState {
    minute_windows: HashMap<(String, String), VecDeque<f64>>,
    session_counts: HashMap<(String, String, String), usize>,
}

impl RateLimiter {
    pub fn check_and_record(
        &self,
        tenant_id: &str,
        agent_id: &str,
        calls_per_minute: usize,
        calls_per_session: usize,
        session_id: Option<&str>,
    ) -> Result<(), String> {
        let now = now_unix_secs();
        let mut guard = self.inner.lock().unwrap();

        if let Some(sid) = session_id {
            let skey = (tenant_id.to_string(), agent_id.to_string(), sid.to_string());
            let count = guard.session_counts.get(&skey).copied().unwrap_or(0);
            if count >= calls_per_session {
                return Err(format!("rate_limit:calls_per_session({calls_per_session})"));
            }
            guard.session_counts.insert(skey, count + 1);
        }

        let key = (tenant_id.to_string(), agent_id.to_string());
        let dq = guard.minute_windows.entry(key).or_default();
        while let Some(&front) = dq.front() {
            if now - front > 60.0 {
                dq.pop_front();
            } else {
                break;
            }
        }
        if dq.len() >= calls_per_minute {
            return Err(format!("rate_limit:calls_per_minute({calls_per_minute})"));
        }
        dq.push_back(now);
        Ok(())
    }
}
