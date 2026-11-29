use std::env;

#[derive(Debug, Clone)]
pub struct Settings {
    pub db_path: String,
    pub master_key: String,
    pub token_secret: String,
    pub default_approval_timeout_s: i64,
    pub bootstrap_admin_key: String,
    pub scan_rate_limit_per_min: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Self::from_env()
    }
}

impl Settings {
    pub fn from_env() -> Self {
        Self {
            db_path: env::var("AGENTGATE_DB_PATH").unwrap_or_else(|_| "agentgate.db".into()),
            master_key: env::var("AGENTGATE_MASTER_KEY")
                .unwrap_or_else(|_| "dev-master-key-change-in-prod".into()),
            token_secret: env::var("AGENTGATE_TOKEN_SECRET")
                .unwrap_or_else(|_| "dev-token-secret-change-in-prod".into()),
            default_approval_timeout_s: env::var("AGENTGATE_APPROVAL_TIMEOUT_S")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(900),
            bootstrap_admin_key: env::var("AGENTGATE_BOOTSTRAP_KEY")
                .unwrap_or_else(|_| "ag_dev_admin_key".into()),
            scan_rate_limit_per_min: env::var("AGENTGATE_SCAN_RPM")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(120),
        }
    }
}
