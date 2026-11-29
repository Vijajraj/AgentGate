use std::env;

const DEV_MASTER_KEY: &str = "dev-master-key-change-in-prod";
const DEV_TOKEN_SECRET: &str = "dev-token-secret-change-in-prod";
const DEV_BOOTSTRAP_KEY: &str = "ag_dev_admin_key";

#[derive(Debug, Clone)]
pub struct Settings {
    pub db_path: String,
    pub master_key: String,
    pub token_secret: String,
    pub default_approval_timeout_s: i64,
    pub bootstrap_admin_key: String,
    pub scan_rate_limit_per_min: usize,
    pub listen_addr: String,
    pub env_mode: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self::from_env()
    }
}

fn is_loopback_addr(addr: &str) -> bool {
    addr.starts_with("127.0.0.1:") || addr.starts_with("localhost:") || addr.starts_with("[::1]:")
}

impl Settings {
    pub fn from_env() -> Self {
        let env_mode = env::var("AGENTGATE_ENV").unwrap_or_else(|_| "dev".into());
        let listen_addr = env::var("AGENTGATE_LISTEN").unwrap_or_else(|_| {
            if env_mode == "dev" {
                "127.0.0.1:8000".into()
            } else {
                "0.0.0.0:8000".into()
            }
        });

        let master_key = env::var("AGENTGATE_MASTER_KEY").unwrap_or_else(|_| DEV_MASTER_KEY.into());
        let token_secret = env::var("AGENTGATE_TOKEN_SECRET").unwrap_or_else(|_| DEV_TOKEN_SECRET.into());
        let bootstrap_admin_key =
            env::var("AGENTGATE_BOOTSTRAP_KEY").unwrap_or_else(|_| DEV_BOOTSTRAP_KEY.into());

        if env_mode != "dev" || !is_loopback_addr(&listen_addr) {
            assert!(
                master_key != DEV_MASTER_KEY && master_key.len() >= 16,
                "AGENTGATE_MASTER_KEY must be explicitly set (>=16 chars) outside local dev"
            );
            assert!(
                token_secret != DEV_TOKEN_SECRET && token_secret.len() >= 16,
                "AGENTGATE_TOKEN_SECRET must be explicitly set (>=16 chars) outside local dev"
            );
            assert!(
                bootstrap_admin_key != DEV_BOOTSTRAP_KEY && bootstrap_admin_key.len() >= 16,
                "AGENTGATE_BOOTSTRAP_KEY must be explicitly set (>=16 chars) outside local dev"
            );
        }

        Self {
            db_path: env::var("AGENTGATE_DB_PATH").unwrap_or_else(|_| "agentgate.db".into()),
            master_key,
            token_secret,
            default_approval_timeout_s: env::var("AGENTGATE_APPROVAL_TIMEOUT_S")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(900),
            bootstrap_admin_key,
            scan_rate_limit_per_min: env::var("AGENTGATE_SCAN_RPM")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(120),
            listen_addr,
            env_mode,
        }
    }
}
