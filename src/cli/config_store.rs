use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use crate::security::now_unix_secs;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CliConfig {
    pub server_url: String,
    pub api_key: String,
    #[serde(default = "default_agent_id")]
    pub agent_id: String,
    #[serde(default = "default_mode")]
    pub failure_mode: String,
}

fn default_agent_id() -> String {
    "coding-agent".into()
}
fn default_mode() -> String {
    "dev_default".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedDecision {
    pub decision: String,
    pub reason: String,
    pub expires_at: f64,
}

pub fn agentgate_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("AGENTGATE_HOME") {
        return PathBuf::from(custom);
    }
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".agentgate")
}

pub fn load_config() -> Option<CliConfig> {
    let path = agentgate_dir().join("config.json");
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn save_config(cfg: &CliConfig) -> std::io::Result<PathBuf> {
    let dir = agentgate_dir();
    fs::create_dir_all(&dir)?;
    let path = dir.join("config.json");
    let body = serde_json::to_string_pretty(cfg).map_err(std::io::Error::other)?;
    fs::write(&path, body)?;
    Ok(path)
}

pub fn save_policy_cache(policy: &Value) -> std::io::Result<PathBuf> {
    let dir = agentgate_dir();
    fs::create_dir_all(&dir)?;
    let path = dir.join("policy.json");
    let body = serde_json::to_string_pretty(policy).map_err(std::io::Error::other)?;
    fs::write(&path, body)?;
    Ok(path)
}

pub fn get_cached_decision(key: &str) -> Option<CachedDecision> {
    let path = agentgate_dir().join("decision_cache.json");
    let raw = fs::read_to_string(path).ok()?;
    let map: HashMap<String, CachedDecision> = serde_json::from_str(&raw).ok()?;
    let entry = map.get(key)?;
    if entry.expires_at < now_unix_secs() {
        return None;
    }
    Some(entry.clone())
}

pub fn put_cached_decision(key: &str, decision: &str, reason: &str, ttl_s: f64) {
    let dir = agentgate_dir();
    let _ = fs::create_dir_all(&dir);
    let path = dir.join("decision_cache.json");
    let mut map: HashMap<String, CachedDecision> = fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let now = now_unix_secs();
    map.retain(|_, v| v.expires_at >= now);
    map.insert(
        key.to_string(),
        CachedDecision {
            decision: decision.to_string(),
            reason: reason.to_string(),
            expires_at: now + ttl_s,
        },
    );
    if let Ok(serialized) = serde_json::to_string(&map) {
        let _ = fs::write(path, serialized);
    }
}
