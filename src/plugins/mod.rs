use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::LazyLock;

use crate::domain::types::Validate;
use crate::security::{decrypt_secret, encrypt_secret};

static RE_SEMVER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$").unwrap());
static RE_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9-_]{2,48}$").unwrap());

const ALLOWED_PERMISSIONS: [&str; 7] = [
    "scan:read",
    "scan:write",
    "mcp:proxy",
    "approvals:read",
    "approvals:decide",
    "webhooks:write",
    "credentials:own",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SandboxMode {
    Strict,
    Isolated,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub entrypoint: String,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default = "default_sandbox")]
    pub sandbox_mode: SandboxMode,
    #[serde(default = "default_themes")]
    pub ui_themes: Vec<String>,
    #[serde(default = "default_true")]
    pub requires_auth: bool,
}

fn default_sandbox() -> SandboxMode {
    SandboxMode::Strict
}
fn default_themes() -> Vec<String> {
    vec!["light".into(), "dark".into()]
}
fn default_true() -> bool {
    true
}

impl Validate for PluginManifest {
    fn validate(&self) -> Result<(), String> {
        validate_manifest(self)
    }
}

static RE_CRED_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9_-]{1,64}$").unwrap());

pub fn validate_manifest(manifest: &PluginManifest) -> Result<(), String> {
    if !RE_ID.is_match(&manifest.id) {
        return Err("Plugin id must be lowercase alphanumeric/hyphen/underscore (3-49 chars)".into());
    }
    if manifest.name.len() < 2 || manifest.name.len() > 80 {
        return Err("Plugin name must be 2-80 chars".into());
    }
    if !RE_SEMVER.is_match(&manifest.version) {
        return Err("Plugin version must be valid semver".into());
    }
    if manifest.entrypoint.is_empty()
        || manifest.entrypoint.contains("..")
        || manifest.entrypoint.starts_with('/')
        || manifest.entrypoint.contains('\\')
        || manifest.entrypoint.contains('\0')
    {
        return Err("Plugin entrypoint must be a safe relative path without traversal".into());
    }
    if !manifest.requires_auth && manifest.sandbox_mode == SandboxMode::Strict {
        return Err("Strict sandbox plugins must require authentication".into());
    }
    for p in &manifest.permissions {
        if !ALLOWED_PERMISSIONS.contains(&p.as_str()) {
            return Err(format!("Undeclared or disallowed permission: {p}"));
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct InstalledPlugin {
    pub manifest: PluginManifest,
    pub enabled: bool,
    pub credentials: HashMap<String, Vec<u8>>,
}

pub struct PluginManager {
    master_key: String,
    plugins: HashMap<String, InstalledPlugin>,
}

impl PluginManager {
    pub fn new(master_key: impl Into<String>) -> Self {
        Self {
            master_key: master_key.into(),
            plugins: HashMap::new(),
        }
    }

    pub fn install(&mut self, manifest: PluginManifest) -> Result<&InstalledPlugin, String> {
        validate_manifest(&manifest)?;
        if self.plugins.contains_key(&manifest.id) {
            return Err(format!("Plugin '{}' already installed", manifest.id));
        }
        let id = manifest.id.clone();
        self.plugins.insert(
            id.clone(),
            InstalledPlugin {
                manifest,
                enabled: true,
                credentials: HashMap::new(),
            },
        );
        Ok(self.plugins.get(&id).unwrap())
    }

    pub fn update(&mut self, manifest: PluginManifest) -> Result<&InstalledPlugin, String> {
        validate_manifest(&manifest)?;
        let id = manifest.id.clone();
        let inst = self
            .plugins
            .get_mut(&id)
            .ok_or_else(|| format!("Plugin '{id}' not installed"))?;
        inst.manifest = manifest;
        Ok(self.plugins.get(&id).unwrap())
    }

    pub fn disable(&mut self, plugin_id: &str) -> Result<(), String> {
        let inst = self.plugins.get_mut(plugin_id).ok_or_else(|| plugin_id.to_string())?;
        inst.enabled = false;
        Ok(())
    }

    pub fn enable(&mut self, plugin_id: &str) -> Result<(), String> {
        let inst = self.plugins.get_mut(plugin_id).ok_or_else(|| plugin_id.to_string())?;
        inst.enabled = true;
        Ok(())
    }

    pub fn uninstall(&mut self, plugin_id: &str) -> bool {
        self.plugins.remove(plugin_id).is_some()
    }

    pub fn get(&self, plugin_id: &str) -> Option<&InstalledPlugin> {
        self.plugins.get(plugin_id)
    }

    pub fn check_permission(&self, plugin_id: &str, permission: &str) -> Result<(), String> {
        let inst = self
            .plugins
            .get(plugin_id)
            .filter(|p| p.enabled)
            .ok_or_else(|| format!("Plugin '{plugin_id}' is not installed or disabled"))?;
        if !inst.manifest.permissions.iter().any(|p| p == permission) {
            return Err(format!("Plugin '{plugin_id}' lacks permission '{permission}'"));
        }
        Ok(())
    }

    pub fn store_credential(&mut self, plugin_id: &str, key: &str, value: &str) -> Result<(), String> {
        if !RE_CRED_KEY.is_match(key) {
            return Err("Invalid credential key name".into());
        }
        self.check_permission(plugin_id, "credentials:own")?;
        let blob = encrypt_secret(value, &format!("{}:{plugin_id}", self.master_key));
        self.plugins
            .get_mut(plugin_id)
            .unwrap()
            .credentials
            .insert(key.to_string(), blob);
        Ok(())
    }

    pub fn read_credential(&self, caller_id: &str, target_id: &str, key: &str) -> Result<String, String> {
        if caller_id != target_id {
            return Err("Cross-plugin credential access denied".into());
        }
        self.check_permission(caller_id, "credentials:own")?;
        let blob = self
            .plugins
            .get(caller_id)
            .and_then(|p| p.credentials.get(key))
            .ok_or_else(|| format!("Credential '{key}' not found"))?;
        decrypt_secret(blob, &format!("{}:{caller_id}", self.master_key)).map_err(|e| e.to_string())
    }
}
