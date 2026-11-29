use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Mutex;
use uuid::Uuid;

use crate::security::{decrypt_secret, encrypt_secret, hash_secret, is_v2_secret_blob, now_unix_secs};
use crate::storage::schema::SQLITE_SCHEMA_SQL;

fn new_id(prefix: &str) -> String {
    format!("{prefix}_{}", &Uuid::new_v4().simple().to_string()[..12])
}

fn map_tool_entry_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ToolRegistryEntry> {
    Ok(ToolRegistryEntry {
        upstream_id: r.get(0)?,
        tool_name: r.get(1)?,
        description: r.get(2)?,
        schema_json: r.get(3)?,
        status: r.get(4)?,
        url: r.get(5)?,
        auth_encrypted: r.get(6)?,
    })
}

fn map_approval_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ApprovalRecord> {
    let args_str: String = r.get(6)?;
    Ok(ApprovalRecord {
        id: r.get(0)?,
        tenant_id: r.get(1)?,
        tool_call_id: r.get(2)?,
        agent_id: r.get(3)?,
        tool_name: r.get(4)?,
        args_hash: r.get(5)?,
        args_redacted: serde_json::from_str(&args_str).unwrap_or(Value::Null),
        risk_reason: r.get(7)?,
        status: r.get(8)?,
        requested_at: r.get(9)?,
        expires_at: r.get(10)?,
        decided_at: r.get(11)?,
        decided_by: r.get(12)?,
        note: r.get(13)?,
        consumed: r.get::<_, i64>(14)? != 0,
        already_decided: false,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthContext {
    pub id: String,
    pub tenant_id: String,
    pub agent_id: Option<String>,
    pub role: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub url: String,
    #[serde(skip_serializing)]
    pub auth_encrypted: Option<Vec<u8>>,
    pub active: bool,
    pub created_at: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolRegistryEntry {
    pub upstream_id: String,
    pub tool_name: String,
    pub description: String,
    pub schema_json: String,
    pub status: String,
    pub url: String,
    #[serde(skip_serializing)]
    pub auth_encrypted: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub id: String,
    pub tenant_id: String,
    pub tool_call_id: String,
    pub agent_id: String,
    pub tool_name: String,
    pub args_hash: String,
    pub args_redacted: Value,
    pub risk_reason: String,
    pub status: String,
    pub requested_at: f64,
    pub expires_at: f64,
    pub decided_at: Option<f64>,
    pub decided_by: Option<String>,
    pub note: Option<String>,
    pub consumed: bool,
    #[serde(skip_serializing)]
    pub already_decided: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCallRecord {
    pub id: String,
    pub tenant_id: String,
    pub agent_id: String,
    pub session_id: Option<String>,
    pub tool_name: String,
    pub args_hash: String,
    pub args_redacted: Value,
    pub verdict: String,
    pub risk: String,
    pub reasons: Vec<String>,
    pub approval_id: Option<String>,
    pub latency_ms: f64,
    pub created_at: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageRecord {
    pub tenant_id: String,
    pub period: String,
    pub scans_count: i64,
    pub tool_calls_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookDeliveryRecord {
    pub id: String,
    pub webhook_id: String,
    pub tenant_id: String,
    pub event: String,
    pub url: String,
    pub payload: String,
    pub status: String,
    pub attempts: i64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone)]
pub enum IdempotencyLookup {
    Miss,
    Hit(u16, Value),
    Conflict,
}

pub struct Database {
    pub conn: Mutex<Connection>,
}

fn ensure_column(conn: &Connection, table: &str, column: &str, col_def: &str) -> Result<(), rusqlite::Error> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let exists = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .filter_map(Result::ok)
        .any(|name| name == column);
    if !exists {
        conn.execute(&format!("ALTER TABLE {table} ADD COLUMN {column} {col_def}"), [])?;
    }
    Ok(())
}

impl Database {
    pub fn open(db_path: &str) -> Result<Self, rusqlite::Error> {
        let conn = Connection::open(db_path)?;
        conn.execute_batch(SQLITE_SCHEMA_SQL)?;
        ensure_column(&conn, "api_keys", "role", "TEXT NOT NULL DEFAULT 'admin'")?;
        ensure_column(&conn, "approvals", "args_hash", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&conn, "approvals", "consumed", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&conn, "idempotency_keys", "request_hash", "TEXT NOT NULL DEFAULT ''")?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn ensure_default_tenant_and_key(&self, raw_key: &str, tenant_id: &str) {
        let key_hash = hash_secret(raw_key);
        let now = now_unix_secs();
        let prefix: String = raw_key.chars().take(12).collect();
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "INSERT OR IGNORE INTO tenants (id, name, tier, created_at) VALUES (?1, 'Default Tenant', 'pro', ?2)",
            params![tenant_id, now],
        );
        let _ = conn.execute(
            "INSERT OR IGNORE INTO api_keys (id, tenant_id, agent_id, role, name, key_prefix, key_hash, active, created_at) VALUES (?1, ?2, NULL, 'admin', 'bootstrap-admin', ?3, ?4, 1, ?5)",
            params![new_id("key"), tenant_id, prefix, key_hash, now],
        );
    }

    pub fn create_tenant(&self, name: &str, tier: &str) -> Value {
        let tid = new_id("ten");
        let now = now_unix_secs();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO tenants (id, name, tier, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![tid, name, tier, now],
        )
        .unwrap();
        serde_json::json!({ "id": tid, "name": name, "tier": tier, "created_at": now })
    }

    pub fn authenticate_key(&self, raw_key: &str) -> Option<AuthContext> {
        let key_hash = hash_secret(raw_key);
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, tenant_id, agent_id, role, name FROM api_keys WHERE key_hash = ?1 AND active = 1",
            params![key_hash],
            |r| {
                Ok(AuthContext {
                    id: r.get(0)?,
                    tenant_id: r.get(1)?,
                    agent_id: r.get(2)?,
                    role: r.get(3)?,
                    name: r.get(4)?,
                })
            },
        )
        .optional()
        .unwrap_or(None)
    }

    pub fn create_api_key(
        &self,
        tenant_id: &str,
        name: &str,
        key_prefix: &str,
        key_hash: &str,
        agent_id: Option<&str>,
        role: &str,
    ) -> Value {
        let kid = new_id("key");
        let now = now_unix_secs();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO api_keys (id, tenant_id, agent_id, role, name, key_prefix, key_hash, active, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8)",
            params![kid, tenant_id, agent_id, role, name, key_prefix, key_hash, now],
        )
        .unwrap();
        serde_json::json!({
            "id": kid,
            "tenant_id": tenant_id,
            "agent_id": agent_id,
            "role": role,
            "name": name,
            "key_prefix": key_prefix,
        })
    }

    pub fn revoke_api_key(&self, tenant_id: &str, key_id: &str) -> bool {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE api_keys SET active = 0 WHERE id = ?1 AND tenant_id = ?2",
            params![key_id, tenant_id],
        )
        .map(|n| n > 0)
        .unwrap_or(false)
    }

    pub fn upsert_policy(&self, tenant_id: &str, name: &str, document: &Value) -> Value {
        let pid = new_id("pol");
        let now = now_unix_secs();
        let doc_json = serde_json::to_string(document).unwrap();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO policies (id, tenant_id, name, document, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(tenant_id, name) DO UPDATE SET document = excluded.document, updated_at = excluded.updated_at",
            params![pid, tenant_id, name, doc_json, now],
        )
        .unwrap();
        serde_json::json!({ "name": name, "document": document, "updated_at": now })
    }

    pub fn get_policy(&self, tenant_id: &str, name: &str) -> Option<Value> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT name, document, updated_at FROM policies WHERE tenant_id = ?1 AND name = ?2",
            params![tenant_id, name],
            |r| {
                let n: String = r.get(0)?;
                let doc_str: String = r.get(1)?;
                let updated_at: f64 = r.get(2)?;
                let doc: Value = serde_json::from_str(&doc_str).unwrap_or(Value::Null);
                Ok(serde_json::json!({ "name": n, "document": doc, "updated_at": updated_at }))
            },
        )
        .optional()
        .unwrap_or(None)
    }

    pub fn create_upstream(
        &self,
        tenant_id: &str,
        name: &str,
        url: &str,
        auth_encrypted: Option<&[u8]>,
    ) -> UpstreamRecord {
        let uid = new_id("up");
        let now = now_unix_secs();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO upstreams (id, tenant_id, name, url, auth_encrypted, active, created_at) VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)",
            params![uid, tenant_id, name, url, auth_encrypted, now],
        )
        .unwrap();
        UpstreamRecord {
            id: uid,
            tenant_id: tenant_id.to_string(),
            name: name.to_string(),
            url: url.to_string(),
            auth_encrypted: auth_encrypted.map(|b| b.to_vec()),
            active: true,
            created_at: now,
        }
    }

    pub fn list_upstreams(&self, tenant_id: &str) -> Vec<UpstreamRecord> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT id, tenant_id, name, url, active, created_at FROM upstreams WHERE tenant_id = ?1 AND active = 1")
            .unwrap();
        stmt.query_map(params![tenant_id], |r| {
            Ok(UpstreamRecord {
                id: r.get(0)?,
                tenant_id: r.get(1)?,
                name: r.get(2)?,
                url: r.get(3)?,
                auth_encrypted: None,
                active: r.get::<_, i64>(4)? != 0,
                created_at: r.get(5)?,
            })
        })
        .unwrap()
        .filter_map(Result::ok)
        .collect()
    }

    pub fn get_upstream(&self, tenant_id: &str, upstream_id: &str) -> Option<UpstreamRecord> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, tenant_id, name, url, auth_encrypted, active, created_at FROM upstreams WHERE id = ?1 AND tenant_id = ?2 AND active = 1",
            params![upstream_id, tenant_id],
            |r| {
                Ok(UpstreamRecord {
                    id: r.get(0)?,
                    tenant_id: r.get(1)?,
                    name: r.get(2)?,
                    url: r.get(3)?,
                    auth_encrypted: r.get(4)?,
                    active: r.get::<_, i64>(5)? != 0,
                    created_at: r.get(6)?,
                })
            },
        )
        .optional()
        .unwrap_or(None)
    }

    pub fn delete_upstream(&self, tenant_id: &str, upstream_id: &str) -> bool {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE upstreams SET active = 0 WHERE id = ?1 AND tenant_id = ?2",
            params![upstream_id, tenant_id],
        )
        .map(|n| n > 0)
        .unwrap_or(false)
    }

    pub fn migrate_legacy_credentials(&self, master_key: &str) -> usize {
        let conn = self.conn.lock().unwrap();
        let rows: Vec<(String, Vec<u8>)> = {
            let mut stmt = conn
                .prepare("SELECT id, auth_encrypted FROM upstreams WHERE auth_encrypted IS NOT NULL")
                .unwrap();
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .filter_map(Result::ok)
                .collect()
        };
        let mut migrated = 0usize;
        for (id, blob) in rows {
            if is_v2_secret_blob(&blob) {
                continue;
            }
            if let Ok(plain) = decrypt_secret(&blob, master_key) {
                let upgraded = encrypt_secret(&plain, master_key);
                if conn
                    .execute(
                        "UPDATE upstreams SET auth_encrypted = ?1 WHERE id = ?2",
                        params![upgraded, id],
                    )
                    .is_ok()
                {
                    migrated += 1;
                }
            }
        }
        migrated
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_tool_registry(
        &self,
        upstream_id: &str,
        tool_name: &str,
        description: &str,
        schema_json: &str,
        desc_hash: &str,
        schema_hash: &str,
        initial_status: &str,
    ) -> Value {
        let now = now_unix_secs();
        let conn = self.conn.lock().unwrap();
        let existing: Option<(String, String, String, String)> = conn
            .query_row(
                "SELECT id, description_hash, schema_hash, status FROM tool_registry WHERE upstream_id = ?1 AND tool_name = ?2",
                params![upstream_id, tool_name],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .unwrap_or(None);

        match existing {
            None => {
                conn.execute(
                    "INSERT INTO tool_registry (id, upstream_id, tool_name, description, schema_json, description_hash, schema_hash, status, first_seen_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
                    params![new_id("tool"), upstream_id, tool_name, description, schema_json, desc_hash, schema_hash, initial_status, now],
                )
                .unwrap();
                serde_json::json!({ "tool_name": tool_name, "status": initial_status, "changed": false })
            }
            Some((eid, old_dh, old_sh, old_status)) => {
                let changed = old_dh != desc_hash || old_sh != schema_hash;
                let new_status = if changed || initial_status == "quarantined" {
                    "quarantined".to_string()
                } else {
                    old_status
                };
                conn.execute(
                    "UPDATE tool_registry SET description = ?1, schema_json = ?2, description_hash = ?3, schema_hash = ?4, status = ?5, updated_at = ?6 WHERE id = ?7",
                    params![description, schema_json, desc_hash, schema_hash, new_status, now, eid],
                )
                .unwrap();
                serde_json::json!({ "tool_name": tool_name, "status": new_status, "changed": changed })
            }
        }
    }

    pub fn list_tools_for_tenant(&self, tenant_id: &str) -> Vec<ToolRegistryEntry> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT tr.upstream_id, tr.tool_name, tr.description, tr.schema_json, tr.status, u.url, u.auth_encrypted
                 FROM tool_registry tr JOIN upstreams u ON u.id = tr.upstream_id
                 WHERE u.tenant_id = ?1 AND u.active = 1",
            )
            .unwrap();
        stmt.query_map(params![tenant_id], map_tool_entry_row)
            .unwrap()
            .filter_map(Result::ok)
            .collect()
    }

    pub fn get_tool_for_tenant(&self, tenant_id: &str, tool_name: &str) -> Option<ToolRegistryEntry> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT tr.upstream_id, tr.tool_name, tr.description, tr.schema_json, tr.status, u.url, u.auth_encrypted
             FROM tool_registry tr JOIN upstreams u ON u.id = tr.upstream_id
             WHERE u.tenant_id = ?1 AND u.active = 1 AND tr.tool_name = ?2
             LIMIT 1",
            params![tenant_id, tool_name],
            map_tool_entry_row,
        )
        .optional()
        .unwrap_or(None)
    }

    pub fn approve_quarantined_tool(&self, tenant_id: &str, upstream_id: &str, tool_name: &str) -> bool {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE tool_registry SET status = 'approved', updated_at = ?1
             WHERE upstream_id = ?2 AND tool_name = ?3
               AND EXISTS (SELECT 1 FROM upstreams u WHERE u.id = upstream_id AND u.tenant_id = ?4)",
            params![now_unix_secs(), upstream_id, tool_name, tenant_id],
        )
        .map(|n| n > 0)
        .unwrap_or(false)
    }

    pub fn record_scan(
        &self,
        scan_id: &str,
        tenant_id: &str,
        direction: &str,
        verdict: &str,
        reasons: &[String],
        latency_ms: f64,
    ) {
        let now = now_unix_secs();
        let period = "current";
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO scans (id, tenant_id, direction, verdict, reasons, latency_ms, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![scan_id, tenant_id, direction, verdict, serde_json::to_string(reasons).unwrap(), latency_ms, now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO usage_counters (tenant_id, period, scans_count, tool_calls_count) VALUES (?1, ?2, 1, 0)
             ON CONFLICT(tenant_id, period) DO UPDATE SET scans_count = scans_count + 1",
            params![tenant_id, period],
        )
        .unwrap();
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_tool_call(
        &self,
        call_id: &str,
        tenant_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        tool_name: &str,
        args_hash: &str,
        args_redacted: &Value,
        verdict: &str,
        risk: &str,
        reasons: &[String],
        approval_id: Option<&str>,
        latency_ms: f64,
    ) {
        let now = now_unix_secs();
        let period = "current";
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO tool_calls (id, tenant_id, agent_id, session_id, tool_name, args_hash, args_redacted, verdict, risk, reasons, approval_id, latency_ms, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                call_id,
                tenant_id,
                agent_id,
                session_id,
                tool_name,
                args_hash,
                serde_json::to_string(args_redacted).unwrap(),
                verdict,
                risk,
                serde_json::to_string(reasons).unwrap(),
                approval_id,
                latency_ms,
                now
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO usage_counters (tenant_id, period, scans_count, tool_calls_count) VALUES (?1, ?2, 0, 1)
             ON CONFLICT(tenant_id, period) DO UPDATE SET tool_calls_count = tool_calls_count + 1",
            params![tenant_id, period],
        )
        .unwrap();
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_approval(
        &self,
        tenant_id: &str,
        tool_call_id: &str,
        agent_id: &str,
        tool_name: &str,
        args_hash: &str,
        args_redacted: &Value,
        risk_reason: &str,
        token_hash: &str,
        timeout_s: i64,
    ) -> ApprovalRecord {
        let aid = new_id("apr");
        let now = now_unix_secs();
        let expires_at = now + timeout_s as f64;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO approvals (id, tenant_id, tool_call_id, agent_id, tool_name, args_hash, args_redacted, risk_reason, status, requested_at, expires_at, token_hash, consumed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', ?9, ?10, ?11, 0)",
            params![
                aid,
                tenant_id,
                tool_call_id,
                agent_id,
                tool_name,
                args_hash,
                serde_json::to_string(args_redacted).unwrap(),
                risk_reason,
                now,
                expires_at,
                token_hash
            ],
        )
        .unwrap();
        ApprovalRecord {
            id: aid,
            tenant_id: tenant_id.to_string(),
            tool_call_id: tool_call_id.to_string(),
            agent_id: agent_id.to_string(),
            tool_name: tool_name.to_string(),
            args_hash: args_hash.to_string(),
            args_redacted: args_redacted.clone(),
            risk_reason: risk_reason.to_string(),
            status: "pending".to_string(),
            requested_at: now,
            expires_at,
            decided_at: None,
            decided_by: None,
            note: None,
            consumed: false,
            already_decided: false,
        }
    }

    pub fn get_approval_by_id(&self, approval_id: &str) -> Option<ApprovalRecord> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, tenant_id, tool_call_id, agent_id, tool_name, args_hash, args_redacted, risk_reason, status, requested_at, expires_at, decided_at, decided_by, note, consumed
             FROM approvals WHERE id = ?1",
            params![approval_id],
            map_approval_row,
        )
        .optional()
        .unwrap_or(None)
    }

    pub fn list_approvals(&self, tenant_id: &str, status: Option<&str>) -> Vec<ApprovalRecord> {
        let now = now_unix_secs();
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "UPDATE approvals SET status = 'expired' WHERE status = 'pending' AND expires_at < ?1",
            params![now],
        );
        let sql = if status.is_some() {
            "SELECT id, tenant_id, tool_call_id, agent_id, tool_name, args_hash, args_redacted, risk_reason, status, requested_at, expires_at, decided_at, decided_by, note, consumed
             FROM approvals WHERE tenant_id = ?1 AND status = ?2 ORDER BY requested_at DESC"
        } else {
            "SELECT id, tenant_id, tool_call_id, agent_id, tool_name, args_hash, args_redacted, risk_reason, status, requested_at, expires_at, decided_at, decided_by, note, consumed
             FROM approvals WHERE tenant_id = ?1 ORDER BY requested_at DESC"
        };
        let mut stmt = conn.prepare(sql).unwrap();
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<ApprovalRecord> {
            let args_str: String = r.get(6)?;
            Ok(ApprovalRecord {
                id: r.get(0)?,
                tenant_id: r.get(1)?,
                tool_call_id: r.get(2)?,
                agent_id: r.get(3)?,
                tool_name: r.get(4)?,
                args_hash: r.get(5)?,
                args_redacted: serde_json::from_str(&args_str).unwrap_or(Value::Null),
                risk_reason: r.get(7)?,
                status: r.get(8)?,
                requested_at: r.get(9)?,
                expires_at: r.get(10)?,
                decided_at: r.get(11)?,
                decided_by: r.get(12)?,
                note: r.get(13)?,
                consumed: r.get::<_, i64>(14)? != 0,
                already_decided: false,
            })
        };
        if let Some(st) = status {
            stmt.query_map(params![tenant_id, st], map_row)
                .unwrap()
                .filter_map(Result::ok)
                .collect()
        } else {
            stmt.query_map(params![tenant_id], map_row)
                .unwrap()
                .filter_map(Result::ok)
                .collect()
        }
    }

    pub fn decide_approval(
        &self,
        approval_id: &str,
        decision: &str,
        decided_by: &str,
        note: &str,
        tenant_id: Option<&str>,
    ) -> Option<ApprovalRecord> {
        let now = now_unix_secs();
        let new_status = if decision == "approve" { "approved" } else { "denied" };
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "UPDATE approvals SET status = 'expired' WHERE id = ?1 AND status = 'pending' AND expires_at < ?2",
            params![approval_id, now],
        );
        let row_sql = if tenant_id.is_some() {
            "SELECT id, tenant_id, tool_call_id, agent_id, tool_name, args_hash, args_redacted, risk_reason, status, requested_at, expires_at, decided_at, decided_by, note, consumed FROM approvals WHERE id = ?1 AND tenant_id = ?2"
        } else {
            "SELECT id, tenant_id, tool_call_id, agent_id, tool_name, args_hash, args_redacted, risk_reason, status, requested_at, expires_at, decided_at, decided_by, note, consumed FROM approvals WHERE id = ?1"
        };
        let fetch = |c: &Connection| -> Option<ApprovalRecord> {
            let mut stmt = c.prepare(row_sql).ok()?;
            let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<ApprovalRecord> {
                let args_str: String = r.get(6)?;
                Ok(ApprovalRecord {
                    id: r.get(0)?,
                    tenant_id: r.get(1)?,
                    tool_call_id: r.get(2)?,
                    agent_id: r.get(3)?,
                    tool_name: r.get(4)?,
                    args_hash: r.get(5)?,
                    args_redacted: serde_json::from_str(&args_str).unwrap_or(Value::Null),
                    risk_reason: r.get(7)?,
                    status: r.get(8)?,
                    requested_at: r.get(9)?,
                    expires_at: r.get(10)?,
                    decided_at: r.get(11)?,
                    decided_by: r.get(12)?,
                    note: r.get(13)?,
                    consumed: r.get::<_, i64>(14)? != 0,
                    already_decided: false,
                })
            };
            if let Some(tid) = tenant_id {
                stmt.query_row(params![approval_id, tid], map_row).optional().ok().flatten()
            } else {
                stmt.query_row(params![approval_id], map_row).optional().ok().flatten()
            }
        };

        let mut current = fetch(&conn)?;
        if current.status != "pending" {
            current.already_decided = true;
            return Some(current);
        }
        conn.execute(
            "UPDATE approvals SET status = ?1, decided_at = ?2, decided_by = ?3, note = ?4 WHERE id = ?5",
            params![new_status, now, decided_by, note, approval_id],
        )
        .unwrap();
        fetch(&conn)
    }

    pub fn consume_approval(
        &self,
        tenant_id: &str,
        approval_id: &str,
        agent_id: &str,
        tool_name: &str,
        args_hash: &str,
    ) -> Result<(), &'static str> {
        let now = now_unix_secs();
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "UPDATE approvals SET status = 'expired' WHERE id = ?1 AND status = 'pending' AND expires_at < ?2",
            params![approval_id, now],
        );
        let row: Option<(String, String, String, String, i64)> = conn
            .query_row(
                "SELECT agent_id, tool_name, args_hash, status, consumed FROM approvals WHERE id = ?1 AND tenant_id = ?2",
                params![approval_id, tenant_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .unwrap_or(None);

        let Some((apr_agent, apr_tool, apr_args, status, consumed)) = row else {
            return Err("approval:not_found");
        };
        if status == "denied" {
            return Err("approval:denied");
        }
        if status == "expired" {
            return Err("approval:expired");
        }
        if status != "approved" {
            return Err("approval:pending");
        }
        if consumed != 0 {
            return Err("approval:already_consumed");
        }
        if apr_agent != agent_id || apr_tool != tool_name || apr_args != args_hash {
            return Err("approval:binding_mismatch");
        }
        let updated = conn
            .execute(
                "UPDATE approvals SET consumed = 1 WHERE id = ?1 AND tenant_id = ?2 AND consumed = 0",
                params![approval_id, tenant_id],
            )
            .unwrap_or(0);
        if updated == 0 {
            return Err("approval:already_consumed");
        }
        Ok(())
    }

    pub fn query_audit_paginated(
        &self,
        tenant_id: &str,
        agent_id: Option<&str>,
        tool_name: Option<&str>,
        verdict: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> (Vec<ToolCallRecord>, usize) {
        let conn = self.conn.lock().unwrap();
        let total: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM tool_calls
                 WHERE tenant_id = ?1
                   AND (?2 IS NULL OR agent_id = ?2)
                   AND (?3 IS NULL OR tool_name = ?3)
                   AND (?4 IS NULL OR verdict = ?4)",
                params![tenant_id, agent_id, tool_name, verdict],
                |r| r.get(0),
            )
            .unwrap_or(0);

        let mut stmt = conn
            .prepare(
                "SELECT id, tenant_id, agent_id, session_id, tool_name, args_hash, args_redacted, verdict, risk, reasons, approval_id, latency_ms, created_at
                 FROM tool_calls
                 WHERE tenant_id = ?1
                   AND (?2 IS NULL OR agent_id = ?2)
                   AND (?3 IS NULL OR tool_name = ?3)
                   AND (?4 IS NULL OR verdict = ?4)
                 ORDER BY created_at DESC
                 LIMIT ?5 OFFSET ?6",
            )
            .unwrap();
        let page: Vec<ToolCallRecord> = stmt
            .query_map(
                params![tenant_id, agent_id, tool_name, verdict, limit as i64, offset as i64],
                |r| {
                    let args_s: String = r.get(6)?;
                    let reasons_s: String = r.get(9)?;
                    Ok(ToolCallRecord {
                        id: r.get(0)?,
                        tenant_id: r.get(1)?,
                        agent_id: r.get(2)?,
                        session_id: r.get(3)?,
                        tool_name: r.get(4)?,
                        args_hash: r.get(5)?,
                        args_redacted: serde_json::from_str(&args_s).unwrap_or(Value::Null),
                        verdict: r.get(7)?,
                        risk: r.get(8)?,
                        reasons: serde_json::from_str(&reasons_s).unwrap_or_default(),
                        approval_id: r.get(10)?,
                        latency_ms: r.get(11)?,
                        created_at: r.get(12)?,
                    })
                },
            )
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        (page, total as usize)
    }

    pub fn get_usage(&self, tenant_id: &str) -> Vec<UsageRecord> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT tenant_id, period, scans_count, tool_calls_count FROM usage_counters WHERE tenant_id = ?1 ORDER BY period DESC")
            .unwrap();
        stmt.query_map(params![tenant_id], |r| {
            Ok(UsageRecord {
                tenant_id: r.get(0)?,
                period: r.get(1)?,
                scans_count: r.get(2)?,
                tool_calls_count: r.get(3)?,
            })
        })
        .unwrap()
        .filter_map(Result::ok)
        .collect()
    }

    pub fn get_idempotency(
        &self,
        tenant_id: &str,
        idem_key: &str,
        method: &str,
        path: &str,
        request_hash: &str,
    ) -> IdempotencyLookup {
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, u16, String)> = conn
            .query_row(
                "SELECT request_hash, status_code, response_json FROM idempotency_keys WHERE tenant_id = ?1 AND idem_key = ?2 AND method = ?3 AND path = ?4",
                params![tenant_id, idem_key, method, path],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .unwrap_or(None);
        match row {
            None => IdempotencyLookup::Miss,
            Some((stored_hash, code, body_s)) => {
                if !stored_hash.is_empty() && stored_hash != request_hash {
                    IdempotencyLookup::Conflict
                } else {
                    IdempotencyLookup::Hit(code, serde_json::from_str(&body_s).unwrap_or(Value::Null))
                }
            }
        }
    }

    pub fn save_idempotency(
        &self,
        tenant_id: &str,
        idem_key: &str,
        method: &str,
        path: &str,
        request_hash: &str,
        status_code: u16,
        body: &Value,
    ) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "INSERT OR IGNORE INTO idempotency_keys (tenant_id, idem_key, method, path, request_hash, status_code, response_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                tenant_id,
                idem_key,
                method,
                path,
                request_hash,
                status_code,
                serde_json::to_string(body).unwrap(),
                now_unix_secs()
            ],
        );
    }

    pub fn check_and_record_rate_limit(
        &self,
        tenant_id: &str,
        agent_id: &str,
        calls_per_minute: usize,
        calls_per_session: usize,
        session_id: Option<&str>,
    ) -> Result<(), String> {
        let now = now_unix_secs();
        let cutoff = now - 60.0;
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute("DELETE FROM rate_limit_events WHERE ts < ?1", params![cutoff]);

        if let Some(sid) = session_id {
            let count: i64 = conn
                .query_row(
                    "SELECT count FROM rate_limit_sessions WHERE tenant_id = ?1 AND agent_id = ?2 AND session_id = ?3",
                    params![tenant_id, agent_id, sid],
                    |r| r.get(0),
                )
                .optional()
                .unwrap_or(None)
                .unwrap_or(0);
            if count as usize >= calls_per_session {
                return Err(format!("rate_limit:calls_per_session({calls_per_session})"));
            }
            conn.execute(
                "INSERT INTO rate_limit_sessions (tenant_id, agent_id, session_id, count) VALUES (?1, ?2, ?3, 1)
                 ON CONFLICT(tenant_id, agent_id, session_id) DO UPDATE SET count = count + 1",
                params![tenant_id, agent_id, sid],
            )
            .unwrap();
        }

        let recent: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM rate_limit_events WHERE tenant_id = ?1 AND agent_id = ?2 AND ts >= ?3",
                params![tenant_id, agent_id, cutoff],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if recent as usize >= calls_per_minute {
            return Err(format!("rate_limit:calls_per_minute({calls_per_minute})"));
        }
        conn.execute(
            "INSERT INTO rate_limit_events (tenant_id, agent_id, ts) VALUES (?1, ?2, ?3)",
            params![tenant_id, agent_id, now],
        )
        .unwrap();
        Ok(())
    }

    pub fn create_webhook(&self, tenant_id: &str, url: &str, events: &[String], secret_hash: &str) -> Value {
        let wid = new_id("wh");
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO webhooks (id, tenant_id, url, events, secret_hash, active, created_at) VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)",
            params![wid, tenant_id, url, serde_json::to_string(events).unwrap(), secret_hash, now_unix_secs()],
        )
        .unwrap();
        serde_json::json!({ "id": wid, "url": url, "events": events, "active": true })
    }

    pub fn list_webhooks_for_event(&self, tenant_id: &str, event: &str) -> Vec<(String, String)> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT id, url, events FROM webhooks WHERE tenant_id = ?1 AND active = 1")
            .unwrap();
        stmt.query_map(params![tenant_id], |r| {
            let id: String = r.get(0)?;
            let url: String = r.get(1)?;
            let ev_s: String = r.get(2)?;
            Ok((id, url, ev_s))
        })
        .unwrap()
        .filter_map(Result::ok)
        .filter(|(_, _, ev_s)| {
            serde_json::from_str::<Vec<String>>(ev_s)
                .map(|v| v.iter().any(|e| e == event))
                .unwrap_or(false)
        })
        .map(|(id, url, _)| (id, url))
        .collect()
    }

    pub fn record_webhook_delivery(
        &self,
        webhook_id: &str,
        tenant_id: &str,
        event: &str,
        url: &str,
        payload: &str,
        status: &str,
        attempts: i64,
        last_error: Option<&str>,
    ) -> String {
        let did = new_id("whd");
        let now = now_unix_secs();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO webhook_deliveries (id, webhook_id, tenant_id, event, url, payload, status, attempts, last_error, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
            params![did, webhook_id, tenant_id, event, url, payload, status, attempts, last_error, now],
        )
        .unwrap();
        did
    }

    pub fn list_webhook_dlq(&self, tenant_id: &str) -> Vec<WebhookDeliveryRecord> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT id, webhook_id, tenant_id, event, url, payload, status, attempts, last_error FROM webhook_deliveries WHERE tenant_id = ?1 AND status = 'dlq' ORDER BY created_at DESC")
            .unwrap();
        stmt.query_map(params![tenant_id], |r| {
            Ok(WebhookDeliveryRecord {
                id: r.get(0)?,
                webhook_id: r.get(1)?,
                tenant_id: r.get(2)?,
                event: r.get(3)?,
                url: r.get(4)?,
                payload: r.get(5)?,
                status: r.get(6)?,
                attempts: r.get(7)?,
                last_error: r.get(8)?,
            })
        })
        .unwrap()
        .filter_map(Result::ok)
        .collect()
    }

    pub fn get_webhook_delivery(&self, tenant_id: &str, delivery_id: &str) -> Option<WebhookDeliveryRecord> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, webhook_id, tenant_id, event, url, payload, status, attempts, last_error FROM webhook_deliveries WHERE id = ?1 AND tenant_id = ?2",
            params![delivery_id, tenant_id],
            |r| {
                Ok(WebhookDeliveryRecord {
                    id: r.get(0)?,
                    webhook_id: r.get(1)?,
                    tenant_id: r.get(2)?,
                    event: r.get(3)?,
                    url: r.get(4)?,
                    payload: r.get(5)?,
                    status: r.get(6)?,
                    attempts: r.get(7)?,
                    last_error: r.get(8)?,
                })
            },
        )
        .optional()
        .unwrap_or(None)
    }

    pub fn update_webhook_delivery(&self, delivery_id: &str, status: &str, attempts: i64, last_error: Option<&str>) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "UPDATE webhook_deliveries SET status = ?1, attempts = ?2, last_error = ?3, updated_at = ?4 WHERE id = ?5",
            params![status, attempts, last_error, now_unix_secs(), delivery_id],
        );
    }
}
