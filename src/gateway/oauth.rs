use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rusqlite::{params, OptionalExtension};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::Arc;

use crate::security::{hash_secret, now_unix_secs, random_urlsafe};
use crate::storage::db::{AuthContext, Database};

fn s256_challenge(verifier: &str) -> String {
    let mut h = Sha256::new();
    h.update(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(h.finalize())
}

pub struct OAuthService {
    db: Arc<Database>,
    access_ttl_s: f64,
    refresh_ttl_s: f64,
}

impl OAuthService {
    pub fn new(db: Arc<Database>) -> Self {
        Self {
            db,
            access_ttl_s: 3600.0,
            refresh_ttl_s: 86400.0 * 7.0,
        }
    }

    pub fn issue_authorization_code(
        &self,
        tenant_id: &str,
        client_id: &str,
        code_challenge: &str,
        scope: &str,
        role: &str,
    ) -> String {
        let code = format!("ac_{}", random_urlsafe(24));
        let conn = self.db.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO oauth_codes (code, tenant_id, client_id, role, code_challenge, scope, expires_at, used)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0)",
            params![code, tenant_id, client_id, role, code_challenge, scope, now_unix_secs() + 300.0],
        )
        .unwrap();
        code
    }

    pub fn exchange_code(&self, code: &str, client_id: &str, code_verifier: &str) -> Result<Value, &'static str> {
        let now = now_unix_secs();
        let conn = self.db.conn.lock().unwrap();
        let row: Option<(String, String, String, String, String, f64, i64)> = conn
            .query_row(
                "SELECT tenant_id, client_id, role, code_challenge, scope, expires_at, used FROM oauth_codes WHERE code = ?1",
                params![code],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
            )
            .optional()
            .unwrap_or(None);

        let Some((tenant_id, cid, role, challenge, scope, expires_at, used)) = row else {
            return Err("invalid_grant");
        };
        if used != 0 || expires_at < now || cid != client_id {
            return Err("invalid_grant");
        }
        if s256_challenge(code_verifier) != challenge {
            return Err("invalid_grant:pkce_mismatch");
        }
        conn.execute("UPDATE oauth_codes SET used = 1 WHERE code = ?1", params![code])
            .unwrap();
        Ok(self.mint_pair(&conn, &tenant_id, client_id, &role, &scope, now))
    }

    pub fn refresh_access_token(&self, refresh_token: &str, client_id: &str) -> Result<Value, &'static str> {
        let now = now_unix_secs();
        let r_hash = hash_secret(refresh_token);
        let conn = self.db.conn.lock().unwrap();
        let row: Option<(String, String, String, String, f64, i64)> = conn
            .query_row(
                "SELECT tenant_id, client_id, role, scope, expires_at, revoked FROM oauth_tokens WHERE token_hash = ?1 AND token_type = 'refresh'",
                params![r_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()
            .unwrap_or(None);

        let Some((tenant_id, cid, role, scope, expires_at, revoked)) = row else {
            return Err("invalid_grant");
        };
        if revoked != 0 || expires_at < now || cid != client_id {
            return Err("invalid_grant");
        }
        conn.execute("UPDATE oauth_tokens SET revoked = 1 WHERE token_hash = ?1", params![r_hash])
            .unwrap();
        Ok(self.mint_pair(&conn, &tenant_id, client_id, &role, &scope, now))
    }

    pub fn authenticate_bearer(&self, token: &str) -> Option<AuthContext> {
        let now = now_unix_secs();
        let t_hash = hash_secret(token);
        let conn = self.db.conn.lock().unwrap();
        let row: Option<(String, String, String, f64, i64)> = conn
            .query_row(
                "SELECT tenant_id, client_id, role, expires_at, revoked FROM oauth_tokens WHERE token_hash = ?1 AND token_type = 'access'",
                params![t_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .unwrap_or(None);

        let (tenant_id, client_id, role, expires_at, revoked) = row?;
        if revoked != 0 || expires_at < now {
            return None;
        }
        Some(AuthContext {
            id: format!("oauth:{client_id}"),
            tenant_id,
            agent_id: Some(client_id.clone()),
            role,
            name: client_id,
        })
    }

    fn mint_pair(
        &self,
        conn: &rusqlite::Connection,
        tenant_id: &str,
        client_id: &str,
        role: &str,
        scope: &str,
        now: f64,
    ) -> Value {
        let access = format!("ag_oa_{}", random_urlsafe(24));
        let refresh = format!("ag_or_{}", random_urlsafe(24));
        conn.execute(
            "INSERT INTO oauth_tokens (token_hash, token_type, tenant_id, client_id, role, scope, expires_at, revoked) VALUES (?1, 'access', ?2, ?3, ?4, ?5, ?6, 0)",
            params![hash_secret(&access), tenant_id, client_id, role, scope, now + self.access_ttl_s],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO oauth_tokens (token_hash, token_type, tenant_id, client_id, role, scope, expires_at, revoked) VALUES (?1, 'refresh', ?2, ?3, ?4, ?5, ?6, 0)",
            params![hash_secret(&refresh), tenant_id, client_id, role, scope, now + self.refresh_ttl_s],
        )
        .unwrap();
        serde_json::json!({
            "token_type": "Bearer",
            "access_token": access,
            "expires_in": self.access_ttl_s as i64,
            "refresh_token": refresh,
            "scope": scope,
        })
    }
}
