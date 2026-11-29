use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{delete, get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::{
    deps::{require_role, ApiError, AuthUser},
    schemas::{
        CreateKeyRequest, CreateTenantRequest, CreateWebhookRequest, OAuthAuthorizeRequest, OAuthTokenRequest,
    },
    AppState,
};
use crate::policies::schema::PolicyDocument;
use crate::security::{generate_api_key, hash_secret};

#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    pub agent_id: Option<String>,
    pub tool_name: Option<String>,
    pub verdict: Option<String>,
    #[serde(default = "default_audit_limit")]
    pub limit: usize,
    #[serde(default)]
    pub offset: usize,
}

fn default_audit_limit() -> usize {
    100
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/oauth/authorize", post(oauth_authorize))
        .route("/oauth/token", post(oauth_token))
        .route("/v1/tenants", post(create_tenant))
        .route("/v1/keys", post(create_key))
        .route("/v1/keys/{key_id}", delete(delete_key))
        .route("/v1/policies/{name}", get(get_policy_endpoint).put(put_policy_endpoint))
        .route("/v1/audit", get(get_audit))
        .route("/v1/usage", get(get_usage))
        .route("/v1/webhooks", post(create_webhook))
        .route("/v1/webhooks/dlq", get(list_webhook_dlq))
        .route("/v1/webhooks/dlq/{delivery_id}/replay", post(replay_webhook_dlq))
}

async fn oauth_authorize(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    Json(body): Json<OAuthAuthorizeRequest>,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin", "operator"])?;
    let code = state.oauth.issue_authorization_code(
        &auth.tenant_id,
        &body.client_id,
        &body.code_challenge,
        &body.scope,
        &body.role,
    );
    Ok(Json(json!({ "code": code })))
}

async fn oauth_token(
    State(state): State<AppState>,
    Json(body): Json<OAuthTokenRequest>,
) -> Result<Json<Value>, ApiError> {
    let res = if body.grant_type == "authorization_code" {
        let code = body
            .code
            .as_deref()
            .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", "missing_code"))?;
        let verifier = body
            .code_verifier
            .as_deref()
            .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", "missing_verifier"))?;
        state
            .oauth
            .exchange_code(code, &body.client_id, verifier)
            .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", e))?
    } else if body.grant_type == "refresh_token" {
        let rt = body
            .refresh_token
            .as_deref()
            .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", "missing_refresh_token"))?;
        state
            .oauth
            .refresh_access_token(rt, &body.client_id)
            .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", e))?
    } else {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", "unsupported_grant_type"));
    };
    Ok(Json(res))
}

async fn create_tenant(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    Json(body): Json<CreateTenantRequest>,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin"])?;
    let mut tenant = state.db.create_tenant(&body.name, &body.tier);
    let tid = tenant["id"].as_str().unwrap().to_string();
    let (raw, prefix, khash) = generate_api_key("ag_live_");
    state
        .db
        .create_api_key(&tid, "tenant-admin", &prefix, &khash, None, "admin");
    tenant["api_key"] = json!(raw);
    Ok(Json(tenant))
}

async fn create_key(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    Json(body): Json<CreateKeyRequest>,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin"])?;
    let (raw, prefix, khash) = generate_api_key("ag_live_");
    let mut rec = state.db.create_api_key(
        &auth.tenant_id,
        &body.name,
        &prefix,
        &khash,
        body.agent_id.as_deref(),
        &body.role,
    );
    rec["api_key"] = json!(raw);
    Ok(Json(rec))
}

async fn delete_key(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    Path(key_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin"])?;
    if !state.db.revoke_api_key(&auth.tenant_id, &key_id) {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "invalid_request", "Key not found"));
    }
    Ok(Json(json!({ "revoked": true })))
}

async fn get_policy_endpoint(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin", "operator", "readonly"])?;
    if let Some(pol) = state.db.get_policy(&auth.tenant_id, &name) {
        return Ok(Json(pol));
    }
    let def = PolicyDocument {
        name: name.clone(),
        ..Default::default()
    };
    Ok(Json(json!({ "name": name, "document": def })))
}

async fn put_policy_endpoint(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    Path(name): Path<String>,
    Json(mut doc): Json<PolicyDocument>,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin"])?;
    doc.name = name.clone();
    let val = serde_json::to_value(doc).unwrap();
    Ok(Json(state.db.upsert_policy(&auth.tenant_id, &name, &val)))
}

async fn get_audit(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin", "operator", "readonly"])?;
    let limit = q.limit.clamp(1, 500);
    let (items, total) = state.db.query_audit_paginated(
        &auth.tenant_id,
        q.agent_id.as_deref(),
        q.tool_name.as_deref(),
        q.verdict.as_deref(),
        limit,
        q.offset,
    );
    let next_offset = if q.offset + limit < total {
        Some(q.offset + limit)
    } else {
        None
    };
    Ok(Json(json!({
        "tool_calls": items,
        "total": total,
        "limit": limit,
        "offset": q.offset,
        "next_offset": next_offset,
    })))
}

async fn get_usage(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin", "operator", "readonly"])?;
    let usage = state.db.get_usage(&auth.tenant_id);
    Ok(Json(json!({ "usage": usage })))
}

async fn create_webhook(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    Json(body): Json<CreateWebhookRequest>,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin"])?;
    Ok(Json(state.db.create_webhook(
        &auth.tenant_id,
        &body.url,
        &body.events,
        &hash_secret(&body.url),
    )))
}

async fn list_webhook_dlq(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin", "operator"])?;
    let deliveries = state.db.list_webhook_dlq(&auth.tenant_id);
    Ok(Json(json!({ "deliveries": deliveries })))
}

async fn replay_webhook_dlq(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    Path(delivery_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin", "operator"])?;
    let res = state
        .approvals
        .replay_dlq(&auth.tenant_id, &delivery_id)
        .await
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "invalid_request", "Delivery not found"))?;
    Ok(Json(res))
}
