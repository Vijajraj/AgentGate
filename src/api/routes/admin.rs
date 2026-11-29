use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{delete, get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::{
    deps::{
        check_idempotency, request_payload_hash, require_role, save_idempotency, validate_input,
        ApiError, AuthUser,
    },
    schemas::{
        CreateKeyRequest, CreateTenantRequest, CreateWebhookRequest, OAuthAuthorizeRequest,
        OAuthTokenRequest,
    },
    AppState,
};
use crate::domain::types::PaginationParams;
use crate::policies::schema::PolicyDocument;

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
    let code = state.admin_service.oauth_authorize(
        &auth.tenant_id,
        &auth.role,
        &body.client_id,
        &body.code_challenge,
        &body.scope,
        body.role,
    )?;
    Ok(Json(json!({ "code": code })))
}

async fn oauth_token(
    State(state): State<AppState>,
    Json(body): Json<OAuthTokenRequest>,
) -> Result<Json<Value>, ApiError> {
    let res = state.admin_service.oauth_token(
        body.grant_type,
        &body.client_id,
        body.code.as_deref(),
        body.code_verifier.as_deref(),
        body.refresh_token.as_deref(),
    )?;
    Ok(Json(res))
}

async fn create_tenant(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    headers: HeaderMap,
    Json(body): Json<CreateTenantRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_role(&auth, &["admin"])?;
    validate_input(&body)?;
    let req_hash = request_payload_hash(&body);
    if let Some(cached) = check_idempotency(&state, &auth.tenant_id, &headers, "POST", "/v1/tenants", &req_hash)? {
        return Ok(cached);
    }
    let val = state.admin_service.create_tenant(&body.name, body.tier);
    save_idempotency(&state, &auth.tenant_id, &headers, "POST", "/v1/tenants", &req_hash, StatusCode::OK, &val);
    Ok((StatusCode::OK, Json(val)))
}

async fn create_key(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    headers: HeaderMap,
    Json(body): Json<CreateKeyRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_role(&auth, &["admin"])?;
    validate_input(&body)?;
    let req_hash = request_payload_hash(&body);
    if let Some(cached) = check_idempotency(&state, &auth.tenant_id, &headers, "POST", "/v1/keys", &req_hash)? {
        return Ok(cached);
    }
    let val = state
        .admin_service
        .create_key(&auth.tenant_id, &body.name, body.agent_id.as_deref(), body.role);
    save_idempotency(&state, &auth.tenant_id, &headers, "POST", "/v1/keys", &req_hash, StatusCode::OK, &val);
    Ok((StatusCode::OK, Json(val)))
}

async fn delete_key(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    Path(key_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin"])?;
    state.admin_service.revoke_key(&auth.tenant_id, &key_id)?;
    Ok(Json(json!({ "revoked": true })))
}

async fn get_policy_endpoint(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin", "operator", "readonly", "agent"])?;
    Ok(Json(state.admin_service.get_policy(&auth.tenant_id, &name)))
}

async fn put_policy_endpoint(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    Path(name): Path<String>,
    Json(doc): Json<PolicyDocument>,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin"])?;
    Ok(Json(state.admin_service.put_policy(&auth.tenant_id, &name, doc)))
}

async fn get_audit(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin", "operator", "readonly"])?;
    let page = state.admin_service.query_audit(
        &auth.tenant_id,
        q.agent_id.as_deref(),
        q.tool_name.as_deref(),
        q.verdict.as_deref(),
        PaginationParams::new(q.limit, q.offset, 500),
    );
    Ok(Json(json!({
        "tool_calls": page.items,
        "total": page.total,
        "limit": page.limit,
        "offset": page.offset,
        "next_offset": page.next_offset,
    })))
}

async fn get_usage(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin", "operator", "readonly"])?;
    Ok(Json(json!({ "usage": state.db.get_usage(&auth.tenant_id) })))
}

async fn create_webhook(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    headers: HeaderMap,
    Json(body): Json<CreateWebhookRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_role(&auth, &["admin"])?;
    validate_input(&body)?;
    let req_hash = request_payload_hash(&body);
    if let Some(cached) = check_idempotency(&state, &auth.tenant_id, &headers, "POST", "/v1/webhooks", &req_hash)? {
        return Ok(cached);
    }
    let val = state
        .admin_service
        .create_webhook(&auth.tenant_id, &body.url, &body.events);
    save_idempotency(&state, &auth.tenant_id, &headers, "POST", "/v1/webhooks", &req_hash, StatusCode::OK, &val);
    Ok((StatusCode::OK, Json(val)))
}

async fn list_webhook_dlq(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin", "operator"])?;
    Ok(Json(json!({ "deliveries": state.db.list_webhook_dlq(&auth.tenant_id) })))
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
