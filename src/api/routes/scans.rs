use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
    Json, Router,
};
use serde_json::Value;

use crate::api::{
    deps::{check_idempotency, request_payload_hash, require_role, save_idempotency, ApiError, AuthUser},
    schemas::{ScanTextRequest, ScanToolCallRequest},
    AppState,
};
use crate::domain::types::ScanDirection;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/scan/input", post(scan_input))
        .route("/v1/scan/output", post(scan_output))
        .route("/v1/scan/tool-call", post(scan_tool_call))
}

fn handle_text_scan(
    state: &AppState,
    tenant_id: &str,
    direction: ScanDirection,
    headers: &HeaderMap,
    path: &str,
    body: ScanTextRequest,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let req_hash = request_payload_hash(&body);
    if let Some(cached) = check_idempotency(state, tenant_id, headers, "POST", path, &req_hash)? {
        return Ok(cached);
    }
    let val = state
        .scan_service
        .scan_text(tenant_id, direction, &body.text, &body.policy_name)?;
    save_idempotency(state, tenant_id, headers, "POST", path, &req_hash, StatusCode::OK, &val);
    Ok((StatusCode::OK, Json(val)))
}

async fn scan_input(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    headers: HeaderMap,
    Json(body): Json<ScanTextRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_role(&auth, &["admin", "operator", "agent"])?;
    handle_text_scan(&state, &auth.tenant_id, ScanDirection::Input, &headers, "/v1/scan/input", body)
}

async fn scan_output(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    headers: HeaderMap,
    Json(body): Json<ScanTextRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_role(&auth, &["admin", "operator", "agent"])?;
    handle_text_scan(&state, &auth.tenant_id, ScanDirection::Output, &headers, "/v1/scan/output", body)
}

async fn scan_tool_call(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    headers: HeaderMap,
    Json(body): Json<ScanToolCallRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_role(&auth, &["admin", "operator", "agent"])?;
    let req_hash = request_payload_hash(&body);
    if let Some(cached) = check_idempotency(&state, &auth.tenant_id, &headers, "POST", "/v1/scan/tool-call", &req_hash)? {
        return Ok(cached);
    }
    let res = state
        .scan_service
        .scan_tool_call(
            &auth.tenant_id,
            &body.agent_id,
            &body.tool_name,
            &body.arguments,
            &body.policy_name,
            body.session_id.as_deref(),
            body.approval_id.as_deref(),
        )
        .await;
    save_idempotency(&state, &auth.tenant_id, &headers, "POST", "/v1/scan/tool-call", &req_hash, StatusCode::OK, &res);
    Ok((StatusCode::OK, Json(res)))
}
