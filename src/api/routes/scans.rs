use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
    Json, Router,
};
use serde_json::Value;

use crate::api::{
    deps::{check_idempotency, enforce_scan_rate, load_policy, require_role, save_idempotency, ApiError, AuthUser},
    schemas::{ScanTextRequest, ScanToolCallRequest},
    AppState,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/scan/input", post(scan_input))
        .route("/v1/scan/output", post(scan_output))
        .route("/v1/scan/tool-call", post(scan_tool_call))
}

fn run_text_scan(
    state: &AppState,
    tenant_id: &str,
    direction: &str,
    headers: &HeaderMap,
    path: &str,
    body: ScanTextRequest,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    enforce_scan_rate(state, tenant_id)?;
    if let Some(cached) = check_idempotency(state, tenant_id, headers, "POST", path) {
        return Ok(cached);
    }
    let policy = load_policy(state, tenant_id, &body.policy_name);
    let res = if direction == "input" {
        state.guard.scan_input(&body.text, &policy)
    } else {
        state.guard.scan_output(&body.text, &policy)
    };
    state
        .db
        .record_scan(&res.scan_id, tenant_id, direction, &res.verdict, &res.reasons, res.latency_ms);
    let val = serde_json::to_value(res).unwrap();
    save_idempotency(state, tenant_id, headers, "POST", path, StatusCode::OK, &val);
    Ok((StatusCode::OK, Json(val)))
}

async fn scan_input(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    headers: HeaderMap,
    Json(body): Json<ScanTextRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_role(&auth, &["admin", "operator", "agent"])?;
    run_text_scan(&state, &auth.tenant_id, "input", &headers, "/v1/scan/input", body)
}

async fn scan_output(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    headers: HeaderMap,
    Json(body): Json<ScanTextRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_role(&auth, &["admin", "operator", "agent"])?;
    run_text_scan(&state, &auth.tenant_id, "output", &headers, "/v1/scan/output", body)
}

async fn scan_tool_call(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    headers: HeaderMap,
    Json(body): Json<ScanToolCallRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_role(&auth, &["admin", "operator", "agent"])?;
    if let Some(cached) = check_idempotency(&state, &auth.tenant_id, &headers, "POST", "/v1/scan/tool-call") {
        return Ok(cached);
    }
    let policy = load_policy(&state, &auth.tenant_id, &body.policy_name);
    let res = state
        .gateway
        .evaluate_tool_call(
            &auth.tenant_id,
            &body.agent_id,
            &body.tool_name,
            &body.arguments,
            &policy,
            body.session_id.as_deref(),
            body.approval_id.as_deref(),
        )
        .await;
    save_idempotency(&state, &auth.tenant_id, &headers, "POST", "/v1/scan/tool-call", StatusCode::OK, &res);
    Ok((StatusCode::OK, Json(res)))
}
