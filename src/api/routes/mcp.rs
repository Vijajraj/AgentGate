use axum::{
    extract::{Path, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, post},
    Json, Router,
};
use serde_json::{json, Value};

use crate::api::{
    deps::{
        check_idempotency, get_header, request_payload_hash, require_role, save_idempotency,
        validate_input, ApiError, AuthUser,
    },
    schemas::UpstreamCreateRequest,
    AppState,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/mcp/{agent_id}", post(mcp_proxy).delete(mcp_delete_session))
        .route("/v1/upstreams", post(create_upstream).get(list_upstreams))
        .route("/v1/upstreams/{upstream_id}/refresh", post(refresh_upstream))
        .route("/v1/upstreams/{upstream_id}/tools/{tool_name}/approve", post(approve_tool))
        .route("/v1/upstreams/{upstream_id}", delete(delete_upstream))
}

async fn mcp_delete_session() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn mcp_proxy(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    Path(agent_id): Path<String>,
    headers: HeaderMap,
    Json(rpc_payload): Json<Value>,
) -> Result<Response, ApiError> {
    require_role(&auth, &["admin", "operator", "agent"])?;
    let path = format!("/mcp/{agent_id}");
    let req_hash = request_payload_hash(&rpc_payload);
    if let Some((st, body)) = check_idempotency(&state, &auth.tenant_id, &headers, "POST", &path, &req_hash)? {
        return Ok((st, body).into_response());
    }

    let policy_name = get_header(&headers, "x-policy-name").unwrap_or("default");
    let mcp_session_id = get_header(&headers, "mcp-session-id");
    let session_id = get_header(&headers, "x-session-id").or(mcp_session_id);
    let approval_id = get_header(&headers, "x-approval-id");
    let policy = state.scan_service.load_policy(&auth.tenant_id, policy_name);

    let Some(res) = state
        .gateway
        .handle_mcp_request(&auth.tenant_id, &agent_id, &rpc_payload, &policy, session_id, approval_id)
        .await
    else {
        return Ok((StatusCode::ACCEPTED, Json(json!({ "accepted": true }))).into_response());
    };

    save_idempotency(&state, &auth.tenant_id, &headers, "POST", &path, &req_hash, StatusCode::OK, &res);
    let mut resp = (StatusCode::OK, Json(res)).into_response();
    let is_init = rpc_payload.get("method").and_then(|v| v.as_str()) == Some("initialize");
    let assigned_sid;
    let out_sid = if let Some(sid) = mcp_session_id {
        Some(sid)
    } else if is_init {
        assigned_sid = format!("mcp_{}", uuid::Uuid::new_v4().simple());
        Some(assigned_sid.as_str())
    } else {
        None
    };
    if let Some(sid) = out_sid {
        if let Ok(hv) = HeaderValue::from_str(sid) {
            resp.headers_mut().insert(HeaderName::from_static("mcp-session-id"), hv);
        }
    }
    Ok(resp)
}

async fn create_upstream(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    headers: HeaderMap,
    Json(body): Json<UpstreamCreateRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_role(&auth, &["admin"])?;
    validate_input(&body)?;
    let req_hash = request_payload_hash(&body);
    if let Some(cached) = check_idempotency(&state, &auth.tenant_id, &headers, "POST", "/v1/upstreams", &req_hash)? {
        return Ok(cached);
    }
    let rec = state
        .gateway
        .register_upstream(&auth.tenant_id, &body.name, &body.url, body.auth_header.as_deref());
    let val = json!(rec);
    save_idempotency(&state, &auth.tenant_id, &headers, "POST", "/v1/upstreams", &req_hash, StatusCode::OK, &val);
    Ok((StatusCode::OK, Json(val)))
}

async fn list_upstreams(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin", "operator", "readonly"])?;
    let list = state.db.list_upstreams(&auth.tenant_id);
    Ok(Json(json!({ "upstreams": list })))
}

async fn refresh_upstream(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    Path(upstream_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin", "operator"])?;
    let res = state
        .gateway
        .refresh_upstream(&auth.tenant_id, &upstream_id)
        .await
        .map_err(|e| ApiError::new(StatusCode::NOT_FOUND, "invalid_request", e))?;
    Ok(Json(res))
}

async fn approve_tool(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    Path((upstream_id, tool_name)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin"])?;
    if !state.db.approve_quarantined_tool(&auth.tenant_id, &upstream_id, &tool_name) {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "invalid_request", "Tool not found"));
    }
    Ok(Json(json!({ "status": "approved", "tool_name": tool_name })))
}

async fn delete_upstream(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    Path(upstream_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin"])?;
    if !state.db.delete_upstream(&auth.tenant_id, &upstream_id) {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "invalid_request", "Upstream not found"));
    }
    Ok(Json(json!({ "deleted": true })))
}
