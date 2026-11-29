use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::Html,
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::{
    deps::{require_role, ApiError, AuthUser},
    schemas::ApprovalDecisionRequest,
    AppState,
};
use crate::domain::types::{ApprovalDecision, PaginationParams};

#[derive(Debug, Deserialize)]
pub struct ListApprovalsQuery {
    pub status: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: usize,
    #[serde(default)]
    pub offset: usize,
}

fn default_limit() -> usize {
    50
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/approvals", get(list_approvals))
        .route("/v1/approvals/{approval_id}/decision", post(decide_approval))
        .route("/a/{signed_token}", get(approval_page).post(approval_submit))
}

async fn list_approvals(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    Query(q): Query<ListApprovalsQuery>,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin", "operator", "readonly"])?;
    let page = state.admin_service.list_approvals(
        &auth.tenant_id,
        q.status.as_deref(),
        PaginationParams::new(q.limit, q.offset, 200),
    );
    Ok(Json(json!({
        "approvals": page.items,
        "total": page.total,
        "limit": page.limit,
        "offset": page.offset,
        "next_offset": page.next_offset,
    })))
}

async fn decide_approval(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    Path(approval_id): Path<String>,
    Json(body): Json<ApprovalDecisionRequest>,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin", "operator"])?;
    let rec = state.admin_service.decide_approval(
        &auth.tenant_id,
        &approval_id,
        body.decision,
        &body.decided_by,
        &body.note,
    )?;
    Ok(Json(serde_json::to_value(rec).unwrap()))
}

async fn approval_page(
    State(state): State<AppState>,
    Path(signed_token): Path<String>,
) -> (StatusCode, Html<String>) {
    match state.admin_service.render_approval_html(&signed_token) {
        Ok(html) => (StatusCode::OK, Html(html)),
        Err(err_html) => (StatusCode::BAD_REQUEST, Html(err_html)),
    }
}

async fn approval_submit(
    State(state): State<AppState>,
    Path(signed_token): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let ctype = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let raw_decision = if ctype.contains("application/json") {
        let v: Value = serde_json::from_slice(&body)
            .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", "Invalid JSON"))?;
        v.get("decision").and_then(|d| d.as_str()).unwrap_or("deny").to_string()
    } else {
        let s = String::from_utf8_lossy(&body);
        s.split('&')
            .filter_map(|kv| kv.split_once('='))
            .find(|(k, _)| *k == "decision")
            .map(|(_, v)| v.to_string())
            .unwrap_or_else(|| "deny".into())
    };
    let decision = ApprovalDecision::parse_str(&raw_decision)
        .map_err(|m| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", m))?;
    let rec = state.admin_service.submit_approval_token(&signed_token, decision)?;
    Ok(Json(json!({ "id": rec.id, "status": rec.status })))
}
