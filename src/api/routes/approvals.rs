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
    let all = state.db.list_approvals(&auth.tenant_id, q.status.as_deref());
    let total = all.len();
    let limit = q.limit.clamp(1, 200);
    let page: Vec<_> = all.into_iter().skip(q.offset).take(limit).collect();
    let next_offset = if q.offset + limit < total {
        Some(q.offset + limit)
    } else {
        None
    };
    Ok(Json(json!({
        "approvals": page,
        "total": total,
        "limit": limit,
        "offset": q.offset,
        "next_offset": next_offset,
    })))
}

async fn decide_approval(
    State(state): State<AppState>,
    AuthUser(auth): AuthUser,
    Path(approval_id): Path<String>,
    Json(body): Json<ApprovalDecisionRequest>,
) -> Result<Json<Value>, ApiError> {
    require_role(&auth, &["admin", "operator"])?;
    if body.decision != "approve" && body.decision != "deny" {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Decision must be approve or deny",
        ));
    }
    let rec = state
        .approvals
        .decide_by_id(&auth.tenant_id, &approval_id, &body.decision, &body.decided_by, &body.note)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "invalid_request", "Approval not found"))?;
    if rec.already_decided {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "invalid_request",
            format!("Approval already {}", rec.status),
        ));
    }
    Ok(Json(serde_json::to_value(rec).unwrap()))
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

async fn approval_page(
    State(state): State<AppState>,
    Path(signed_token): Path<String>,
) -> (StatusCode, Html<String>) {
    let Some(aid) = state.approvals.resolve_token(&signed_token) else {
        return (StatusCode::BAD_REQUEST, Html("<h1>Invalid or expired approval link</h1>".into()));
    };
    let safe_token = html_escape(&signed_token);
    let safe_aid = html_escape(&aid);
    let html = format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
        <style>
          :root {{ color-scheme: light dark; --bg:#ffffff; --fg:#111827; --card:#f9fafb; --border:#e5e7eb; }}
          @media (prefers-color-scheme: dark) {{ :root {{ --bg:#0f172a; --fg:#f8fafc; --card:#1e293b; --border:#334155; }} }}
          body {{ font-family:system-ui,sans-serif; background:var(--bg); color:var(--fg); max-width:480px; margin:32px auto; padding:16px; }}
          .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:20px; }}
          button {{ padding:10px 20px; border:0; border-radius:8px; color:#fff; cursor:pointer; font-weight:600; }}
          .approve {{ background:#16a34a; }} .deny {{ background:#dc2626; margin-left:8px; }}
        </style></head>
        <body><div class="card">
        <h2>AgentGate Approval Request</h2>
        <p>Approval ID: <code>{safe_aid}</code></p>
        <form method="post" action="/a/{safe_token}">
          <button class="approve" name="decision" value="approve">Approve</button>
          <button class="deny" name="decision" value="deny">Deny</button>
        </form></div></body></html>"#
    );
    (StatusCode::OK, Html(html))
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
    let decision = if ctype.contains("application/json") {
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
    if decision != "approve" && decision != "deny" {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Decision must be approve or deny",
        ));
    }
    let rec = state
        .approvals
        .decide_by_token(&signed_token, &decision, "one_tap_link", "")
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", "Invalid or expired approval token"))?;
    if rec.already_decided {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "invalid_request",
            format!("Approval already {}", rec.status),
        ));
    }
    Ok(Json(json!({ "id": rec.id, "status": rec.status })))
}
