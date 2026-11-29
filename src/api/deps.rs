use axum::{
    extract::FromRequestParts,
    http::{header, request::Parts, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};

use crate::api::AppState;
use crate::policies::engine::merge_policies;
use crate::policies::schema::PolicyDocument;
use crate::storage::db::AuthContext;

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub retry_after: Option<u64>,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    pub fn rate_limited(retry_after: u64) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "rate_limited",
            message: "Scan rate limit exceeded".into(),
            retry_after: Some(retry_after),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut err = json!({ "code": self.code, "message": self.message });
        if let Some(ra) = self.retry_after {
            err["retry_after"] = json!(ra);
        }
        let mut resp = (self.status, Json(json!({ "error": err }))).into_response();
        if let Some(ra) = self.retry_after {
            if let Ok(hv) = HeaderValue::from_str(&ra.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, hv);
            }
        }
        resp
    }
}

pub struct AuthUser(pub AuthContext);

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let auth_hdr = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", "Missing Bearer API key"))?;

        let raw_key = auth_hdr
            .strip_prefix("Bearer ")
            .or_else(|| auth_hdr.strip_prefix("bearer "))
            .map(str::trim)
            .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", "Missing Bearer API key"))?;

        if let Some(ctx) = state.db.authenticate_key(raw_key) {
            return Ok(AuthUser(ctx));
        }
        if let Some(ctx) = state.oauth.authenticate_bearer(raw_key) {
            return Ok(AuthUser(ctx));
        }
        Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Invalid or expired credentials",
        ))
    }
}

pub fn require_role(ctx: &AuthContext, allowed: &[&str]) -> Result<(), ApiError> {
    if !allowed.contains(&ctx.role.as_str()) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            format!("Role '{}' cannot perform this action", ctx.role),
        ));
    }
    Ok(())
}

pub fn load_policy(state: &AppState, tenant_id: &str, policy_name: &str) -> PolicyDocument {
    let Some(rec) = state.db.get_policy(tenant_id, policy_name) else {
        return PolicyDocument {
            name: policy_name.to_string(),
            ..Default::default()
        };
    };
    let parsed: PolicyDocument = serde_json::from_value(rec["document"].clone()).unwrap_or_default();
    merge_policies(&[parsed])
}

pub fn get_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

pub fn check_idempotency(
    state: &AppState,
    tenant_id: &str,
    headers: &HeaderMap,
    method: &str,
    path: &str,
) -> Option<(StatusCode, Json<Value>)> {
    let idem_key = get_header(headers, "idempotency-key")?;
    let (code, body) = state.db.get_idempotency(tenant_id, idem_key, method, path)?;
    let status = StatusCode::from_u16(code).unwrap_or(StatusCode::OK);
    Some((status, Json(body)))
}

pub fn save_idempotency(
    state: &AppState,
    tenant_id: &str,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    status: StatusCode,
    body: &Value,
) {
    if let Some(idem_key) = get_header(headers, "idempotency-key") {
        state
            .db
            .save_idempotency(tenant_id, idem_key, method, path, status.as_u16(), body);
    }
}

pub fn enforce_scan_rate(state: &AppState, tenant_id: &str) -> Result<(), ApiError> {
    state
        .scan_limiter
        .check_and_record(tenant_id, "__scan__", state.scan_rate_limit_per_min, 100_000, None)
        .map_err(|_| ApiError::rate_limited(60))
}
