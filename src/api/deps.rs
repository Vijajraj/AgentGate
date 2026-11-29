use axum::{
    extract::FromRequestParts,
    http::{header, request::Parts, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;
use serde_json::{json, Value};

use crate::api::AppState;
use crate::domain::types::Validate;
use crate::security::hash_secret;
use crate::services::error::DomainError;
use crate::storage::db::{AuthContext, IdempotencyLookup};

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
}

impl From<DomainError> for ApiError {
    fn from(err: DomainError) -> Self {
        match err {
            DomainError::Unauthorized(m) => Self::new(StatusCode::UNAUTHORIZED, "unauthorized", m),
            DomainError::Forbidden(m) => Self::new(StatusCode::FORBIDDEN, "forbidden", m),
            DomainError::InvalidRequest(m) => Self::new(StatusCode::BAD_REQUEST, "invalid_request", m),
            DomainError::NotFound(m) => Self::new(StatusCode::NOT_FOUND, "invalid_request", m),
            DomainError::Conflict(m) => Self::new(StatusCode::CONFLICT, "invalid_request", m),
            DomainError::RateLimited(ra) => Self {
                status: StatusCode::TOO_MANY_REQUESTS,
                code: "rate_limited",
                message: "Scan rate limit exceeded".into(),
                retry_after: Some(ra),
            },
            DomainError::Internal(m) => Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", m),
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
        if self.status == StatusCode::UNAUTHORIZED {
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"AgentGate\""),
            );
        }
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

pub fn validate_input<T: Validate>(item: &T) -> Result<(), ApiError> {
    item.validate()
        .map_err(|m| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", m))
}

pub fn get_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

pub fn request_payload_hash<T: Serialize>(body: &T) -> String {
    let raw = serde_json::to_string(body).unwrap_or_default();
    hash_secret(&raw)
}

pub fn check_idempotency(
    state: &AppState,
    tenant_id: &str,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    req_hash: &str,
) -> Result<Option<(StatusCode, Json<Value>)>, ApiError> {
    let Some(idem_key) = get_header(headers, "idempotency-key") else {
        return Ok(None);
    };
    match state.db.get_idempotency(tenant_id, idem_key, method, path, req_hash) {
        IdempotencyLookup::Miss => Ok(None),
        IdempotencyLookup::Conflict => Err(ApiError::new(
            StatusCode::CONFLICT,
            "invalid_request",
            "Idempotency-Key reused with a different request payload",
        )),
        IdempotencyLookup::Hit(code, body) => {
            let status = StatusCode::from_u16(code).unwrap_or(StatusCode::OK);
            Ok(Some((status, Json(body))))
        }
    }
}

pub fn save_idempotency(
    state: &AppState,
    tenant_id: &str,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    req_hash: &str,
    status: StatusCode,
    body: &Value,
) {
    if let Some(idem_key) = get_header(headers, "idempotency-key") {
        state
            .db
            .save_idempotency(tenant_id, idem_key, method, path, req_hash, status.as_u16(), body);
    }
}
