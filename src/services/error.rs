#[derive(Debug)]
pub enum DomainError {
    Unauthorized(String),
    Forbidden(String),
    InvalidRequest(String),
    NotFound(String),
    Conflict(String),
    RateLimited(u64),
    Internal(String),
}
