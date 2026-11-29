pub mod deps;
pub mod routes;
pub mod schemas;

use axum::{routing::get, Json, Router};
use serde_json::{json, Value};
use std::sync::Arc;

use crate::approvals::{ApprovalService, ReqwestWebhookSender, WebhookSender};
use crate::config::Settings;
use crate::gateway::mcp_proxy::{McpGateway, ReqwestRpcClient, UpstreamRpcClient};
use crate::gateway::oauth::OAuthService;
use crate::services::{admin_service::AdminService, scan_service::ScanService};
use crate::storage::db::Database;

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Database>,
    pub approvals: Arc<ApprovalService>,
    pub gateway: Arc<McpGateway>,
    pub oauth: Arc<OAuthService>,
    pub scan_service: Arc<ScanService>,
    pub admin_service: Arc<AdminService>,
}

pub fn create_app(
    settings: Settings,
    rpc_client: Option<Arc<dyn UpstreamRpcClient>>,
    webhook_sender: Option<Arc<dyn WebhookSender>>,
) -> Router {
    let db = Arc::new(Database::open(&settings.db_path).expect("open sqlite db"));
    db.ensure_default_tenant_and_key(&settings.bootstrap_admin_key, "default");
    db.migrate_legacy_credentials(&settings.master_key);

    let wh_sender = webhook_sender.unwrap_or_else(|| Arc::new(ReqwestWebhookSender::default()));
    let rpc = rpc_client.unwrap_or_else(|| Arc::new(ReqwestRpcClient::default()));

    let approvals = Arc::new(ApprovalService::new(
        Arc::clone(&db),
        settings.token_secret,
        wh_sender,
    ));
    let gateway = Arc::new(McpGateway::new(
        Arc::clone(&db),
        Arc::clone(&approvals),
        settings.master_key,
        rpc,
    ));
    let oauth = Arc::new(OAuthService::new(Arc::clone(&db)));
    let scan_service = Arc::new(ScanService::new(
        Arc::clone(&db),
        Arc::clone(&gateway),
        settings.scan_rate_limit_per_min,
    ));
    let admin_service = Arc::new(AdminService::new(
        Arc::clone(&db),
        Arc::clone(&approvals),
        Arc::clone(&oauth),
    ));

    let state = AppState {
        db,
        approvals,
        gateway,
        oauth,
        scan_service,
        admin_service,
    };

    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/openapi.json", get(openapi_spec))
        .merge(routes::scans::router())
        .merge(routes::mcp::router())
        .merge(routes::approvals::router())
        .merge(routes::admin::router())
        .with_state(state)
}

async fn healthz() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

async fn readyz() -> Json<Value> {
    Json(json!({ "status": "ready" }))
}

async fn openapi_spec() -> Json<Value> {
    Json(json!({
        "openapi": "3.1.0",
        "info": { "title": "AgentGate", "version": "0.2.0" },
        "paths": {
            "/v1/scan/input": { "post": {} },
            "/v1/scan/output": { "post": {} },
            "/v1/scan/tool-call": { "post": {} },
            "/mcp/{agent_id}": { "post": {} },
            "/v1/upstreams": { "get": {}, "post": {} },
            "/v1/approvals": { "get": {} },
            "/v1/audit": { "get": {} },
            "/v1/usage": { "get": {} },
            "/v1/webhooks": { "post": {} },
            "/oauth/authorize": { "post": {} },
            "/oauth/token": { "post": {} }
        }
    }))
}
