use agentgate::api::create_app;
use agentgate::approvals::{ApprovalService, ReqwestWebhookSender};
use agentgate::config::Settings;
use agentgate::gateway::mcp_proxy::{McpGateway, ReqwestRpcClient};
use agentgate::gateway::stdio::serve_stdio;
use agentgate::policies::schema::PolicyDocument;
use agentgate::storage::db::Database;
use std::sync::Arc;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let settings = Settings::from_env();

    if args.iter().any(|a| a == "--stdio") {
        let db = Arc::new(Database::open(&settings.db_path).expect("open sqlite db"));
        db.ensure_default_tenant_and_key(&settings.bootstrap_admin_key, "default");
        let approvals = Arc::new(ApprovalService::new(
            Arc::clone(&db),
            settings.token_secret,
            Arc::new(ReqwestWebhookSender::default()),
        ));
        let gateway = McpGateway::new(
            Arc::clone(&db),
            approvals,
            settings.master_key,
            Arc::new(ReqwestRpcClient::default()),
        );
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        serve_stdio(&gateway, "default", "support-bot", &PolicyDocument::default(), stdin.lock(), stdout.lock())
            .await
            .expect("stdio serve");
        return;
    }

    let app = create_app(settings, None, None);
    let addr = std::env::var("AGENTGATE_LISTEN").unwrap_or_else(|_| "0.0.0.0:8000".into());
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind");
    println!("AgentGate listening on http://{addr}");
    axum::serve(listener, app).await.expect("serve");
}
