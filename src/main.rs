use agentgate::api::create_app;
use agentgate::approvals::{ApprovalService, ReqwestWebhookSender};
use agentgate::config::Settings;
use agentgate::gateway::mcp_proxy::{McpGateway, ReqwestRpcClient};
use agentgate::gateway::stdio::serve_stdio;
use agentgate::policies::engine::merge_policies;
use agentgate::policies::schema::PolicyDocument;
use agentgate::storage::db::Database;
use std::sync::Arc;

fn flag_val<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].as_str())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.iter().any(|a| a == "--healthcheck") {
        let port = std::env::var("AGENTGATE_PORT")
            .ok()
            .or_else(|| {
                std::env::var("AGENTGATE_LISTEN")
                    .ok()
                    .and_then(|l| l.rsplit(':').next().map(str::to_string))
            })
            .unwrap_or_else(|| "8000".into());
        let url = format!("http://127.0.0.1:{port}/healthz");
        let ok = reqwest::get(&url)
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false);
        std::process::exit(if ok { 0 } else { 1 });
    }

    let settings = Settings::from_env();

    if args.iter().any(|a| a == "--stdio") {
        let tenant_id = flag_val(&args, "--tenant-id").unwrap_or("default");
        let agent_id = flag_val(&args, "--agent-id").unwrap_or("support-bot");
        let db = Arc::new(Database::open(&settings.db_path).expect("open sqlite db"));
        db.ensure_default_tenant_and_key(&settings.bootstrap_admin_key, tenant_id);
        db.migrate_legacy_credentials(&settings.master_key);
        let policy = db
            .get_policy(tenant_id, "default")
            .and_then(|rec| serde_json::from_value::<PolicyDocument>(rec["document"].clone()).ok())
            .map(|p| merge_policies(&[p]))
            .unwrap_or_default();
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
        serve_stdio(
            &gateway,
            tenant_id,
            agent_id,
            &policy,
            stdin.lock(),
            stdout.lock(),
        )
        .await
        .expect("stdio serve");
        return;
    }

    let addr = settings.listen_addr.clone();
    let app = create_app(settings, None, None);
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind");
    println!("AgentGate listening on http://{addr}");
    axum::serve(listener, app).await.expect("serve");
}
