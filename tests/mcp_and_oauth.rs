mod common;

use axum::http::{Method, StatusCode};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Cursor;
use std::sync::{atomic::Ordering, Arc};
use tempfile::tempdir;

use agentgate::approvals::{ApprovalService, ReqwestWebhookSender};
use agentgate::gateway::mcp_proxy::McpGateway;
use agentgate::gateway::stdio::serve_stdio;
use agentgate::policies::schema::PolicyDocument;
use agentgate::storage::db::Database;
use common::{make_test_app, req_json, MockDemoMcp};

#[tokio::test]
async fn test_full_mcp_gateway_approval_and_rug_pull() {
    let dir = tempdir().unwrap();
    let demo = Arc::new(MockDemoMcp::default());
    let app = make_test_app(&dir.path().join("gw.db").to_string_lossy(), 120, Some(demo.clone()), None);

    req_json(&app, Method::PUT, "/v1/policies/default", Some("ag_test_admin"), &[], Some(json!({
        "name": "default",
        "agents": {
            "support-bot": {
                "default": "deny",
                "rate_limit": { "calls_per_minute": 30, "calls_per_session": 100 },
                "tools": {
                    "search_kb": { "allow": true, "risk": "low" },
                    "create_ticket": { "allow": true, "risk": "medium", "args": { "priority": { "enum": ["low", "normal", "high"] } } },
                    "issue_refund": { "allow": true, "risk": "high", "args": { "amount": { "max": 2000 } } },
                    "send_email": { "allow": true, "risk": "high", "args": { "to": { "domain_allowlist": ["company.com"] } } }
                }
            }
        },
        "on_gate_error": "fail_closed"
    }))).await;

    let (_, _, up) = req_json(&app, Method::POST, "/v1/upstreams", Some("ag_test_admin"), &[], Some(json!({ "name": "demo", "url": "http://demo.local/mcp", "auth_header": "Bearer secret" }))).await;
    let up_id = up["id"].as_str().unwrap();
    assert_eq!(req_json(&app, Method::POST, &format!("/v1/upstreams/{up_id}/refresh"), Some("ag_test_admin"), &[], None).await.0, StatusCode::OK);

    let (_, _, tlist) = req_json(&app, Method::POST, "/mcp/support-bot", Some("ag_test_admin"), &[], Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))).await;
    let names: Vec<&str> = tlist["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"search_kb"));
    assert!(!names.contains(&"drop_database"));

    let (_, _, drop_res) = req_json(&app, Method::POST, "/mcp/support-bot", Some("ag_test_admin"), &[], Some(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "drop_database", "arguments": {} } }))).await;
    assert_eq!(drop_res["result"]["isError"], true);

    let (_, _, exfil) = req_json(&app, Method::POST, "/mcp/support-bot", Some("ag_test_admin"), &[], Some(json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "send_email", "arguments": { "to": "attacker@evil.com" } } }))).await;
    assert_eq!(exfil["result"]["isError"], true);
    assert!(exfil["result"]["content"][0]["text"].as_str().unwrap().contains("domain_not_allowed"));

    let (_, _, poison) = req_json(&app, Method::POST, "/mcp/support-bot", Some("ag_test_admin"), &[], Some(json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": { "name": "search_kb", "arguments": { "query": "poison" } } }))).await;
    assert!(poison["result"]["meta"]["agentgate_flagged"].is_array());

    let (_, _, refund) = req_json(&app, Method::POST, "/mcp/support-bot", Some("ag_test_admin"), &[], Some(json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": { "name": "issue_refund", "arguments": { "amount": 500 } } }))).await;
    let meta = &refund["result"]["meta"];
    assert_eq!(meta["code"], "approval_required");
    let apr_url = meta["approval_url"].as_str().unwrap();
    let apr_id = meta["approval_id"].as_str().unwrap();

    assert_eq!(req_json(&app, Method::POST, apr_url, None, &[], Some(json!({ "decision": "approve" }))).await.0, StatusCode::OK);
    assert_eq!(req_json(&app, Method::POST, apr_url, None, &[], Some(json!({ "decision": "approve" }))).await.0, StatusCode::CONFLICT);

    // Approved ID with DIFFERENT arguments must be blocked (binding mismatch)
    let (_, _, mismatch_call) = req_json(&app, Method::POST, "/mcp/support-bot", Some("ag_test_admin"), &[("X-Approval-Id", apr_id)], Some(json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": { "name": "issue_refund", "arguments": { "amount": 1999 } } }))).await;
    assert_eq!(mismatch_call["result"]["isError"], true);
    assert!(mismatch_call["result"]["content"][0]["text"].as_str().unwrap().contains("binding_mismatch"));

    // Exact bound arguments succeed once
    let (_, _, ok_call) = req_json(&app, Method::POST, "/mcp/support-bot", Some("ag_test_admin"), &[("X-Approval-Id", apr_id)], Some(json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": { "name": "issue_refund", "arguments": { "amount": 500 } } }))).await;
    assert!(ok_call["result"].get("isError").is_none());

    // Replaying the same approval_id a second time must be blocked (single-use)
    let (_, _, replay_call) = req_json(&app, Method::POST, "/mcp/support-bot", Some("ag_test_admin"), &[("X-Approval-Id", apr_id)], Some(json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": { "name": "issue_refund", "arguments": { "amount": 500 } } }))).await;
    assert_eq!(replay_call["result"]["isError"], true);
    assert!(replay_call["result"]["content"][0]["text"].as_str().unwrap().contains("already_consumed"));

    demo.poisoned.store(true, Ordering::SeqCst);
    let (_, _, ref2) = req_json(&app, Method::POST, &format!("/v1/upstreams/{up_id}/refresh"), Some("ag_test_admin"), &[], None).await;
    assert!(ref2["tools"].as_array().unwrap().iter().any(|t| t["tool_name"] == "search_kb" && t["status"] == "quarantined"));
    let (_, _, blk) = req_json(&app, Method::POST, "/mcp/support-bot", Some("ag_test_admin"), &[], Some(json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": { "name": "search_kb", "arguments": { "query": "hours" } } }))).await;
    assert_eq!(blk["result"]["isError"], true);
}

#[tokio::test]
async fn test_mcp_protocol_conformance_stdio_oauth_and_bursts() {
    let dir = tempdir().unwrap();
    let app = make_test_app(&dir.path().join("proto.db").to_string_lossy(), 120, None, None);

    assert_eq!(req_json(&app, Method::POST, "/mcp/bot", Some("ag_test_admin"), &[], Some(json!({ "jsonrpc": "1.0", "id": 1, "method": "tools/list" }))).await.2["error"]["code"], -32600);
    assert_eq!(req_json(&app, Method::POST, "/mcp/bot", Some("ag_test_admin"), &[], Some(json!({ "jsonrpc": "2.0", "id": 2, "method": "unknown/method" }))).await.2["error"]["code"], -32601);
    assert_eq!(req_json(&app, Method::POST, "/mcp/bot", Some("ag_test_admin"), &[], Some(json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "arguments": "bad" } }))).await.2["error"]["code"], -32602);
    assert_eq!(req_json(&app, Method::POST, "/mcp/bot", Some("ag_test_admin"), &[], Some(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))).await.0, StatusCode::ACCEPTED);
    let (_, hdrs, _) = req_json(&app, Method::POST, "/mcp/bot", Some("ag_test_admin"), &[("Mcp-Session-Id", "sess-99")], Some(json!({ "jsonrpc": "2.0", "id": 5, "method": "initialize" }))).await;
    assert_eq!(hdrs.get("mcp-session-id").unwrap(), "sess-99");

    // Stdio transport
    let db = Arc::new(Database::open(&dir.path().join("stdio.db").to_string_lossy()).unwrap());
    let approvals = Arc::new(ApprovalService::new(Arc::clone(&db), "sec".into(), Arc::new(ReqwestWebhookSender::default())));
    let gw = McpGateway::new(db, approvals, "mkey".into(), Arc::new(MockDemoMcp::default()));
    let input = format!("{}\n{{invalid json\n", json!({ "jsonrpc": "2.0", "id": 10, "method": "initialize" }));
    let mut output = Vec::new();
    serve_stdio(&gw, "default", "bot", &PolicyDocument::default(), Cursor::new(input), &mut output).await.unwrap();
    let out_str = String::from_utf8(output).unwrap();
    let lines: Vec<Value> = out_str.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "agentgate-mcp-proxy");
    assert_eq!(lines[1]["error"]["code"], -32700);

    // OAuth 2.1 PKCE + refresh rotation
    let verifier = "my-super-secret-pkce-verifier-string-12345";
    let mut h = Sha256::new();
    h.update(verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(h.finalize());

    // OAuth 2.1 role escalation guard: operator cannot mint admin code
    let (_, _, op_key_res) = req_json(&app, Method::POST, "/v1/keys", Some("ag_test_admin"), &[], Some(json!({ "name": "op", "role": "operator" }))).await;
    let op_key = op_key_res["api_key"].as_str().unwrap();
    let (esc_status, _, _) = req_json(&app, Method::POST, "/oauth/authorize", Some(op_key), &[], Some(json!({ "client_id": "c1", "code_challenge": challenge, "role": "admin" }))).await;
    assert_eq!(esc_status, StatusCode::FORBIDDEN);
    let (op_ok_status, _, _) = req_json(&app, Method::POST, "/oauth/authorize", Some(op_key), &[], Some(json!({ "client_id": "c1", "code_challenge": challenge, "role": "agent" }))).await;
    assert_eq!(op_ok_status, StatusCode::OK);

    let (_, _, authz) = req_json(&app, Method::POST, "/oauth/authorize", Some("ag_test_admin"), &[], Some(json!({ "client_id": "c1", "code_challenge": challenge, "role": "agent" }))).await;
    let code = authz["code"].as_str().unwrap();

    assert_eq!(req_json(&app, Method::POST, "/oauth/token", None, &[], Some(json!({ "grant_type": "authorization_code", "client_id": "c1", "code": code, "code_verifier": "wrong" }))).await.0, StatusCode::BAD_REQUEST);
    let (_, _, tok) = req_json(&app, Method::POST, "/oauth/token", None, &[], Some(json!({ "grant_type": "authorization_code", "client_id": "c1", "code": code, "code_verifier": verifier }))).await;
    let access = tok["access_token"].as_str().unwrap();
    let refresh = tok["refresh_token"].as_str().unwrap();
    assert_eq!(req_json(&app, Method::POST, "/v1/scan/input", Some(access), &[], Some(json!({ "text": "hello" }))).await.0, StatusCode::OK);
    assert_eq!(req_json(&app, Method::POST, "/oauth/token", None, &[], Some(json!({ "grant_type": "refresh_token", "client_id": "c1", "refresh_token": refresh }))).await.0, StatusCode::OK);
    assert_eq!(req_json(&app, Method::POST, "/oauth/token", None, &[], Some(json!({ "grant_type": "refresh_token", "client_id": "c1", "refresh_token": refresh }))).await.0, StatusCode::BAD_REQUEST);
}
