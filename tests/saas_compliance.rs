mod common;

use axum::http::{Method, StatusCode};
use serde_json::json;
use std::sync::{atomic::Ordering, Arc};
use tempfile::tempdir;

use agentgate::approvals::verify_webhook_signature;
use common::{make_test_app, req_json, MockWebhookSender};

#[tokio::test]
async fn test_openapi_schema_and_validation() {
    let dir = tempdir().unwrap();
    let app = make_test_app(&dir.path().join("oa.db").to_string_lossy(), 120, None, None);

    let (st, _, spec) = req_json(&app, Method::GET, "/openapi.json", None, &[], None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(spec["paths"]["/v1/scan/input"].is_object());
    assert!(spec["paths"]["/mcp/{agent_id}"].is_object());

    let (st_unauth, _, err) = req_json(&app, Method::POST, "/v1/scan/input", None, &[], Some(json!({ "text": "hi" }))).await;
    assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);
    assert_eq!(err["error"]["code"], "unauthorized");

    let (st_bad, _, _) = req_json(&app, Method::POST, "/v1/scan/input", Some("ag_test_admin"), &[], Some(json!({ "wrong": 1 }))).await;
    assert_eq!(st_bad, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn test_multitenancy_and_rbac_isolation() {
    let dir = tempdir().unwrap();
    let app = make_test_app(&dir.path().join("mt.db").to_string_lossy(), 120, None, None);

    let (_, _, t2) = req_json(&app, Method::POST, "/v1/tenants", Some("ag_test_admin"), &[], Some(json!({ "name": "Tenant Two", "tier": "pro" }))).await;
    let t2_key = t2["api_key"].as_str().unwrap().to_string();

    req_json(&app, Method::PUT, "/v1/policies/default", Some("ag_test_admin"), &[], Some(json!({ "name": "default", "agents": { "bot1": { "default": "deny" } } }))).await;
    req_json(&app, Method::POST, "/v1/scan/tool-call", Some("ag_test_admin"), &[], Some(json!({ "agent_id": "bot1", "tool_name": "t1", "arguments": {} }))).await;

    let (_, _, t2_audit) = req_json(&app, Method::GET, "/v1/audit", Some(&t2_key), &[], None).await;
    assert_eq!(t2_audit["total"], 0);
    let (_, _, t2_pol) = req_json(&app, Method::GET, "/v1/policies/default", Some(&t2_key), &[], None).await;
    assert!(t2_pol["document"]["agents"].get("bot1").is_none());

    let (_, _, ak) = req_json(&app, Method::POST, "/v1/keys", Some("ag_test_admin"), &[], Some(json!({ "name": "bot", "role": "agent" }))).await;
    let agent_key = ak["api_key"].as_str().unwrap();
    assert_eq!(req_json(&app, Method::POST, "/v1/scan/input", Some(agent_key), &[], Some(json!({ "text": "hello" }))).await.0, StatusCode::OK);
    assert_eq!(req_json(&app, Method::POST, "/v1/keys", Some(agent_key), &[], Some(json!({ "name": "x" }))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(req_json(&app, Method::PUT, "/v1/policies/default", Some(agent_key), &[], Some(json!({ "name": "default" }))).await.0, StatusCode::FORBIDDEN);

    let (_, _, rk) = req_json(&app, Method::POST, "/v1/keys", Some("ag_test_admin"), &[], Some(json!({ "name": "ro", "role": "readonly" }))).await;
    let ro_key = rk["api_key"].as_str().unwrap();
    assert_eq!(req_json(&app, Method::GET, "/v1/audit", Some(ro_key), &[], None).await.0, StatusCode::OK);
    assert_eq!(req_json(&app, Method::POST, "/v1/scan/input", Some(ro_key), &[], Some(json!({ "text": "hello" }))).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_idempotency_concurrency_and_pagination() {
    let dir = tempdir().unwrap();
    let app = make_test_app(&dir.path().join("idem.db").to_string_lossy(), 120, None, None);

    let (_, _, r1) = req_json(
        &app, Method::POST, "/v1/scan/tool-call", Some("ag_test_admin"), &[("Idempotency-Key", "idem-1")],
        Some(json!({ "agent_id": "b", "tool_name": "x", "arguments": {} })),
    ).await;
    let (_, _, r2) = req_json(
        &app, Method::POST, "/v1/scan/tool-call", Some("ag_test_admin"), &[("Idempotency-Key", "idem-1")],
        Some(json!({ "agent_id": "b", "tool_name": "x", "arguments": {} })),
    ).await;
    assert_eq!(r1["call_id"], r2["call_id"]);
    assert_eq!(req_json(&app, Method::GET, "/v1/audit", Some("ag_test_admin"), &[], None).await.2["total"], 1);

    // Reusing the same Idempotency-Key with a DIFFERENT payload must return 409 Conflict
    let (st_conflict, _, _) = req_json(
        &app, Method::POST, "/v1/scan/tool-call", Some("ag_test_admin"), &[("Idempotency-Key", "idem-1")],
        Some(json!({ "agent_id": "b", "tool_name": "different_tool", "arguments": {} })),
    ).await;
    assert_eq!(st_conflict, StatusCode::CONFLICT);

    req_json(&app, Method::POST, "/v1/scan/tool-call", Some("ag_test_admin"), &[], Some(json!({ "agent_id": "b", "tool_name": "y", "arguments": {} }))).await;
    req_json(&app, Method::POST, "/v1/scan/tool-call", Some("ag_test_admin"), &[], Some(json!({ "agent_id": "b", "tool_name": "z", "arguments": {} }))).await;
    let (_, _, p1) = req_json(&app, Method::GET, "/v1/audit?limit=2&offset=0", Some("ag_test_admin"), &[], None).await;
    assert_eq!(p1["tool_calls"].as_array().unwrap().len(), 2);
    assert_eq!(p1["total"], 3);
    assert_eq!(p1["next_offset"], 2);
    let (_, _, p2) = req_json(&app, Method::GET, "/v1/audit?limit=2&offset=2", Some("ag_test_admin"), &[], None).await;
    assert_eq!(p2["tool_calls"].as_array().unwrap().len(), 1);
    assert!(p2["next_offset"].is_null());

    // Concurrent approval decisions: only 1 succeeds, others get 409
    req_json(&app, Method::PUT, "/v1/policies/default", Some("ag_test_admin"), &[], Some(json!({
        "name": "default", "agents": { "b": { "tools": { "pay": { "allow": true, "risk": "high" } } } }
    }))).await;
    let (_, _, apr) = req_json(&app, Method::POST, "/v1/scan/tool-call", Some("ag_test_admin"), &[], Some(json!({ "agent_id": "b", "tool_name": "pay", "arguments": {} }))).await;
    let aid = apr["approval_id"].as_str().unwrap().to_string();

    let mut handles = Vec::new();
    for _ in 0..4 {
        let app_c = app.clone();
        let url = format!("/v1/approvals/{aid}/decision");
        handles.push(tokio::spawn(async move {
            req_json(&app_c, Method::POST, &url, Some("ag_test_admin"), &[], Some(json!({ "decision": "approve" }))).await.0.as_u16()
        }));
    }
    let mut codes = Vec::new();
    for h in handles {
        codes.push(h.await.unwrap());
    }
    codes.sort();
    assert_eq!(codes, vec![200, 409, 409, 409]);
}

#[tokio::test]
async fn test_rate_limiting_and_webhook_dlq() {
    let dir = tempdir().unwrap();
    let wh_sender = Arc::new(MockWebhookSender::default());
    wh_sender.fail.store(true, Ordering::SeqCst);
    let app = make_test_app(&dir.path().join("wh.db").to_string_lossy(), 2, None, Some(wh_sender.clone()));

    assert_eq!(req_json(&app, Method::POST, "/v1/scan/input", Some("ag_test_admin"), &[], Some(json!({ "text": "a" }))).await.0, StatusCode::OK);
    assert_eq!(req_json(&app, Method::POST, "/v1/scan/input", Some("ag_test_admin"), &[], Some(json!({ "text": "b" }))).await.0, StatusCode::OK);
    let (st, hdrs, _) = req_json(&app, Method::POST, "/v1/scan/input", Some("ag_test_admin"), &[], Some(json!({ "text": "c" }))).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(hdrs.get("retry-after").unwrap(), "60");

    // Unified validation: invalid webhook URL rejected with 400
    assert_eq!(
        req_json(&app, Method::POST, "/v1/webhooks", Some("ag_test_admin"), &[], Some(json!({ "url": "ftp://bad", "events": ["x"] }))).await.0,
        StatusCode::BAD_REQUEST
    );

    // Stateless rate limiting persists across a fresh app instance sharing the same DB
    let app2 = make_test_app(&dir.path().join("wh.db").to_string_lossy(), 2, None, Some(wh_sender.clone()));
    assert_eq!(
        req_json(&app2, Method::POST, "/v1/scan/input", Some("ag_test_admin"), &[], Some(json!({ "text": "d" }))).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );

    let (_, _, wh) = req_json(&app, Method::POST, "/v1/webhooks", Some("ag_test_admin"), &[], Some(json!({ "url": "http://hook.local/ev", "events": ["approval.requested"] }))).await;
    req_json(&app, Method::PUT, "/v1/policies/default", Some("ag_test_admin"), &[], Some(json!({
        "name": "default", "agents": { "b": { "tools": { "pay": { "allow": true, "risk": "high" } } } }
    }))).await;
    req_json(&app, Method::POST, "/v1/scan/tool-call", Some("ag_test_admin"), &[], Some(json!({ "agent_id": "b", "tool_name": "pay", "arguments": {} }))).await;

    assert_eq!(wh_sender.attempts.load(Ordering::SeqCst), 3);
    let (_, _, dlq) = req_json(&app, Method::GET, "/v1/webhooks/dlq", Some("ag_test_admin"), &[], None).await;
    let items = dlq["deliveries"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert!(verify_webhook_signature(
        &wh_sender.last_body.lock().unwrap(),
        &wh_sender.last_sig.lock().unwrap(),
        wh["id"].as_str().unwrap(),
        300
    ));

    wh_sender.fail.store(false, Ordering::SeqCst);
    let dlq_id = items[0]["id"].as_str().unwrap();
    let (_, _, rep) = req_json(&app, Method::POST, &format!("/v1/webhooks/dlq/{dlq_id}/replay"), Some("ag_test_admin"), &[], None).await;
    assert_eq!(rep["status"], "delivered");
    let (_, _, dlq_after) = req_json(&app, Method::GET, "/v1/webhooks/dlq", Some("ag_test_admin"), &[], None).await;
    assert!(dlq_after["deliveries"].as_array().unwrap().is_empty());
}
