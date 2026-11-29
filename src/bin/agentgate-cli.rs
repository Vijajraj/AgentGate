use serde_json::{json, Value};
use std::io::Read;
use std::time::Duration;

use agentgate::cli::adapters::{format_host_output, HostKind};
use agentgate::cli::config_store::{
    agentgate_dir, get_cached_decision, load_config, put_cached_decision, save_config,
    save_policy_cache, CliConfig,
};
use agentgate::cli::rules::{
    apply_failure_mode, evaluate_post_tool_local, evaluate_pre_tool_local, FailureMode,
    HookDecision,
};
use agentgate::detectors::pii::redact_pii;
use agentgate::security::hash_secret;

fn flag_val<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].as_str())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("help");

    match cmd {
        "login" => cmd_login(&args),
        "hook" => cmd_hook(&args).await,
        "doctor" => cmd_doctor().await,
        "policy" if args.get(1).map(String::as_str) == Some("pull") => cmd_policy_pull().await,
        _ => {
            eprintln!("Usage: agentgate-cli <login|hook|doctor|policy pull>");
            std::process::exit(2);
        }
    }
}

fn cmd_login(args: &[String]) {
    let server_url = flag_val(args, "--url")
        .map(str::to_string)
        .or_else(|| std::env::var("AGENTGATE_URL").ok())
        .unwrap_or_else(|| "http://127.0.0.1:8000".into());
    let api_key = flag_val(args, "--key")
        .map(str::to_string)
        .or_else(|| std::env::var("AGENTGATE_API_KEY").ok())
        .unwrap_or_else(|| {
            eprintln!("Provide --key <api_key> or AGENTGATE_API_KEY");
            std::process::exit(1);
        });
    let mode = flag_val(args, "--mode").unwrap_or("dev_default").to_string();
    if !matches!(mode.as_str(), "dev_default" | "strict" | "locked") {
        eprintln!("Invalid --mode '{mode}'. Expected one of: dev_default, strict, locked");
        std::process::exit(2);
    }
    let cfg = CliConfig {
        server_url,
        api_key,
        agent_id: flag_val(args, "--agent-id").unwrap_or("coding-agent").to_string(),
        failure_mode: mode,
    };
    let path = save_config(&cfg).unwrap_or_else(|e| {
        eprintln!("Failed to save config: {e}");
        std::process::exit(1);
    });
    println!("Saved AgentGate CLI credentials to {}", path.display());
}

async fn cmd_hook(args: &[String]) {
    let host_str = flag_val(args, "--host").unwrap_or("claude-code");
    let host = HostKind::parse_str(host_str).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(2);
    });
    let event_override = flag_val(args, "--event");
    let mode_str = flag_val(args, "--mode")
        .map(str::to_string)
        .or_else(|| load_config().map(|c| c.failure_mode))
        .unwrap_or_else(|| "dev_default".into());
    let mode = FailureMode::parse_str(&mode_str);

    let mut stdin_buf = String::new();
    std::io::stdin().read_to_string(&mut stdin_buf).unwrap_or(0);
    let payload: Value = serde_json::from_str(&stdin_buf).unwrap_or_else(|_| json!({}));

    let event_name = event_override
        .map(str::to_string)
        .or_else(|| payload.get("hook_event_name").and_then(|v| v.as_str()).map(str::to_string))
        .unwrap_or_else(|| {
            if payload.get("tool_response").is_some() || payload.get("tool_output").is_some() {
                "PostToolUse".into()
            } else {
                "PreToolUse".into()
            }
        });

    let tool_name = payload
        .get("tool_name")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let tool_input = payload.get("tool_input").cloned().unwrap_or_else(|| json!({}));

    if event_name == "PostToolUse" {
        let out_val = payload
            .get("tool_response")
            .or_else(|| payload.get("tool_output"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        let res = evaluate_post_tool_local(&out_val);
        println!("{}", format_host_output(host, &event_name, res.decision, &res.reason));
        return;
    }

    // 1. Local-first rules (< 20 ms, zero network)
    let local = evaluate_pre_tool_local(tool_name, &tool_input);
    if local.decision != HookDecision::Allow || !local.ambiguous {
        println!("{}", format_host_output(host, &event_name, local.decision, &local.reason));
        return;
    }

    // 2. Check local decision cache
    let cache_key = hash_secret(&format!("{tool_name}:{}", tool_input));
    if let Some(cached) = get_cached_decision(&cache_key) {
        let dec = match cached.decision.as_str() {
            "deny" => HookDecision::Deny,
            "ask" => HookDecision::Ask,
            _ => HookDecision::Allow,
        };
        println!("{}", format_host_output(host, &event_name, dec, &cached.reason));
        return;
    }

    // 3. Optional cloud check (1.5s timeout) if configured
    let Some(cfg) = load_config() else {
        println!("{}", format_host_output(host, &event_name, local.decision, &local.reason));
        return;
    };

    let (redacted_str, _) = redact_pii(&tool_input.to_string(), None);
    let redacted_args: Value = serde_json::from_str(&redacted_str).unwrap_or_else(|_| json!({}));
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_millis(1500))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            let fb = apply_failure_mode(mode, tool_name, &e.to_string());
            println!("{}", format_host_output(host, &event_name, fb.decision, &fb.reason));
            return;
        }
    };
    let req_body = json!({
        "agent_id": cfg.agent_id,
        "tool_name": tool_name,
        "arguments": redacted_args,
        "session_id": payload.get("session_id").and_then(|v| v.as_str()),
        "host": host.as_str(),
        "cwd": payload.get("cwd").and_then(|v| v.as_str()),
    });

    let cloud_res = client
        .post(format!("{}/v1/scan/tool-call", cfg.server_url.trim_end_matches('/')))
        .header("Authorization", format!("Bearer {}", cfg.api_key))
        .json(&req_body)
        .send()
        .await;

    let final_res = match cloud_res {
        Ok(resp) if resp.status().is_success() => {
            let v: Value = resp.json().await.unwrap_or_else(|_| json!({}));
            match v.get("verdict").and_then(|x| x.as_str()) {
                Some("block") => (HookDecision::Deny, "Blocked by AgentGate policy".to_string()),
                Some("approval_required") => {
                    let url = v.get("approval_url").and_then(|x| x.as_str()).unwrap_or("");
                    (HookDecision::Ask, format!("Approval required at {url}"))
                }
                _ => (HookDecision::Allow, "Allowed by AgentGate cloud policy".to_string()),
            }
        }
        Ok(resp) => {
            let fb = apply_failure_mode(mode, tool_name, &format!("HTTP {}", resp.status()));
            (fb.decision, fb.reason)
        }
        Err(e) => {
            let fb = apply_failure_mode(mode, tool_name, &e.to_string());
            (fb.decision, fb.reason)
        }
    };

    put_cached_decision(&cache_key, final_res.0.as_str(), &final_res.1, 60.0);
    println!("{}", format_host_output(host, &event_name, final_res.0, &final_res.1));
}

async fn cmd_doctor() {
    let dir = agentgate_dir();
    let cfg = load_config();
    let policy_exists = dir.join("policy.json").exists();
    let health_ok = if let Some(ref c) = cfg {
        if let Ok(client) = reqwest::Client::builder().timeout(Duration::from_millis(1500)).build() {
            client
                .get(format!("{}/healthz", c.server_url.trim_end_matches('/')))
                .send()
                .await
                .map(|r| r.status().is_success())
                .unwrap_or(false)
        } else {
            false
        }
    } else {
        false
    };
    let report = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "config_dir": dir.display().to_string(),
        "configured": cfg.is_some(),
        "server_url": cfg.as_ref().map(|c| c.server_url.clone()),
        "failure_mode": cfg.as_ref().map(|c| c.failure_mode.clone()),
        "cloud_reachable": health_ok,
        "policy_cached": policy_exists,
        "telemetry": "disabled",
        "data_sent_to_cloud": "hashed and PII-redacted arguments only (no raw secrets)",
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
}

async fn cmd_policy_pull() {
    let Some(cfg) = load_config() else {
        eprintln!("Not logged in. Run `agentgate-cli login --key <key>` first.");
        std::process::exit(1);
    };
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap_or_else(|e| {
            eprintln!("Failed to initialize HTTP client: {e}");
            std::process::exit(1);
        });
    let resp = client
        .get(format!("{}/v1/policies/default", cfg.server_url.trim_end_matches('/')))
        .header("Authorization", format!("Bearer {}", cfg.api_key))
        .send()
        .await
        .unwrap_or_else(|e| {
            eprintln!("Failed to fetch policy: {e}");
            std::process::exit(1);
        });
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        eprintln!("Policy fetch failed (HTTP {status}): {body}");
        std::process::exit(1);
    }
    let val: Value = resp.json().await.unwrap_or_else(|e| {
        eprintln!("Failed to parse policy response: {e}");
        std::process::exit(1);
    });
    let path = save_policy_cache(&val).unwrap_or_else(|e| {
        eprintln!("Failed to save policy cache: {e}");
        std::process::exit(1);
    });
    println!("Cached policy at {}", path.display());
}
