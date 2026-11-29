use serde_json::{json, Value};
use std::io::{BufRead, Write};

use crate::gateway::mcp_proxy::McpGateway;
use crate::policies::schema::PolicyDocument;

pub async fn serve_stdio<R: BufRead, W: Write>(
    gateway: &McpGateway,
    tenant_id: &str,
    agent_id: &str,
    policy: &PolicyDocument,
    reader: R,
    mut writer: W,
) -> std::io::Result<()> {
    for line_res in reader.lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let payload: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                let err = json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": "Parse error" } });
                writeln!(writer, "{err}")?;
                writer.flush()?;
                continue;
            }
        };
        if let Some(resp) = gateway
            .handle_mcp_request(tenant_id, agent_id, &payload, policy, None, None)
            .await
        {
            writeln!(writer, "{resp}")?;
            writer.flush()?;
        }
    }
    Ok(())
}
