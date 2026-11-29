"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.activate = activate;
exports.deactivate = deactivate;
const http = require("http");
const https = require("https");

function getVsCode() {
  return require("vscode");
}

function requestJson(urlStr, apiKey) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    const transport = parsed.protocol === "https:" ? https : http;
    const headers = {};
    if (apiKey) {
      headers["Authorization"] = `Bearer ${apiKey}`;
    }
    const req = transport.request(
      parsed,
      { method: "GET", headers, timeout: 3000 },
      (res) => {
        let data = "";
        res.on("data", (chunk) => {
          data += chunk.toString();
        });
        res.on("end", () => {
          try {
            const body = data ? JSON.parse(data) : {};
            resolve({ status: res.statusCode ?? 0, body });
          } catch {
            resolve({ status: res.statusCode ?? 0, body: {} });
          }
        });
      }
    );
    req.on("timeout", () => {
      req.destroy(new Error("Request timed out"));
    });
    req.on("error", reject);
    req.end();
  });
}

function activate(context) {
  const vscode = getVsCode();
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBar.text = "$(shield) AgentGate";
  statusBar.command = "agentgate.checkHealth";
  statusBar.tooltip = "Click to check AgentGate gateway health";
  statusBar.show();

  const getSettings = () => {
    const cfg = vscode.workspace.getConfiguration("agentgate");
    const serverUrl = cfg.get("serverUrl", "http://127.0.0.1:8000").replace(/\/+$/, "");
    const apiKey = cfg.get("apiKey", "");
    return { serverUrl, apiKey };
  };

  const checkHealth = async (silent = false) => {
    const { serverUrl } = getSettings();
    try {
      const res = await requestJson(`${serverUrl}/healthz`);
      if (res.status >= 200 && res.status < 300) {
        statusBar.text = "$(shield) AgentGate: OK";
        if (!silent) {
          vscode.window.showInformationMessage(`AgentGate gateway healthy at ${serverUrl}`);
        }
      } else {
        statusBar.text = "$(warning) AgentGate: Error";
        if (!silent) {
          vscode.window.showWarningMessage(`AgentGate returned HTTP ${res.status}`);
        }
      }
    } catch (err) {
      statusBar.text = "$(circle-slash) AgentGate: Offline";
      if (!silent) {
        const msg = err instanceof Error ? err.message : String(err);
        vscode.window.showErrorMessage(`AgentGate unreachable at ${serverUrl}: ${msg}`);
      }
    }
  };

  const viewApprovals = async () => {
    const { serverUrl, apiKey } = getSettings();
    if (!apiKey) {
      vscode.window.showWarningMessage("Set agentgate.apiKey in settings to view approvals.");
      return;
    }
    try {
      const res = await requestJson(`${serverUrl}/v1/approvals?status=pending`, apiKey);
      if (res.status < 200 || res.status >= 300) {
        vscode.window.showErrorMessage(`Failed to fetch approvals (HTTP ${res.status})`);
        return;
      }
      const items = Array.isArray(res.body.approvals) ? res.body.approvals : [];
      if (items.length === 0) {
        vscode.window.showInformationMessage("AgentGate: No pending approvals.");
        return;
      }
      const labels = items.map((a) =>
        `${String(a.id ?? "")}: ${String(a.agent_id ?? "")} -> ${String(a.tool_name ?? "")} (${String(a.risk_reason ?? "")})`
      );
      await vscode.window.showQuickPick(labels, { placeHolder: "Pending AgentGate approvals" });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      vscode.window.showErrorMessage(`Failed to fetch approvals: ${msg}`);
    }
  };

  context.subscriptions.push(
    statusBar,
    vscode.commands.registerCommand("agentgate.checkHealth", () => checkHealth(false)),
    vscode.commands.registerCommand("agentgate.viewApprovals", () => viewApprovals())
  );

  void checkHealth(true);
}

function deactivate() {}
