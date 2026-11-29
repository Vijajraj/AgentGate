import * as http from "http";
import * as https from "https";

interface VsCodeApi {
  window: {
    createStatusBarItem(alignment: number, priority: number): {
      text: string;
      tooltip?: string;
      command?: string;
      show(): void;
      dispose(): void;
    };
    showInformationMessage(msg: string): void;
    showWarningMessage(msg: string): void;
    showErrorMessage(msg: string): void;
    showQuickPick(items: string[], options?: { placeHolder?: string }): Thenable<string | undefined>;
  };
  workspace: {
    getConfiguration(section: string): { get<T>(key: string, fallback: T): T };
  };
  commands: {
    registerCommand(command: string, callback: () => unknown): { dispose(): void };
  };
  env: {
    openExternal(target: unknown): Thenable<boolean>;
  };
  Uri: {
    parse(value: string): unknown;
  };
  StatusBarAlignment: { Left: number; Right: number };
}

function getVsCode(): VsCodeApi {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  return require("vscode") as VsCodeApi;
}

function requestJson(
  urlStr: string,
  apiKey?: string
): Promise<{ status: number; body: Record<string, unknown> }> {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    const transport = parsed.protocol === "https:" ? https : http;
    const headers: Record<string, string> = {};
    if (apiKey) {
      headers["Authorization"] = `Bearer ${apiKey}`;
    }
    const req = transport.request(
      parsed,
      { method: "GET", headers, timeout: 3000 },
      (res) => {
        let data = "";
        res.on("data", (chunk: Buffer | string) => {
          data += chunk.toString();
        });
        res.on("end", () => {
          try {
            const body = data ? (JSON.parse(data) as Record<string, unknown>) : {};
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

export function activate(context: { subscriptions: Array<{ dispose(): void }> }): void {
  const vscode = getVsCode();
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBar.text = "$(shield) AgentGate";
  statusBar.command = "agentgate.checkHealth";
  statusBar.tooltip = "Click to check AgentGate gateway health";
  statusBar.show();

  const getSettings = () => {
    const cfg = vscode.workspace.getConfiguration("agentgate");
    const serverUrl = cfg.get<string>("serverUrl", "http://127.0.0.1:8000").replace(/\/+$/, "");
    const apiKey = cfg.get<string>("apiKey", "");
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
      const labels = items.map((a: Record<string, unknown>) =>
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

export function deactivate(): void {}
