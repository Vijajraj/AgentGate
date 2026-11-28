export interface ScanResult {
  scan_id: string;
  verdict: "allow" | "block" | "redact" | "flag";
  reasons: string[];
  redacted_text: string;
  latency_ms: number;
}

export interface AgentGateOptions {
  baseUrl: string;
  apiKey: string;
  policyName?: string;
  onError?: "fail_open" | "fail_closed";
  timeoutMs?: number;
}

export class AgentGateClient {
  private baseUrl: string;
  private apiKey: string;
  private policyName: string;
  private onError: "fail_open" | "fail_closed";
  private timeoutMs: number;

  constructor(opts: AgentGateOptions) {
    this.baseUrl = opts.baseUrl.replace(/\/+$/, "");
    this.apiKey = opts.apiKey;
    this.policyName = opts.policyName ?? "default";
    this.onError = opts.onError ?? "fail_open";
    this.timeoutMs = opts.timeoutMs ?? 800;
  }

  async scanInput(text: string): Promise<ScanResult> {
    return this.postScan("/v1/scan/input", text);
  }

  async scanOutput(text: string): Promise<ScanResult> {
    return this.postScan("/v1/scan/output", text);
  }

  async wrap(prompt: string, llmCall: (text: string) => Promise<string>) {
    const inScan = await this.scanInput(prompt);
    if (inScan.verdict === "block") {
      return { blocked: true, stage: "input", scan: inScan, output: null };
    }
    const raw = await llmCall(inScan.redacted_text);
    const outScan = await this.scanOutput(raw);
    if (outScan.verdict === "block") {
      return { blocked: true, stage: "output", scan: outScan, output: null };
    }
    return { blocked: false, stage: "done", scan: outScan, output: outScan.redacted_text };
  }

  private async postScan(path: string, text: string): Promise<ScanResult> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await fetch(`${this.baseUrl}${path}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${this.apiKey}`,
        },
        body: JSON.stringify({ text, policy_name: this.policyName }),
        signal: controller.signal,
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return (await res.json()) as ScanResult;
    } catch (err) {
      if (this.onError === "fail_closed") throw err;
      return {
        scan_id: "sdk_failopen",
        verdict: "allow",
        reasons: ["sdk_fail_open"],
        redacted_text: text,
        latency_ms: 0,
      };
    } finally {
      clearTimeout(timer);
    }
  }
}
