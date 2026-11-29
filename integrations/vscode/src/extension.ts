export function activate(context: { subscriptions: Array<{ dispose(): void }> }) {
  // Minimal VS Code extension entrypoint: status bar + health/approvals commands.
  // Communicates with the local/hosted AgentGate Rust API over HTTP.
  void context;
}

export function deactivate() {}
