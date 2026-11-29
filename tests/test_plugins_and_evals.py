"""Tests for plugin manifest, lifecycle, sandboxing, UI theme rendering, marketplace compliance, and AI evals."""

from __future__ import annotations

from pathlib import Path
import httpx
import pytest
from fastapi.testclient import TestClient

from agentgate.api.app import create_app
from agentgate.config import Settings
from agentgate.plugins.lifecycle import PluginManager, PluginSecurityError
from agentgate.plugins.manifest import validate_manifest
from evals.run_evals import run_all_evals


def test_plugin_lifecycle_sandbox_and_marketplace_compliance() -> None:
    mgr = PluginManager(master_key="plugin-master-key")

    # Positive marketplace manifest
    valid = {
        "id": "wp-guard-plugin",
        "name": "WordPress Guard",
        "version": "1.0.0",
        "entrypoint": "wp_guard.php",
        "permissions": ["scan:write", "credentials:own"],
        "sandbox_mode": "strict",
        "ui_themes": ["light", "dark"],
    }
    inst = mgr.install(valid)
    assert inst.enabled is True

    # Sandboxed credential storage
    mgr.store_credential("wp-guard-plugin", "api_key", "ag_secret_123")
    assert mgr.read_credential("wp-guard-plugin", "wp-guard-plugin", "api_key") == "ag_secret_123"

    # Negative: cross-plugin credential access denied
    mgr.install({"id": "slack-approvals", "name": "Slack", "version": "1.0.0", "entrypoint": "app.py", "permissions": ["credentials:own"]})
    with pytest.raises(PluginSecurityError):
        mgr.read_credential("slack-approvals", "wp-guard-plugin", "api_key")

    # Negative: undeclared permission denied
    with pytest.raises(PluginSecurityError):
        mgr.check_permission("slack-approvals", "mcp:proxy")

    # Lifecycle: disable blocks access, update bumps version, uninstall wipes credentials
    mgr.disable("wp-guard-plugin")
    with pytest.raises(PluginSecurityError):
        mgr.read_credential("wp-guard-plugin", "wp-guard-plugin", "api_key")
    mgr.enable("wp-guard-plugin")
    mgr.update({**valid, "version": "1.1.0"})
    assert mgr.get("wp-guard-plugin").manifest.version == "1.1.0"
    assert mgr.uninstall("wp-guard-plugin") is True
    assert mgr.get("wp-guard-plugin") is None

    # Negative marketplace validation: bad semver & disallowed permission
    with pytest.raises(Exception):
        validate_manifest({**valid, "version": "v1"})
    with pytest.raises(Exception):
        validate_manifest({**valid, "permissions": ["root:shell"]})


def test_approval_ui_responsive_and_dark_light_mode(tmp_path: Path) -> None:
    cfg = Settings(db_path=str(tmp_path / "ui.db"), bootstrap_admin_key="ag_ui_key")
    app = create_app(settings=cfg)
    client = TestClient(app)
    h = {"Authorization": "Bearer ag_ui_key"}
    client.put("/v1/policies/default", json={"name": "default", "agents": {"b": {"tools": {"pay": {"allow": True, "risk": "high"}}}}}, headers=h)
    apr = client.post("/v1/scan/tool-call", json={"agent_id": "b", "tool_name": "pay", "arguments": {}}, headers=h).json()
    page = client.get(apr["approval_url"])
    assert page.status_code == 200
    assert 'name="viewport"' in page.text
    assert "prefers-color-scheme: dark" in page.text


def test_ai_evals_suite() -> None:
    summary = run_all_evals()
    assert summary["passed"] == summary["total"]
