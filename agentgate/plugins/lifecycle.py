"""Plugin lifecycle management and sandboxed per-plugin credential store."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from agentgate.plugins.manifest import PluginManifest, validate_manifest
from agentgate.security import decrypt_secret, encrypt_secret


@dataclass
class InstalledPlugin:
    manifest: PluginManifest
    enabled: bool = True
    state: dict[str, Any] = field(default_factory=dict)
    credentials: dict[str, bytes] = field(default_factory=dict)


class PluginSecurityError(PermissionError):
    pass


class PluginManager:
    """Manages plugin install, update, disable/enable, clean uninstall, and sandboxed secrets."""

    def __init__(self, master_key: str) -> None:
        self._master_key = master_key
        self._plugins: dict[str, InstalledPlugin] = {}

    def install(self, raw_manifest: dict[str, Any]) -> InstalledPlugin:
        manifest = validate_manifest(raw_manifest)
        if manifest.id in self._plugins:
            raise ValueError(f"Plugin '{manifest.id}' already installed")
        inst = InstalledPlugin(manifest=manifest)
        self._plugins[manifest.id] = inst
        return inst

    def update(self, raw_manifest: dict[str, Any]) -> InstalledPlugin:
        manifest = validate_manifest(raw_manifest)
        existing = self._plugins.get(manifest.id)
        if not existing:
            raise KeyError(f"Plugin '{manifest.id}' not installed")
        existing.manifest = manifest
        return existing

    def disable(self, plugin_id: str) -> None:
        if plugin_id not in self._plugins:
            raise KeyError(plugin_id)
        self._plugins[plugin_id].enabled = False

    def enable(self, plugin_id: str) -> None:
        if plugin_id not in self._plugins:
            raise KeyError(plugin_id)
        self._plugins[plugin_id].enabled = True

    def uninstall(self, plugin_id: str) -> bool:
        inst = self._plugins.pop(plugin_id, None)
        if not inst:
            return False
        inst.credentials.clear()
        inst.state.clear()
        return True

    def get(self, plugin_id: str) -> InstalledPlugin | None:
        return self._plugins.get(plugin_id)

    def check_permission(self, plugin_id: str, permission: str) -> None:
        inst = self._plugins.get(plugin_id)
        if not inst or not inst.enabled:
            raise PluginSecurityError(f"Plugin '{plugin_id}' is not installed or disabled")
        if permission not in inst.manifest.permissions:
            raise PluginSecurityError(f"Plugin '{plugin_id}' lacks permission '{permission}'")

    def store_credential(self, plugin_id: str, key: str, value: str) -> None:
        self.check_permission(plugin_id, "credentials:own")
        inst = self._plugins[plugin_id]
        inst.credentials[key] = encrypt_secret(value, f"{self._master_key}:{plugin_id}")

    def read_credential(self, caller_plugin_id: str, target_plugin_id: str, key: str) -> str:
        if caller_plugin_id != target_plugin_id:
            raise PluginSecurityError("Cross-plugin credential access denied")
        self.check_permission(caller_plugin_id, "credentials:own")
        blob = self._plugins[caller_plugin_id].credentials.get(key)
        if blob is None:
            raise KeyError(key)
        return decrypt_secret(blob, f"{self._master_key}:{caller_plugin_id}")
