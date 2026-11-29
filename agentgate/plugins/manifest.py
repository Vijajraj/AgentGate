"""Plugin manifest schema and marketplace compliance validation."""

from __future__ import annotations

import re
from typing import Literal
from pydantic import BaseModel, Field, field_validator

ALLOWED_PERMISSIONS = {
    "scan:read",
    "scan:write",
    "mcp:proxy",
    "approvals:read",
    "approvals:decide",
    "webhooks:write",
    "credentials:own",
}

_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-_]{2,48}$")


class PluginManifest(BaseModel):
    id: str
    name: str = Field(min_length=2, max_length=80)
    version: str
    entrypoint: str = Field(min_length=1)
    permissions: list[str] = Field(default_factory=list)
    sandbox_mode: Literal["strict", "isolated"] = "strict"
    ui_themes: list[Literal["light", "dark"]] = Field(default_factory=lambda: ["light", "dark"])
    requires_auth: bool = True

    @field_validator("id")
    @classmethod
    def check_id(cls, v: str) -> str:
        if not _ID_RE.match(v):
            raise ValueError("Plugin id must be lowercase alphanumeric/hyphen/underscore (3-49 chars)")
        return v

    @field_validator("version")
    @classmethod
    def check_version(cls, v: str) -> str:
        if not _SEMVER_RE.match(v):
            raise ValueError("Plugin version must be valid semver (e.g. 1.0.0)")
        return v

    @field_validator("permissions")
    @classmethod
    def check_permissions(cls, perms: list[str]) -> list[str]:
        unknown = [p for p in perms if p not in ALLOWED_PERMISSIONS]
        if unknown:
            raise ValueError(f"Undeclared or disallowed permissions: {unknown}")
        return perms


def validate_manifest(raw: dict) -> PluginManifest:
    return PluginManifest.model_validate(raw)
