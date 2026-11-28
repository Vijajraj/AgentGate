"""Runtime configuration for AgentGate."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    db_path: str = os.getenv("AGENTGATE_DB_PATH", "agentgate.db")
    master_key: str = os.getenv("AGENTGATE_MASTER_KEY", "dev-master-key-change-in-prod")
    token_secret: str = os.getenv("AGENTGATE_TOKEN_SECRET", "dev-token-secret-change-in-prod")
    default_approval_timeout_s: int = int(os.getenv("AGENTGATE_APPROVAL_TIMEOUT_S", "900"))
    bootstrap_admin_key: str = os.getenv("AGENTGATE_BOOTSTRAP_KEY", "ag_dev_admin_key")


def get_settings() -> Settings:
    return Settings()
