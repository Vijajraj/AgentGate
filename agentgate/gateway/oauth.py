"""OAuth 2.1 PKCE + Refresh Token service for MCP clients."""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
from typing import Any

from agentgate.security import hash_secret
from agentgate.storage.db import Database


def _s256_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


class OAuthService:
    def __init__(self, db: Database, access_ttl_s: int = 3600, refresh_ttl_s: int = 86400 * 7) -> None:
        self.db = db
        self.access_ttl_s = access_ttl_s
        self.refresh_ttl_s = refresh_ttl_s

    def issue_authorization_code(
        self,
        tenant_id: str,
        client_id: str,
        code_challenge: str,
        scope: str = "mcp:tools",
        role: str = "agent",
    ) -> str:
        code = f"ac_{secrets.token_urlsafe(24)}"
        with self.db._tx() as cur:
            cur.execute(
                """
                INSERT INTO oauth_codes (code, tenant_id, client_id, role, code_challenge, scope, expires_at, used)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (code, tenant_id, client_id, role, code_challenge, scope, time.time() + 300),
            )
        return code

    def exchange_code(self, code: str, client_id: str, code_verifier: str) -> dict[str, Any]:
        now = time.time()
        with self.db._tx() as cur:
            row = cur.execute("SELECT * FROM oauth_codes WHERE code = ?", (code,)).fetchone()
            if not row or row["used"] or row["expires_at"] < now or row["client_id"] != client_id:
                raise ValueError("invalid_grant")
            if _s256_challenge(code_verifier) != row["code_challenge"]:
                raise ValueError("invalid_grant:pkce_mismatch")
            cur.execute("UPDATE oauth_codes SET used = 1 WHERE code = ?", (code,))
            return self._mint_pair_in_tx(cur, row["tenant_id"], client_id, row["role"], row["scope"], now)

    def refresh_access_token(self, refresh_token: str, client_id: str) -> dict[str, Any]:
        now = time.time()
        r_hash = hash_secret(refresh_token)
        with self.db._tx() as cur:
            row = cur.execute(
                "SELECT * FROM oauth_tokens WHERE token_hash = ? AND token_type = 'refresh'",
                (r_hash,),
            ).fetchone()
            if not row or row["revoked"] or row["expires_at"] < now or row["client_id"] != client_id:
                raise ValueError("invalid_grant")
            # Rotate refresh token
            cur.execute("UPDATE oauth_tokens SET revoked = 1 WHERE token_hash = ?", (r_hash,))
            return self._mint_pair_in_tx(cur, row["tenant_id"], client_id, row["role"], row["scope"], now)

    def authenticate_bearer(self, token: str) -> dict[str, Any] | None:
        now = time.time()
        t_hash = hash_secret(token)
        with self.db._lock:
            row = self.db._conn.execute(
                "SELECT tenant_id, client_id, role, scope, expires_at, revoked FROM oauth_tokens WHERE token_hash = ? AND token_type = 'access'",
                (t_hash,),
            ).fetchone()
            if not row or row["revoked"] or row["expires_at"] < now:
                return None
            return {
                "id": f"oauth:{row['client_id']}",
                "tenant_id": row["tenant_id"],
                "agent_id": row["client_id"],
                "role": row["role"],
                "scope": row["scope"],
            }

    def _mint_pair_in_tx(self, cur: Any, tenant_id: str, client_id: str, role: str, scope: str, now: float) -> dict[str, Any]:
        access = f"ag_oa_{secrets.token_urlsafe(24)}"
        refresh = f"ag_or_{secrets.token_urlsafe(24)}"
        cur.execute(
            "INSERT INTO oauth_tokens (token_hash, token_type, tenant_id, client_id, role, scope, expires_at, revoked) VALUES (?, 'access', ?, ?, ?, ?, ?, 0)",
            (hash_secret(access), tenant_id, client_id, role, scope, now + self.access_ttl_s),
        )
        cur.execute(
            "INSERT INTO oauth_tokens (token_hash, token_type, tenant_id, client_id, role, scope, expires_at, revoked) VALUES (?, 'refresh', ?, ?, ?, ?, ?, 0)",
            (hash_secret(refresh), tenant_id, client_id, role, scope, now + self.refresh_ttl_s),
        )
        return {
            "token_type": "Bearer",
            "access_token": access,
            "expires_in": self.access_ttl_s,
            "refresh_token": refresh,
            "scope": scope,
        }
