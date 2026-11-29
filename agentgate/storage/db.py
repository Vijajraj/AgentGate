"""SQLite persistence layer implementing the AgentGate data model."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from typing import Any, Iterator

from agentgate.security import hash_secret


class Database:
    """Thread-safe SQLite store mirroring the PostgreSQL schema."""

    def __init__(self, db_path: str = "agentgate.db") -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.executescript(
                """
                PRAGMA journal_mode=WAL;
                PRAGMA foreign_keys=ON;

                CREATE TABLE IF NOT EXISTS tenants (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    tier TEXT NOT NULL DEFAULT 'free',
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS api_keys (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    agent_id TEXT,
                    role TEXT NOT NULL DEFAULT 'admin',
                    name TEXT NOT NULL,
                    key_prefix TEXT NOT NULL,
                    key_hash TEXT NOT NULL UNIQUE,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS policies (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    document TEXT NOT NULL,
                    updated_at REAL NOT NULL,
                    UNIQUE (tenant_id, name)
                );
                CREATE TABLE IF NOT EXISTS agents (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    policy_name TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS upstreams (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    url TEXT NOT NULL,
                    auth_encrypted BLOB,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS tool_registry (
                    id TEXT PRIMARY KEY,
                    upstream_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    schema_json TEXT NOT NULL DEFAULT '{}',
                    description_hash TEXT NOT NULL,
                    schema_hash TEXT NOT NULL,
                    status TEXT NOT NULL,
                    first_seen_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    UNIQUE (upstream_id, tool_name)
                );
                CREATE TABLE IF NOT EXISTS tool_calls (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    session_id TEXT,
                    tool_name TEXT NOT NULL,
                    args_hash TEXT NOT NULL,
                    args_redacted TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    risk TEXT NOT NULL,
                    reasons TEXT NOT NULL,
                    approval_id TEXT,
                    latency_ms REAL NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS approvals (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    tool_call_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    args_redacted TEXT NOT NULL,
                    risk_reason TEXT NOT NULL,
                    status TEXT NOT NULL,
                    requested_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    decided_at REAL,
                    decided_by TEXT,
                    note TEXT,
                    token_hash TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    direction TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    reasons TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS usage_counters (
                    tenant_id TEXT NOT NULL,
                    period TEXT NOT NULL,
                    scans_count INTEGER NOT NULL DEFAULT 0,
                    tool_calls_count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (tenant_id, period)
                );
                CREATE TABLE IF NOT EXISTS webhooks (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    url TEXT NOT NULL,
                    events TEXT NOT NULL,
                    secret_hash TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS webhook_deliveries (
                    id TEXT PRIMARY KEY,
                    webhook_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    event TEXT NOT NULL,
                    url TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    status TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS idempotency_keys (
                    tenant_id TEXT NOT NULL,
                    idem_key TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    response_json TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    PRIMARY KEY (tenant_id, idem_key, method, path)
                );
                CREATE TABLE IF NOT EXISTS oauth_codes (
                    code TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'agent',
                    code_challenge TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS oauth_tokens (
                    token_hash TEXT PRIMARY KEY,
                    token_type TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_tool_calls_tc ON tool_calls (tenant_id, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_approvals_ts ON approvals (tenant_id, status);
                CREATE INDEX IF NOT EXISTS idx_wh_deliv_dlq ON webhook_deliveries (tenant_id, status);
                """
            )
            self._conn.commit()
            cols = {r[1] for r in cur.execute("PRAGMA table_info(api_keys)").fetchall()}
            if "role" not in cols:
                cur.execute("ALTER TABLE api_keys ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'")
                self._conn.commit()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Cursor]:
        with self._lock:
            cur = self._conn.cursor()
            try:
                yield cur
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def create_tenant(self, name: str, tier: str = "free") -> dict[str, Any]:
        tid = f"ten_{uuid.uuid4().hex[:12]}"
        now = time.time()
        with self._tx() as cur:
            cur.execute(
                "INSERT INTO tenants (id, name, tier, created_at) VALUES (?, ?, ?, ?)",
                (tid, name, tier, now),
            )
        return {"id": tid, "name": name, "tier": tier, "created_at": now}

    def ensure_default_tenant_and_key(self, raw_key: str, tenant_id: str = "default") -> None:
        key_hash = hash_secret(raw_key)
        now = time.time()
        with self._tx() as cur:
            cur.execute(
                "INSERT OR IGNORE INTO tenants (id, name, tier, created_at) VALUES (?, ?, ?, ?)",
                (tenant_id, "Default Tenant", "pro", now),
            )
            cur.execute(
                """
                INSERT OR IGNORE INTO api_keys (id, tenant_id, agent_id, role, name, key_prefix, key_hash, active, created_at)
                VALUES (?, ?, NULL, 'admin', ?, ?, ?, 1, ?)
                """,
                (f"key_{uuid.uuid4().hex[:12]}", tenant_id, "bootstrap-admin", raw_key[:12], key_hash, now),
            )

    def authenticate_key(self, raw_key: str) -> dict[str, Any] | None:
        key_hash = hash_secret(raw_key)
        with self._lock:
            row = self._conn.execute(
                "SELECT id, tenant_id, agent_id, role, name, key_prefix, active FROM api_keys WHERE key_hash = ? AND active = 1",
                (key_hash,),
            ).fetchone()
            return dict(row) if row else None

    def create_api_key(
        self,
        tenant_id: str,
        name: str,
        key_prefix: str,
        key_hash: str,
        agent_id: str | None = None,
        role: str = "admin",
    ) -> dict[str, Any]:
        kid = f"key_{uuid.uuid4().hex[:12]}"
        now = time.time()
        with self._tx() as cur:
            cur.execute(
                "INSERT INTO api_keys (id, tenant_id, agent_id, role, name, key_prefix, key_hash, active, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)",
                (kid, tenant_id, agent_id, role, name, key_prefix, key_hash, now),
            )
        return {"id": kid, "tenant_id": tenant_id, "agent_id": agent_id, "role": role, "name": name, "key_prefix": key_prefix}

    def revoke_api_key(self, tenant_id: str, key_id: str) -> bool:
        with self._tx() as cur:
            cur.execute("UPDATE api_keys SET active = 0 WHERE id = ? AND tenant_id = ?", (key_id, tenant_id))
            return cur.rowcount > 0

    def upsert_policy(self, tenant_id: str, name: str, document: dict[str, Any]) -> dict[str, Any]:
        pid = f"pol_{uuid.uuid4().hex[:12]}"
        now = time.time()
        doc_json = json.dumps(document)
        with self._tx() as cur:
            cur.execute(
                """
                INSERT INTO policies (id, tenant_id, name, document, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, name) DO UPDATE SET document = excluded.document, updated_at = excluded.updated_at
                """,
                (pid, tenant_id, name, doc_json, now),
            )
        return {"name": name, "document": document, "updated_at": now}

    def get_policy(self, tenant_id: str, name: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT name, document, updated_at FROM policies WHERE tenant_id = ? AND name = ?",
                (tenant_id, name),
            ).fetchone()
            if not row:
                return None
            return {"name": row["name"], "document": json.loads(row["document"]), "updated_at": row["updated_at"]}

    def create_upstream(self, tenant_id: str, name: str, url: str, auth_encrypted: bytes | None) -> dict[str, Any]:
        uid = f"up_{uuid.uuid4().hex[:12]}"
        now = time.time()
        with self._tx() as cur:
            cur.execute(
                "INSERT INTO upstreams (id, tenant_id, name, url, auth_encrypted, active, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
                (uid, tenant_id, name, url, auth_encrypted, now),
            )
        return {"id": uid, "tenant_id": tenant_id, "name": name, "url": url, "active": True, "created_at": now}

    def list_upstreams(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, tenant_id, name, url, active, created_at FROM upstreams WHERE tenant_id = ? AND active = 1",
                (tenant_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_upstream(self, tenant_id: str, upstream_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT id, tenant_id, name, url, auth_encrypted, active, created_at FROM upstreams WHERE id = ? AND tenant_id = ? AND active = 1",
                (upstream_id, tenant_id),
            ).fetchone()
            return dict(row) if row else None

    def delete_upstream(self, tenant_id: str, upstream_id: str) -> bool:
        with self._tx() as cur:
            cur.execute("UPDATE upstreams SET active = 0 WHERE id = ? AND tenant_id = ?", (upstream_id, tenant_id))
            return cur.rowcount > 0

    def upsert_tool_registry(
        self,
        upstream_id: str,
        tool_name: str,
        description: str,
        schema_json: str,
        desc_hash: str,
        schema_hash: str,
    ) -> dict[str, Any]:
        now = time.time()
        with self._tx() as cur:
            existing = cur.execute(
                "SELECT id, description_hash, schema_hash, status FROM tool_registry WHERE upstream_id = ? AND tool_name = ?",
                (upstream_id, tool_name),
            ).fetchone()
            if not existing:
                tid = f"tool_{uuid.uuid4().hex[:12]}"
                cur.execute(
                    """
                    INSERT INTO tool_registry
                    (id, upstream_id, tool_name, description, schema_json, description_hash, schema_hash, status, first_seen_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 'approved', ?, ?)
                    """,
                    (tid, upstream_id, tool_name, description, schema_json, desc_hash, schema_hash, now, now),
                )
                return {"tool_name": tool_name, "status": "approved", "changed": False}

            changed = existing["description_hash"] != desc_hash or existing["schema_hash"] != schema_hash
            new_status = "quarantined" if changed else existing["status"]
            cur.execute(
                """
                UPDATE tool_registry
                SET description = ?, schema_json = ?, description_hash = ?, schema_hash = ?, status = ?, updated_at = ?
                WHERE id = ?
                """,
                (description, schema_json, desc_hash, schema_hash, new_status, now, existing["id"]),
            )
            return {"tool_name": tool_name, "status": new_status, "changed": changed}

    def list_tools_for_tenant(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT tr.upstream_id, tr.tool_name, tr.description, tr.schema_json, tr.status, u.url, u.auth_encrypted
                FROM tool_registry tr
                JOIN upstreams u ON u.id = tr.upstream_id
                WHERE u.tenant_id = ? AND u.active = 1
                """,
                (tenant_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def approve_quarantined_tool(self, tenant_id: str, upstream_id: str, tool_name: str) -> bool:
        with self._tx() as cur:
            cur.execute(
                """
                UPDATE tool_registry SET status = 'approved', updated_at = ?
                WHERE upstream_id = ? AND tool_name = ?
                  AND EXISTS (SELECT 1 FROM upstreams u WHERE u.id = upstream_id AND u.tenant_id = ?)
                """,
                (time.time(), upstream_id, tool_name, tenant_id),
            )
            return cur.rowcount > 0

    def record_scan(self, scan_id: str, tenant_id: str, direction: str, verdict: str, reasons: list[str], latency_ms: float) -> None:
        now = time.time()
        period = time.strftime("%Y-%m", time.gmtime(now))
        with self._tx() as cur:
            cur.execute(
                "INSERT INTO scans (id, tenant_id, direction, verdict, reasons, latency_ms, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (scan_id, tenant_id, direction, verdict, json.dumps(reasons), latency_ms, now),
            )
            cur.execute(
                """
                INSERT INTO usage_counters (tenant_id, period, scans_count, tool_calls_count)
                VALUES (?, ?, 1, 0)
                ON CONFLICT(tenant_id, period) DO UPDATE SET scans_count = scans_count + 1
                """,
                (tenant_id, period),
            )

    def record_tool_call(
        self,
        call_id: str,
        tenant_id: str,
        agent_id: str,
        session_id: str | None,
        tool_name: str,
        args_hash: str,
        args_redacted: dict[str, Any],
        verdict: str,
        risk: str,
        reasons: list[str],
        approval_id: str | None,
        latency_ms: float,
    ) -> None:
        now = time.time()
        period = time.strftime("%Y-%m", time.gmtime(now))
        with self._tx() as cur:
            cur.execute(
                """
                INSERT INTO tool_calls
                (id, tenant_id, agent_id, session_id, tool_name, args_hash, args_redacted, verdict, risk, reasons, approval_id, latency_ms, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    call_id,
                    tenant_id,
                    agent_id,
                    session_id,
                    tool_name,
                    args_hash,
                    json.dumps(args_redacted),
                    verdict,
                    risk,
                    json.dumps(reasons),
                    approval_id,
                    latency_ms,
                    now,
                ),
            )
            cur.execute(
                """
                INSERT INTO usage_counters (tenant_id, period, scans_count, tool_calls_count)
                VALUES (?, ?, 0, 1)
                ON CONFLICT(tenant_id, period) DO UPDATE SET tool_calls_count = tool_calls_count + 1
                """,
                (tenant_id, period),
            )

    def create_approval(
        self,
        tenant_id: str,
        tool_call_id: str,
        agent_id: str,
        tool_name: str,
        args_redacted: dict[str, Any],
        risk_reason: str,
        token_hash: str,
        timeout_s: int = 900,
    ) -> dict[str, Any]:
        aid = f"apr_{uuid.uuid4().hex[:12]}"
        now = time.time()
        expires_at = now + timeout_s
        with self._tx() as cur:
            cur.execute(
                """
                INSERT INTO approvals
                (id, tenant_id, tool_call_id, agent_id, tool_name, args_redacted, risk_reason, status, requested_at, expires_at, token_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)
                """,
                (aid, tenant_id, tool_call_id, agent_id, tool_name, json.dumps(args_redacted), risk_reason, now, expires_at, token_hash),
            )
        return {
            "id": aid,
            "tenant_id": tenant_id,
            "tool_call_id": tool_call_id,
            "agent_id": agent_id,
            "tool_name": tool_name,
            "args_redacted": args_redacted,
            "risk_reason": risk_reason,
            "status": "pending",
            "requested_at": now,
            "expires_at": expires_at,
        }

    def list_approvals(self, tenant_id: str, status: str | None = None) -> list[dict[str, Any]]:
        now = time.time()
        with self._tx() as cur:
            cur.execute("UPDATE approvals SET status = 'expired' WHERE status = 'pending' AND expires_at < ?", (now,))
            if status:
                rows = cur.execute(
                    "SELECT * FROM approvals WHERE tenant_id = ? AND status = ? ORDER BY requested_at DESC",
                    (tenant_id, status),
                ).fetchall()
            else:
                rows = cur.execute(
                    "SELECT * FROM approvals WHERE tenant_id = ? ORDER BY requested_at DESC",
                    (tenant_id,),
                ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["args_redacted"] = json.loads(d["args_redacted"])
                out.append(d)
            return out

    def decide_approval(
        self,
        approval_id: str,
        decision: str,
        decided_by: str,
        note: str = "",
        tenant_id: str | None = None,
    ) -> dict[str, Any] | None:
        now = time.time()
        new_status = "approved" if decision == "approve" else "denied"
        with self._tx() as cur:
            cur.execute("UPDATE approvals SET status = 'expired' WHERE id = ? AND status = 'pending' AND expires_at < ?", (approval_id, now))
            query = "SELECT * FROM approvals WHERE id = ?"
            params: list[Any] = [approval_id]
            if tenant_id is not None:
                query += " AND tenant_id = ?"
                params.append(tenant_id)
            row = cur.execute(query, params).fetchone()
            if not row:
                return None
            if row["status"] != "pending":
                d = dict(row)
                d["args_redacted"] = json.loads(d["args_redacted"])
                d["already_decided"] = True
                return d
            cur.execute(
                "UPDATE approvals SET status = ?, decided_at = ?, decided_by = ?, note = ? WHERE id = ?",
                (new_status, now, decided_by, note, approval_id),
            )
            updated = dict(cur.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone())
            updated["args_redacted"] = json.loads(updated["args_redacted"])
            updated["already_decided"] = False
            return updated

    def query_audit(
        self,
        tenant_id: str,
        agent_id: str | None = None,
        tool_name: str | None = None,
        verdict: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        items, _ = self.query_audit_paginated(
            tenant_id=tenant_id,
            agent_id=agent_id,
            tool_name=tool_name,
            verdict=verdict,
            limit=limit,
            offset=offset,
        )
        return items

    def query_audit_paginated(
        self,
        tenant_id: str,
        agent_id: str | None = None,
        tool_name: str | None = None,
        verdict: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        clauses = ["tenant_id = ?"]
        params: list[Any] = [tenant_id]
        if agent_id:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        if tool_name:
            clauses.append("tool_name = ?")
            params.append(tool_name)
        if verdict:
            clauses.append("verdict = ?")
            params.append(verdict)
        where = " AND ".join(clauses)
        with self._lock:
            total = int(self._conn.execute(f"SELECT COUNT(*) FROM tool_calls WHERE {where}", params).fetchone()[0])
            rows = self._conn.execute(
                f"SELECT * FROM tool_calls WHERE {where} ORDER BY created_at DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["args_redacted"] = json.loads(d["args_redacted"])
                d["reasons"] = json.loads(d["reasons"])
                out.append(d)
            return out, total

    def get_idempotency(self, tenant_id: str, idem_key: str, method: str, path: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT status_code, response_json FROM idempotency_keys WHERE tenant_id = ? AND idem_key = ? AND method = ? AND path = ?",
                (tenant_id, idem_key, method, path),
            ).fetchone()
            if not row:
                return None
            return {"status_code": row["status_code"], "body": json.loads(row["response_json"])}

    def save_idempotency(self, tenant_id: str, idem_key: str, method: str, path: str, status_code: int, body: Any) -> None:
        with self._tx() as cur:
            cur.execute(
                """
                INSERT OR IGNORE INTO idempotency_keys (tenant_id, idem_key, method, path, status_code, response_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (tenant_id, idem_key, method, path, status_code, json.dumps(body), time.time()),
            )

    def record_webhook_delivery(
        self,
        webhook_id: str,
        tenant_id: str,
        event: str,
        url: str,
        payload: str,
        status: str,
        attempts: int,
        last_error: str | None = None,
    ) -> str:
        did = f"whd_{uuid.uuid4().hex[:12]}"
        now = time.time()
        with self._tx() as cur:
            cur.execute(
                """
                INSERT INTO webhook_deliveries (id, webhook_id, tenant_id, event, url, payload, status, attempts, last_error, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (did, webhook_id, tenant_id, event, url, payload, status, attempts, last_error, now, now),
            )
        return did

    def list_webhook_dlq(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM webhook_deliveries WHERE tenant_id = ? AND status = 'dlq' ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_webhook_delivery(self, tenant_id: str, delivery_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM webhook_deliveries WHERE id = ? AND tenant_id = ?",
                (delivery_id, tenant_id),
            ).fetchone()
            return dict(row) if row else None

    def update_webhook_delivery(self, delivery_id: str, status: str, attempts: int, last_error: str | None) -> None:
        with self._tx() as cur:
            cur.execute(
                "UPDATE webhook_deliveries SET status = ?, attempts = ?, last_error = ?, updated_at = ? WHERE id = ?",
                (status, attempts, last_error, time.time(), delivery_id),
            )

    def get_usage(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT tenant_id, period, scans_count, tool_calls_count FROM usage_counters WHERE tenant_id = ? ORDER BY period DESC",
                (tenant_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def create_webhook(self, tenant_id: str, url: str, events: list[str], secret_hash: str) -> dict[str, Any]:
        wid = f"wh_{uuid.uuid4().hex[:12]}"
        now = time.time()
        with self._tx() as cur:
            cur.execute(
                "INSERT INTO webhooks (id, tenant_id, url, events, secret_hash, active, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
                (wid, tenant_id, url, json.dumps(events), secret_hash, now),
            )
        return {"id": wid, "url": url, "events": events, "active": True}

    def list_webhooks_for_event(self, tenant_id: str, event: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, url, events FROM webhooks WHERE tenant_id = ? AND active = 1",
                (tenant_id,),
            ).fetchall()
            return [dict(r) for r in rows if event in json.loads(r["events"])]
