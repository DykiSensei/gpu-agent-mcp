"""Append-only audit logging with strict automatic secret redaction."""

from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

from gpu_agent_mcp.storage.db import Database

_SENSITIVE_KEY_SUBSTRINGS = (
    "token",
    "secret",
    "password",
    "authorization",
    "api_key",
    "apikey",
    "x-api-key",
    "cookie",
    "approval_url",
    "ticket",
    "proxy",
    "credential",
)

_SECRET_PATTERNS = (
    re.compile(r"gpu_kid_[0-9a-f]{12}\.[A-Za-z0-9_-]{16,}"),
    re.compile(r"gam_(?:at|rt)_[A-Za-z0-9_-]{16,}"),
    re.compile(r"o(?:ac|cs)_[A-Za-z0-9_-]{16,}"),
    re.compile(r"ya29\.[A-Za-z0-9._-]{16,}"),
    re.compile(r"1//[A-Za-z0-9._-]{16,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{12,}"),
)


def redact_text(value: str) -> str:
    out = value
    for pat in _SECRET_PATTERNS:
        out = pat.sub("<REDACTED>", out)
    return out


def redact_object(value: Any, *, key_hint: str = "") -> Any:
    if any(s in key_hint.lower() for s in _SENSITIVE_KEY_SUBSTRINGS):
        return "<REDACTED>"
    if isinstance(value, dict):
        return {str(k): redact_object(v, key_hint=str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_object(v) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


class AuditLogger:
    def __init__(self, db: Database) -> None:
        self.db = db

    def record(
        self,
        *,
        trace_id: str,
        action: str,
        resource_type: str,
        outcome: str,
        principal_id: str | None = None,
        key_id: str | None = None,
        resource_id: str | None = None,
        detail: dict[str, Any] | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> None:
        safe_detail = redact_object(detail or {})
        detail_json = json.dumps(safe_detail, separators=(",", ":"), ensure_ascii=False)
        params = (
            trace_id,
            principal_id,
            key_id,
            action,
            resource_type,
            resource_id,
            outcome,
            detail_json,
            self.db.clock.now_iso(),
        )
        sql = """
            INSERT INTO audit_events(
                trace_id, principal_id, key_id, action, resource_type,
                resource_id, outcome, detail_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        if conn is not None:
            conn.execute(sql, params)
        else:
            with self.db.transaction() as tx:
                tx.execute(sql, params)
