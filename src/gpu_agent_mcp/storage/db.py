"""SQLite WAL connection management, transactions, idempotency, leases, and online backup."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable, Iterator

from gpu_agent_mcp.clock import Clock, SystemClock, format_rfc3339, parse_rfc3339
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.storage.migrations import downgrade, get_schema_version, upgrade


def canonical_params_hash(params: dict[str, Any]) -> str:
    canonical = json.dumps(params, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class Database:
    def __init__(self, db_path: Path | str, *, clock: Clock | None = None) -> None:
        self.db_path = Path(db_path)
        self.clock: Clock = clock or SystemClock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    def _ensure_group_rw(self) -> None:
        if os.name == "nt":
            return
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{self.db_path}{suffix}")
            try:
                if p.exists():
                    os.chmod(p, 0o660)
            except OSError:
                pass

    def connect(self) -> sqlite3.Connection:
        if os.name != "nt" and not self.db_path.exists():
            try:
                fd = os.open(str(self.db_path), os.O_CREAT | os.O_RDWR, 0o660)
                os.close(fd)
                os.chmod(self.db_path, 0o660)
            except OSError:
                pass
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=30.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("PRAGMA synchronous = NORMAL")
        self._ensure_group_rw()
        return conn

    def migrate(self, target_version: int | None = None) -> int:
        with self.connect() as conn:
            return upgrade(conn, target_version=target_version, clock=self.clock)

    def rollback(self, target_version: int = 0) -> int:
        with self.connect() as conn:
            return downgrade(conn, target_version=target_version)

    def schema_version(self) -> int:
        with self.connect() as conn:
            return get_schema_version(conn)

    @contextmanager
    def read_conn(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def backup_to(self, dest_path: Path | str) -> Path:
        """Create a consistent SQLite snapshot using the native online backup API."""
        dst = Path(dest_path)
        dst.parent.mkdir(parents=True, exist_ok=True)
        src_conn = self.connect()
        dst_conn = sqlite3.connect(str(dst))
        try:
            src_conn.backup(dst_conn)
            dst_conn.commit()
        finally:
            dst_conn.close()
            src_conn.close()
        return dst

    def idempotent_execute(
        self,
        *,
        principal_id: str,
        tool: str,
        request_id: str,
        params: dict[str, Any],
        creator: Callable[[sqlite3.Connection], tuple[str, dict[str, Any]]],
    ) -> tuple[dict[str, Any], bool]:
        """Atomically deduplicate by (principal_id, tool, request_id) with params hash check.

        Returns (response_dict, replayed).
        """
        if not request_id or len(request_id) > 128:
            raise AppError(
                ErrorCode.INVALID_INPUT,
                "request_id must be a non-empty string up to 128 characters",
                http_status=400,
            )
        p_hash = canonical_params_hash(params)
        with self.transaction() as conn:
            row = conn.execute(
                """
                SELECT params_hash, response_json
                FROM requests
                WHERE principal_id = ? AND tool = ? AND request_id = ?
                """,
                (principal_id, tool, request_id),
            ).fetchone()
            if row is not None:
                if row["params_hash"] != p_hash:
                    raise AppError(
                        ErrorCode.IDEMPOTENCY_CONFLICT,
                        "request_id already used with different parameters",
                        http_status=409,
                    )
                return json.loads(row["response_json"]), True

            target_id, response = creator(conn)
            conn.execute(
                """
                INSERT INTO requests(
                    principal_id, tool, request_id, params_hash, target_id, response_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    principal_id,
                    tool,
                    request_id,
                    p_hash,
                    target_id,
                    json.dumps(response, separators=(",", ":"), ensure_ascii=False),
                    self.clock.now_iso(),
                ),
            )
            return response, False

    def acquire_lease(self, lease_key: str, owner_id: str, ttl_s: int = 90) -> int | None:
        """Acquire or take over an expired lease, incrementing fencing generation."""
        now = self.clock.now()
        now_iso = format_rfc3339(now)
        expires_iso = format_rfc3339(now + timedelta(seconds=ttl_s))
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT owner_id, generation, expires_at FROM leases WHERE lease_key = ?",
                (lease_key,),
            ).fetchone()
            if row is None:
                conn.execute(
                    """
                    INSERT INTO leases(lease_key, owner_id, generation, acquired_at, heartbeat_at, expires_at)
                    VALUES (?, ?, 1, ?, ?, ?)
                    """,
                    (lease_key, owner_id, now_iso, now_iso, expires_iso),
                )
                return 1
            if row["owner_id"] == owner_id or parse_rfc3339(row["expires_at"]) <= now:
                new_gen = int(row["generation"]) + 1
                conn.execute(
                    """
                    UPDATE leases
                    SET owner_id = ?, generation = ?, acquired_at = ?, heartbeat_at = ?, expires_at = ?
                    WHERE lease_key = ?
                    """,
                    (owner_id, new_gen, now_iso, now_iso, expires_iso, lease_key),
                )
                return new_gen
            return None

    def renew_lease(self, lease_key: str, owner_id: str, generation: int, ttl_s: int = 90) -> bool:
        """Renew an active lease only if owner and fencing generation still match."""
        now = self.clock.now()
        now_iso = format_rfc3339(now)
        expires_iso = format_rfc3339(now + timedelta(seconds=ttl_s))
        with self.transaction() as conn:
            cur = conn.execute(
                """
                UPDATE leases
                SET heartbeat_at = ?, expires_at = ?
                WHERE lease_key = ? AND owner_id = ? AND generation = ?
                """,
                (now_iso, expires_iso, lease_key, owner_id, generation),
            )
            return cur.rowcount == 1

    def check_lease(self, lease_key: str, owner_id: str, generation: int) -> bool:
        now = self.clock.now()
        with self.read_conn() as conn:
            row = conn.execute(
                "SELECT owner_id, generation, expires_at FROM leases WHERE lease_key = ?",
                (lease_key,),
            ).fetchone()
            if row is None:
                return False
            return (
                row["owner_id"] == owner_id
                and int(row["generation"]) == generation
                and parse_rfc3339(row["expires_at"]) > now
            )
