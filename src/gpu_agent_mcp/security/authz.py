"""Identity management, API key authentication, workspace ACL, and per-object authz."""

from __future__ import annotations

import json
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from gpu_agent_mcp.clock import format_rfc3339, parse_rfc3339
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.security.audit import AuditLogger
from gpu_agent_mcp.security.keys import generate_api_key, hash_api_key, parse_key_id, verify_api_key
from gpu_agent_mcp.storage.db import Database

DEFAULT_BOT_SCOPES: list[str] = [
    "usage:read",
    "budget:request",
    "session:read",
    "session:write",
    "session:stop",
    "session:execute",
    "job:read",
    "job:write",
    "job:cancel",
    "file:read",
    "file:write",
    "file:delete",
]

ROLE_READ_ALLOWED = frozenset({"owner", "contributor", "reader"})
ROLE_WRITE_ALLOWED = frozenset({"owner", "contributor"})


@dataclass(frozen=True)
class AuthContext:
    principal_id: str
    principal_name: str
    key_id: str
    auth_method: str
    principal_scopes: frozenset[str]
    credential_scopes: frozenset[str]
    effective_scopes: frozenset[str]
    client_ip: str
    trace_id: str


class IdentityService:
    def __init__(self, db: Database, *, hmac_secret: str, audit: AuditLogger | None = None) -> None:
        self.db = db
        self.hmac_secret = hmac_secret
        self.audit = audit or AuditLogger(db)

    def create_principal(
        self,
        *,
        name: str,
        scopes: list[str] | None = None,
        trace_id: str = "admin",
    ) -> dict[str, Any]:
        clean = name.strip()
        if not clean or "/" in clean or " " in clean:
            raise AppError(ErrorCode.INVALID_INPUT, "Invalid principal name", http_status=400)
        pid = f"bot_{secrets.token_hex(6)}"
        ws_id = f"ws_{secrets.token_hex(6)}"
        grant_id = f"gr_{secrets.token_hex(6)}"
        now_iso = self.db.clock.now_iso()
        scope_list = sorted(set(DEFAULT_BOT_SCOPES if scopes is None else scopes))

        with self.db.transaction() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO principals(principal_id, name, status, default_scopes, created_at)
                    VALUES (?, ?, 'active', ?, ?)
                    """,
                    (pid, clean, json.dumps(scope_list), now_iso),
                )
            except sqlite3.IntegrityError as exc:
                raise AppError(
                    ErrorCode.CONFLICT, f"Principal '{clean}' already exists", http_status=409
                ) from exc

            conn.execute(
                """
                INSERT INTO workspaces(workspace_id, slug, kind, owner_principal_id, created_at)
                VALUES (?, ?, 'private', ?, ?)
                """,
                (ws_id, f"private/{clean}", pid, now_iso),
            )
            conn.execute(
                """
                INSERT INTO workspace_grants(
                    grant_id, workspace_id, principal_id, role, extra_scopes, created_at
                ) VALUES (?, ?, ?, 'owner', '[]', ?)
                """,
                (grant_id, ws_id, pid, now_iso),
            )
            self.audit.record(
                trace_id=trace_id,
                action="principal.create",
                resource_type="principal",
                resource_id=pid,
                outcome="ok",
                detail={"name": clean, "private_workspace_id": ws_id},
                conn=conn,
            )
        return {
            "principal_id": pid,
            "name": clean,
            "private_workspace_id": ws_id,
            "private_workspace_slug": f"private/{clean}",
            "scopes": scope_list,
        }

    def get_principal_by_name(self, name: str) -> dict[str, Any] | None:
        with self.db.read_conn() as conn:
            row = conn.execute("SELECT * FROM principals WHERE name = ?", (name,)).fetchone()
            return dict(row) if row else None

    def list_principals(self) -> list[dict[str, Any]]:
        with self.db.read_conn() as conn:
            rows = conn.execute("SELECT * FROM principals ORDER BY created_at ASC").fetchall()
            return [dict(r) for r in rows]

    def disable_principal(self, principal_id: str, *, trace_id: str = "admin") -> None:
        now_iso = self.db.clock.now_iso()
        with self.db.transaction() as conn:
            cur = conn.execute(
                "UPDATE principals SET status = 'disabled', disabled_at = ? WHERE principal_id = ?",
                (now_iso, principal_id),
            )
            if cur.rowcount == 0:
                raise AppError(ErrorCode.NOT_FOUND, "Principal not found", http_status=404)
            # Immediately revoke active tickets and OAuth sessions if tables exist
            for stmt in (
                "UPDATE download_tickets SET revoked_at = COALESCE(revoked_at, ?) WHERE principal_id = ?",
                "UPDATE upload_tickets SET revoked_at = COALESCE(revoked_at, ?) WHERE principal_id = ?",
                "UPDATE oauth_token_families SET revoked_at = COALESCE(revoked_at, ?), revoked_reason = COALESCE(revoked_reason, 'principal_disabled') WHERE principal_id = ?",
                "UPDATE oauth_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE principal_id = ?",
            ):
                try:
                    conn.execute(stmt, (now_iso, principal_id))
                except sqlite3.OperationalError:
                    pass
            self.audit.record(
                trace_id=trace_id,
                action="principal.disable",
                resource_type="principal",
                resource_id=principal_id,
                outcome="ok",
                conn=conn,
            )

    def create_api_key(
        self,
        *,
        principal_id: str,
        label: str = "",
        scopes: list[str] | None = None,
        expires_in_days: int | None = None,
        ip_allowlist: list[str] | None = None,
        trace_id: str = "admin",
    ) -> dict[str, Any]:
        key_id, plaintext = generate_api_key()
        digest = hash_api_key(plaintext, self.hmac_secret)
        now = self.db.clock.now()
        now_iso = format_rfc3339(now)
        expires_iso = (
            format_rfc3339(now + timedelta(days=expires_in_days))
            if expires_in_days is not None
            else None
        )
        with self.db.transaction() as conn:
            p = conn.execute(
                "SELECT default_scopes, status FROM principals WHERE principal_id = ?",
                (principal_id,),
            ).fetchone()
            if p is None:
                raise AppError(ErrorCode.NOT_FOUND, "Principal not found", http_status=404)
            if p["status"] != "active":
                raise AppError(ErrorCode.FORBIDDEN, "Principal is disabled", http_status=403)
            key_scopes = sorted(set(json.loads(p["default_scopes"]) if scopes is None else scopes))
            conn.execute(
                """
                INSERT INTO api_keys(
                    key_id, principal_id, key_hash, label, scopes, ip_allowlist, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    key_id,
                    principal_id,
                    digest,
                    label,
                    json.dumps(key_scopes),
                    json.dumps(ip_allowlist or []),
                    now_iso,
                    expires_iso,
                ),
            )
            self.audit.record(
                trace_id=trace_id,
                principal_id=principal_id,
                key_id=key_id,
                action="api_key.create",
                resource_type="api_key",
                resource_id=key_id,
                outcome="ok",
                detail={"label": label, "expires_at": expires_iso},
                conn=conn,
            )
        return {
            "key_id": key_id,
            "api_key": plaintext,
            "principal_id": principal_id,
            "label": label,
            "scopes": key_scopes,
            "expires_at": expires_iso,
        }

    def list_api_keys(self, principal_id: str | None = None) -> list[dict[str, Any]]:
        with self.db.read_conn() as conn:
            if principal_id:
                rows = conn.execute(
                    """
                    SELECT key_id, principal_id, label, scopes, ip_allowlist,
                           created_at, expires_at, revoked_at, last_used_at
                    FROM api_keys WHERE principal_id = ? ORDER BY created_at ASC
                    """,
                    (principal_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT key_id, principal_id, label, scopes, ip_allowlist,
                           created_at, expires_at, revoked_at, last_used_at
                    FROM api_keys ORDER BY created_at ASC
                    """
                ).fetchall()
            return [dict(r) for r in rows]

    def revoke_api_key(self, key_id: str, *, trace_id: str = "admin") -> None:
        now_iso = self.db.clock.now_iso()
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT principal_id, revoked_at FROM api_keys WHERE key_id = ?", (key_id,)
            ).fetchone()
            if row is None:
                raise AppError(ErrorCode.NOT_FOUND, "API key not found", http_status=404)
            conn.execute(
                "UPDATE api_keys SET revoked_at = COALESCE(revoked_at, ?) WHERE key_id = ?",
                (now_iso, key_id),
            )
            self.audit.record(
                trace_id=trace_id,
                principal_id=row["principal_id"],
                key_id=key_id,
                action="api_key.revoke",
                resource_type="api_key",
                resource_id=key_id,
                outcome="ok",
                conn=conn,
            )

    def authenticate_api_key(
        self,
        raw_key: str,
        *,
        client_ip: str = "127.0.0.1",
        trace_id: str = "",
    ) -> AuthContext:
        key_id = parse_key_id(raw_key)
        if not key_id:
            self.audit.record(
                trace_id=trace_id,
                action="auth.api_key",
                resource_type="api_key",
                outcome="denied_malformed",
                detail={"client_ip": client_ip},
            )
            raise AppError(ErrorCode.AUTH_REQUIRED, "Invalid API key", http_status=401)

        with self.db.transaction() as conn:
            row = conn.execute(
                """
                SELECT k.key_id, k.principal_id, k.key_hash, k.scopes AS key_scopes,
                       k.ip_allowlist, k.expires_at, k.revoked_at,
                       p.name AS principal_name, p.status AS principal_status,
                       p.default_scopes AS principal_scopes
                FROM api_keys k
                JOIN principals p ON p.principal_id = k.principal_id
                WHERE k.key_id = ?
                """,
                (key_id,),
            ).fetchone()
            if row is None or not verify_api_key(raw_key, row["key_hash"], self.hmac_secret):
                self.audit.record(
                    trace_id=trace_id,
                    key_id=key_id,
                    action="auth.api_key",
                    resource_type="api_key",
                    resource_id=key_id,
                    outcome="denied_invalid",
                    detail={"client_ip": client_ip},
                    conn=conn,
                )
                raise AppError(ErrorCode.AUTH_REQUIRED, "Invalid API key", http_status=401)

            now = self.db.clock.now()
            if row["revoked_at"] is not None:
                self.audit.record(
                    trace_id=trace_id,
                    principal_id=row["principal_id"],
                    key_id=key_id,
                    action="auth.api_key",
                    resource_type="api_key",
                    resource_id=key_id,
                    outcome="denied_revoked",
                    conn=conn,
                )
                raise AppError(ErrorCode.AUTH_REQUIRED, "API key has been revoked", http_status=401)

            if row["expires_at"] is not None and parse_rfc3339(row["expires_at"]) <= now:
                self.audit.record(
                    trace_id=trace_id,
                    principal_id=row["principal_id"],
                    key_id=key_id,
                    action="auth.api_key",
                    resource_type="api_key",
                    resource_id=key_id,
                    outcome="denied_expired",
                    conn=conn,
                )
                raise AppError(ErrorCode.AUTH_REQUIRED, "API key has expired", http_status=401)

            if row["principal_status"] != "active":
                self.audit.record(
                    trace_id=trace_id,
                    principal_id=row["principal_id"],
                    key_id=key_id,
                    action="auth.api_key",
                    resource_type="principal",
                    resource_id=row["principal_id"],
                    outcome="denied_disabled",
                    conn=conn,
                )
                raise AppError(ErrorCode.AUTH_REQUIRED, "Principal is disabled", http_status=401)

            allowlist = json.loads(row["ip_allowlist"])
            if allowlist and client_ip not in allowlist:
                self.audit.record(
                    trace_id=trace_id,
                    principal_id=row["principal_id"],
                    key_id=key_id,
                    action="auth.api_key",
                    resource_type="api_key",
                    resource_id=key_id,
                    outcome="denied_ip",
                    detail={"client_ip": client_ip},
                    conn=conn,
                )
                raise AppError(ErrorCode.FORBIDDEN, "Client IP not permitted for key", http_status=403)

            conn.execute(
                "UPDATE api_keys SET last_used_at = ? WHERE key_id = ?",
                (format_rfc3339(now), key_id),
            )

        p_scopes = frozenset(json.loads(row["principal_scopes"]))
        k_scopes = frozenset(json.loads(row["key_scopes"]))
        return AuthContext(
            principal_id=row["principal_id"],
            principal_name=row["principal_name"],
            key_id=key_id,
            auth_method="api_key",
            principal_scopes=p_scopes,
            credential_scopes=k_scopes,
            effective_scopes=p_scopes & k_scopes,
            client_ip=client_ip,
            trace_id=trace_id,
        )

    def create_project_workspace(
        self,
        *,
        project_slug: str,
        owner_principal_id: str,
        drive_root_folder_id: str | None = None,
        trace_id: str = "admin",
    ) -> dict[str, Any]:
        clean = project_slug.strip().removeprefix("projects/")
        if not clean or "/" in clean or " " in clean:
            raise AppError(ErrorCode.INVALID_INPUT, "Invalid project slug", http_status=400)
        ws_id = f"ws_{secrets.token_hex(6)}"
        grant_id = f"gr_{secrets.token_hex(6)}"
        now_iso = self.db.clock.now_iso()
        full_slug = f"projects/{clean}"
        with self.db.transaction() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO workspaces(
                        workspace_id, slug, kind, owner_principal_id, drive_root_folder_id, created_at
                    ) VALUES (?, ?, 'project', ?, ?, ?)
                    """,
                    (ws_id, full_slug, owner_principal_id, drive_root_folder_id, now_iso),
                )
            except sqlite3.IntegrityError as exc:
                raise AppError(
                    ErrorCode.CONFLICT, f"Workspace '{full_slug}' already exists", http_status=409
                ) from exc
            conn.execute(
                """
                INSERT INTO workspace_grants(
                    grant_id, workspace_id, principal_id, role, extra_scopes, created_at
                ) VALUES (?, ?, ?, 'owner', '[]', ?)
                """,
                (grant_id, ws_id, owner_principal_id, now_iso),
            )
            self.audit.record(
                trace_id=trace_id,
                action="workspace.create_project",
                resource_type="workspace",
                resource_id=ws_id,
                outcome="ok",
                detail={"slug": full_slug, "owner": owner_principal_id},
                conn=conn,
            )
        return {"workspace_id": ws_id, "slug": full_slug, "owner_principal_id": owner_principal_id}

    def grant_workspace_role(
        self,
        *,
        workspace_id: str,
        principal_id: str,
        role: str,
        extra_scopes: list[str] | None = None,
        expires_in_hours: int | None = None,
        trace_id: str = "admin",
    ) -> dict[str, Any]:
        if role not in ("reader", "contributor", "owner"):
            raise AppError(ErrorCode.INVALID_INPUT, f"Invalid workspace role: {role}", http_status=400)
        grant_id = f"gr_{secrets.token_hex(6)}"
        now = self.db.clock.now()
        now_iso = format_rfc3339(now)
        expires_iso = (
            format_rfc3339(now + timedelta(hours=expires_in_hours))
            if expires_in_hours is not None
            else None
        )
        extras = sorted(set(extra_scopes or []))
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO workspace_grants(
                    grant_id, workspace_id, principal_id, role, extra_scopes, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (grant_id, workspace_id, principal_id, role, json.dumps(extras), now_iso, expires_iso),
            )
            self.audit.record(
                trace_id=trace_id,
                action="workspace.grant",
                resource_type="workspace",
                resource_id=workspace_id,
                outcome="ok",
                detail={"principal_id": principal_id, "role": role, "extra_scopes": extras},
                conn=conn,
            )
        return {"grant_id": grant_id, "workspace_id": workspace_id, "principal_id": principal_id, "role": role}

    def revoke_workspace_grants(
        self, *, workspace_id: str, principal_id: str, trace_id: str = "admin"
    ) -> int:
        now_iso = self.db.clock.now_iso()
        with self.db.transaction() as conn:
            cur = conn.execute(
                """
                UPDATE workspace_grants
                SET revoked_at = COALESCE(revoked_at, ?)
                WHERE workspace_id = ? AND principal_id = ? AND revoked_at IS NULL
                """,
                (now_iso, workspace_id, principal_id),
            )
            self.audit.record(
                trace_id=trace_id,
                action="workspace.revoke",
                resource_type="workspace",
                resource_id=workspace_id,
                outcome="ok",
                detail={"principal_id": principal_id, "revoked_count": cur.rowcount},
                conn=conn,
            )
            return cur.rowcount

    def grant_kernel_control(
        self,
        *,
        session_id: str,
        principal_id: str,
        ttl_s: int,
        allow_stop: bool = False,
        trace_id: str = "admin",
    ) -> dict[str, Any]:
        if ttl_s < 1 or ttl_s > 7200:
            raise AppError(ErrorCode.INVALID_INPUT, "ttl_s must be between 1 and 7200", http_status=400)
        grant_id = f"kg_{secrets.token_hex(6)}"
        now = self.db.clock.now()
        scopes = ["kernel:control"] + (["session:stop"] if allow_stop else [])
        expires_iso = format_rfc3339(now + timedelta(seconds=ttl_s))
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO kernel_grants(grant_id, session_id, principal_id, scopes, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (grant_id, session_id, principal_id, json.dumps(scopes), format_rfc3339(now), expires_iso),
            )
            self.audit.record(
                trace_id=trace_id,
                action="kernel.grant",
                resource_type="session",
                resource_id=session_id,
                outcome="ok",
                detail={"principal_id": principal_id, "scopes": scopes, "expires_at": expires_iso},
                conn=conn,
            )
        return {"grant_id": grant_id, "session_id": session_id, "scopes": scopes, "expires_at": expires_iso}

    def revoke_kernel_grants(
        self, *, session_id: str, principal_id: str, trace_id: str = "admin"
    ) -> int:
        now_iso = self.db.clock.now_iso()
        with self.db.transaction() as conn:
            cur = conn.execute(
                """
                UPDATE kernel_grants
                SET revoked_at = COALESCE(revoked_at, ?)
                WHERE session_id = ? AND principal_id = ? AND revoked_at IS NULL
                """,
                (now_iso, session_id, principal_id),
            )
            self.audit.record(
                trace_id=trace_id,
                action="kernel.revoke",
                resource_type="session",
                resource_id=session_id,
                outcome="ok",
                detail={"principal_id": principal_id, "revoked_count": cur.rowcount},
                conn=conn,
            )
            return cur.rowcount


class Authorizer:
    """Per-object live authorization checks (never trusts cached/stale membership)."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def require_scope(self, auth: AuthContext, scope: str) -> None:
        if scope not in auth.effective_scopes:
            raise AppError(
                ErrorCode.FORBIDDEN,
                f"Missing required permission scope: {scope}",
                http_status=403,
            )

    def _active_workspace_grants(
        self, conn: sqlite3.Connection, workspace_id: str, principal_id: str
    ) -> tuple[set[str], set[str]]:
        now = self.db.clock.now()
        rows = conn.execute(
            """
            SELECT role, extra_scopes, expires_at
            FROM workspace_grants
            WHERE workspace_id = ? AND principal_id = ? AND revoked_at IS NULL
            """,
            (workspace_id, principal_id),
        ).fetchall()
        roles: set[str] = set()
        extras: set[str] = set()
        for r in rows:
            if r["expires_at"] is not None and parse_rfc3339(r["expires_at"]) <= now:
                continue
            roles.add(r["role"])
            extras.update(json.loads(r["extra_scopes"]))
        return roles, extras

    def visible_workspace_ids(self, auth: AuthContext) -> set[str]:
        now = self.db.clock.now()
        with self.db.read_conn() as conn:
            rows = conn.execute(
                """
                SELECT workspace_id, expires_at
                FROM workspace_grants
                WHERE principal_id = ? AND revoked_at IS NULL
                """,
                (auth.principal_id,),
            ).fetchall()
        out: set[str] = set()
        for r in rows:
            if r["expires_at"] is None or parse_rfc3339(r["expires_at"]) > now:
                out.add(r["workspace_id"])
        return out

    def check_workspace_access(
        self, auth: AuthContext, workspace_id: str, *, need_write: bool = False
    ) -> tuple[dict[str, Any], set[str], set[str]]:
        with self.db.read_conn() as conn:
            ws = conn.execute(
                "SELECT * FROM workspaces WHERE workspace_id = ?", (workspace_id,)
            ).fetchone()
            if ws is None:
                raise AppError(ErrorCode.NOT_FOUND, "Workspace not found", http_status=404)
            roles, extras = self._active_workspace_grants(conn, workspace_id, auth.principal_id)
            if not roles:
                # Cross-space ID guessing uniformly returns 404
                raise AppError(ErrorCode.NOT_FOUND, "Workspace not found", http_status=404)
            if need_write and not (roles & ROLE_WRITE_ALLOWED):
                raise AppError(
                    ErrorCode.FORBIDDEN,
                    "Write access to workspace requires contributor or owner role",
                    http_status=403,
                )
            return dict(ws), roles, extras

    def check_job_access(
        self,
        auth: AuthContext,
        job_id: str,
        *,
        need_shared_logs: bool = False,
        need_cancel: bool = False,
    ) -> dict[str, Any]:
        self.require_scope(auth, "job:cancel" if need_cancel else "job:read")
        with self.db.read_conn() as conn:
            job = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            if job is None:
                raise AppError(ErrorCode.NOT_FOUND, "Job not found", http_status=404)
            roles, extras = self._active_workspace_grants(conn, job["workspace_id"], auth.principal_id)
            if not roles:
                raise AppError(ErrorCode.NOT_FOUND, "Job not found", http_status=404)

            is_owner = job["owner_principal_id"] == auth.principal_id
            if not is_owner:
                if need_shared_logs and "logs:shared" not in (extras | auth.effective_scopes):
                    raise AppError(
                        ErrorCode.FORBIDDEN,
                        "Reading another bot's job logs requires explicit logs:shared grant",
                        http_status=403,
                    )
                if need_cancel and "cancel:shared" not in (extras | auth.effective_scopes):
                    raise AppError(
                        ErrorCode.FORBIDDEN,
                        "Cancelling another bot's job requires explicit cancel:shared grant",
                        http_status=403,
                    )
            return dict(job)

    def check_session_access(
        self,
        auth: AuthContext,
        session_id: str,
        *,
        need_kernel_control: bool = False,
        need_stop: bool = False,
    ) -> dict[str, Any]:
        self.require_scope(auth, "session:read")
        now = self.db.clock.now()
        with self.db.read_conn() as conn:
            sess = conn.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
            if sess is None:
                raise AppError(ErrorCode.NOT_FOUND, "Session not found", http_status=404)
            roles, _ = self._active_workspace_grants(conn, sess["workspace_id"], auth.principal_id)
            if not roles:
                raise AppError(ErrorCode.NOT_FOUND, "Session not found", http_status=404)

            is_owner = sess["owner_principal_id"] == auth.principal_id
            if is_owner:
                if need_kernel_control:
                    self.require_scope(auth, "session:execute")
                if need_stop:
                    self.require_scope(auth, "session:stop")
                return dict(sess)

            # Non-owner: project membership NEVER implicitly grants kernel control or stop!
            if need_kernel_control or need_stop:
                rows = conn.execute(
                    """
                    SELECT scopes, expires_at
                    FROM kernel_grants
                    WHERE session_id = ? AND principal_id = ? AND revoked_at IS NULL
                    """,
                    (session_id, auth.principal_id),
                ).fetchall()
                granted: set[str] = set()
                for r in rows:
                    if parse_rfc3339(r["expires_at"]) > now:
                        granted.update(json.loads(r["scopes"]))
                if need_kernel_control and "kernel:control" not in granted:
                    raise AppError(
                        ErrorCode.FORBIDDEN,
                        "Controlling another bot's kernel requires active time-limited kernel:control grant",
                        http_status=403,
                    )
                if need_stop and "session:stop" not in granted:
                    raise AppError(
                        ErrorCode.FORBIDDEN,
                        "Stopping another bot's session requires explicit session:stop grant",
                        http_status=403,
                    )
            return dict(sess)

    def check_file_access(self, auth: AuthContext, file_id: str) -> dict[str, Any]:
        self.require_scope(auth, "file:read")
        with self.db.read_conn() as conn:
            f = conn.execute(
                "SELECT * FROM files WHERE file_id = ? AND published = 1 AND deleted_at IS NULL",
                (file_id,),
            ).fetchone()
            if f is None:
                raise AppError(ErrorCode.NOT_FOUND, "File not found", http_status=404)
            roles, _ = self._active_workspace_grants(conn, f["workspace_id"], auth.principal_id)
            if not roles:
                raise AppError(ErrorCode.NOT_FOUND, "File not found", http_status=404)
            return dict(f)
