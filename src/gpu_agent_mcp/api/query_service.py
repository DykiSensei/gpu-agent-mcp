"""Query services backing P1.4 MCP read tools (get_usage, sessions, jobs, logs, files, artifacts)."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import TYPE_CHECKING, Any
from zoneinfo import ZoneInfo

from gpu_agent_mcp.clock import format_rfc3339, parse_rfc3339
from gpu_agent_mcp.config import AppConfig
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.providers.colab.protocol import ColabProvider
from gpu_agent_mcp.security.audit import redact_text
from gpu_agent_mcp.security.authz import AuthContext, Authorizer
from gpu_agent_mcp.storage.db import Database

if TYPE_CHECKING:
    from gpu_agent_mcp.files.service import FileService


class QueryService:
    def __init__(
        self,
        *,
        config: AppConfig,
        db: Database,
        authorizer: Authorizer,
        provider: ColabProvider,
        file_service: FileService | None = None,
    ) -> None:
        self.config = config
        self.db = db
        self.authorizer = authorizer
        self.provider = provider
        self.file_service = file_service

    def _compute_daily_budget(self) -> dict[str, Any]:
        tz_name = self.config.policy.budget.timezone
        tz = ZoneInfo(tz_name)
        now_local = self.db.clock.now().astimezone(tz)
        budget_date = now_local.date().isoformat()
        next_day_local = datetime(
            now_local.year, now_local.month, now_local.day, tzinfo=tz
        ) + timedelta(days=1)
        resets_at = format_rfc3339(next_day_local.astimezone(timezone.utc))

        base_limit = self.config.policy.budget.daily_cu_limit_decimal
        approved_extra = Decimal("0")
        estimated_used = Decimal("0")
        reserved = Decimal("0")

        with self.db.read_conn() as conn:
            row = conn.execute(
                "SELECT * FROM budget_days WHERE budget_date = ?", (budget_date,)
            ).fetchone()
            if row is not None:
                approved_extra = Decimal(row["approved_extra_cu"])
                estimated_used = Decimal(row["estimated_used_cu"])
                reserved = Decimal(row["reserved_cu"])

        remaining = max(Decimal("0"), base_limit + approved_extra - estimated_used - reserved)
        return {
            "budget_date": budget_date,
            "timezone": tz_name,
            "base_limit_cu": float(base_limit),
            "approved_extra_cu": float(approved_extra),
            "estimated_used_cu": float(estimated_used),
            "reserved_cu": float(reserved),
            "remaining_cu": float(remaining),
            "reserve_floor_cu": float(self.config.policy.budget.reserve_cu_decimal),
            "resets_at": resets_at,
        }

    async def get_usage(self, auth: AuthContext) -> dict[str, Any]:
        self.authorizer.require_scope(auth, "usage:read")
        stale = False
        delegate_to_db = os.environ.get("GPU_AGENT_USAGE_FROM_DB", "").lower() == "true"

        if delegate_to_db:
            with self.db.read_conn() as conn:
                row = conn.execute(
                    "SELECT * FROM usage_samples ORDER BY sample_id DESC LIMIT 1"
                ).fetchone()
            if row is None:
                raise AppError(
                    ErrorCode.USAGE_UNAVAILABLE,
                    "Colab usage unavailable and no prior worker sample exists",
                    http_status=503,
                    retryable=True,
                )
            balance_cu = float(Decimal(row["balance_cu"]))
            rate_cu_h = float(Decimal(row["account_rate_cu_h"]))
            active_count = int(row["active_count"])
            observed_at = row["observed_at"]
        else:
            try:
                snap = await self.provider.usage()
                with self.db.transaction() as conn:
                    conn.execute(
                        """
                        INSERT INTO usage_samples(balance_cu, account_rate_cu_h, active_count, observed_at)
                        VALUES (?, ?, ?, ?)
                        """,
                        (
                            str(snap.balance_cu),
                            str(snap.account_rate_cu_h),
                            snap.active_count,
                            snap.observed_at,
                        ),
                    )
                balance_cu = float(snap.balance_cu)
                rate_cu_h = float(snap.account_rate_cu_h)
                active_count = snap.active_count
                observed_at = snap.observed_at
            except AppError:
                with self.db.read_conn() as conn:
                    row = conn.execute(
                        "SELECT * FROM usage_samples ORDER BY sample_id DESC LIMIT 1"
                    ).fetchone()
                if row is None:
                    raise AppError(
                        ErrorCode.USAGE_UNAVAILABLE,
                        "Colab usage unavailable and no prior sample exists",
                        http_status=503,
                        retryable=True,
                    ) from None
                balance_cu = float(Decimal(row["balance_cu"]))
                rate_cu_h = float(Decimal(row["account_rate_cu_h"]))
                active_count = int(row["active_count"])
                observed_at = row["observed_at"]
                stale = True

        # Mark stale if sample is older than 2 sample intervals
        age_s = (self.db.clock.now() - parse_rfc3339(observed_at)).total_seconds()
        if age_s > 2 * self.config.policy.budget.sample_interval_s:
            stale = True

        return {
            "balance_cu": balance_cu,
            "account_rate_cu_h": rate_cu_h,
            "active_count": active_count,
            "observed_at": observed_at,
            "stale": stale,
            "daily_budget": self._compute_daily_budget(),
            "concurrency": self._compute_concurrency_state(),
        }

    def _compute_concurrency_state(self) -> dict[str, Any]:
        alloc = self.config.policy.allocation
        now = self.db.clock.now()
        with self.db.read_conn() as conn:
            active_gpu = int(
                conn.execute(
                    "SELECT COUNT(*) FROM sessions WHERE is_gpu_slot = 1 AND slot_active = 1"
                ).fetchone()[0]
            )
            active_cpu = int(
                conn.execute(
                    "SELECT COUNT(*) FROM sessions WHERE is_gpu_slot = 0 AND released_at IS NULL AND state IN ('ALLOCATING','READY','BUSY','RELEASING')"
                ).fetchone()[0]
            )
            queued_jobs = int(
                conn.execute("SELECT COUNT(*) FROM jobs WHERE state = 'QUEUED'").fetchone()[0]
            )
            running_jobs = int(
                conn.execute(
                    "SELECT COUNT(*) FROM jobs WHERE state IN ('PREFLIGHT','PROVISIONING','PREPARING','RUNNING','COLLECTING','CLEANING')"
                ).fetchone()[0]
            )
            rs_rows = {
                r["key"]: json.loads(r["value_json"])
                for r in conn.execute(
                    "SELECT key, value_json FROM runtime_state WHERE key IN ('upstream_gpu_backoff', 'upstream_cpu_backoff')"
                ).fetchall()
            }

        def _active_backoff(key: str) -> dict[str, Any] | None:
            obj = rs_rows.get(key)
            if not obj or not obj.get("until"):
                return None
            try:
                if parse_rfc3339(obj["until"]) > now:
                    return obj
            except Exception:
                return None
            return None

        gpu_bo = _active_backoff("upstream_gpu_backoff")
        cpu_bo = _active_backoff("upstream_cpu_backoff")
        return {
            "mode": "upstream_managed" if alloc.max_gpu_sessions == 0 else "local_capped",
            "max_gpu_sessions": alloc.max_gpu_sessions,
            "max_cpu_sessions": alloc.max_cpu_sessions,
            "active_gpu_sessions": active_gpu,
            "active_cpu_sessions": active_cpu,
            "running_jobs": running_jobs,
            "queued_jobs": queued_jobs,
            "upstream_gpu_backoff_until": gpu_bo["until"] if gpu_bo else None,
            "upstream_gpu_backoff_reason": gpu_bo.get("reason") if gpu_bo else None,
            "upstream_cpu_backoff_until": cpu_bo["until"] if cpu_bo else None,
            "upstream_cpu_backoff_reason": cpu_bo.get("reason") if cpu_bo else None,
        }

    def _parse_page_limit(self, limit: int | None) -> int:
        if limit is None:
            return self.config.limits.default_page_size
        if limit < 1 or limit > self.config.limits.max_page_size:
            raise AppError(
                ErrorCode.INVALID_INPUT,
                f"limit must be between 1 and {self.config.limits.max_page_size}",
                http_status=400,
            )
        return limit

    def _parse_offset_cursor(self, cursor: str | None) -> int:
        if not cursor:
            return 0
        try:
            val = int(cursor)
            if val < 0:
                raise ValueError
            return val
        except ValueError as exc:
            raise AppError(ErrorCode.INVALID_INPUT, "Invalid pagination cursor", http_status=400) from exc

    def list_workspaces(
        self,
        auth: AuthContext,
        *,
        kind: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        if not (auth.effective_scopes & {"file:read", "job:read", "session:read", "usage:read"}):
            raise AppError(ErrorCode.FORBIDDEN, "Missing required read scope", http_status=403)
        if kind is not None and kind not in ("private", "project"):
            raise AppError(
                ErrorCode.INVALID_INPUT, "kind must be 'private' or 'project'", http_status=400
            )
        page_limit = self._parse_page_limit(limit)
        offset = self._parse_offset_cursor(cursor)
        now = self.db.clock.now()

        where_parts = ["g.principal_id = ?", "g.revoked_at IS NULL"]
        params: list[Any] = [auth.principal_id]
        if kind is not None:
            where_parts.append("w.kind = ?")
            params.append(kind)

        with self.db.read_conn() as conn:
            rows = conn.execute(
                f"""
                SELECT w.workspace_id, w.kind, w.slug, w.drive_root_folder_id, w.created_at,
                       g.role, g.expires_at
                FROM workspace_grants g
                JOIN workspaces w ON w.workspace_id = g.workspace_id
                WHERE {' AND '.join(where_parts)}
                ORDER BY w.kind ASC, w.slug ASC, w.workspace_id ASC
                """,
                params,
            ).fetchall()

        # Filter active (unexpired) grants and deduplicate per workspace keeping highest privilege
        role_rank = {"owner": 3, "contributor": 2, "reader": 1}
        by_ws: dict[str, dict[str, Any]] = {}
        for r in rows:
            exp = r["expires_at"]
            if exp is not None and parse_rfc3339(exp) <= now:
                continue
            wid = r["workspace_id"]
            existing = by_ws.get(wid)
            if existing is None or role_rank.get(r["role"], 0) > role_rank.get(existing["role"], 0):
                bound_drive = r["drive_root_folder_id"] or self.config.policy.drive.root_folder_id or None
                drive_on = bool(self.config.policy.drive.enabled and bound_drive)
                by_ws[wid] = {
                    "workspace_id": wid,
                    "kind": r["kind"],
                    "slug": r["slug"],
                    "role": r["role"],
                    "can_write": r["role"] in ("owner", "contributor"),
                    "drive_enabled": drive_on,
                    "drive_root_folder_id": bound_drive if drive_on else None,
                    "expires_at": exp,
                    "created_at": r["created_at"],
                }

        all_items = list(by_ws.values())
        page = all_items[offset : offset + page_limit]
        next_cursor = str(offset + page_limit) if (offset + page_limit) < len(all_items) else None
        return {"workspaces": page, "next_cursor": next_cursor}

    def list_sessions(
        self,
        auth: AuthContext,
        *,
        workspace_id: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        self.authorizer.require_scope(auth, "session:read")
        page_limit = self._parse_page_limit(limit)
        offset = self._parse_offset_cursor(cursor)

        if workspace_id is not None:
            self.authorizer.check_workspace_access(auth, workspace_id)
            target_ws = [workspace_id]
        else:
            target_ws = sorted(self.authorizer.visible_workspace_ids(auth))

        if not target_ws:
            return {"sessions": [], "next_cursor": None}

        placeholders = ",".join("?" for _ in target_ws)
        with self.db.read_conn() as conn:
            rows = conn.execute(
                f"""
                SELECT session_id, workspace_id, owner_principal_id, requested_accelerator,
                       actual_accelerator, machine_shape, state, cleanup_state,
                       idle_timeout_s, idle_deadline, hard_deadline, collection_protected,
                       created_at, updated_at
                FROM sessions
                WHERE workspace_id IN ({placeholders})
                ORDER BY created_at DESC, session_id DESC
                LIMIT ? OFFSET ?
                """,
                [*target_ws, page_limit + 1, offset],
            ).fetchall()

        has_more = len(rows) > page_limit
        items = [
            {
                "session_id": r["session_id"],
                "workspace_id": r["workspace_id"],
                "owner_principal_id": r["owner_principal_id"],
                "requested_accelerator": r["requested_accelerator"],
                "actual_accelerator": r["actual_accelerator"],
                "machine_shape": r["machine_shape"],
                "state": r["state"],
                "cleanup_state": r["cleanup_state"],
                "idle_timeout_s": r["idle_timeout_s"],
                "idle_deadline": r["idle_deadline"],
                "hard_deadline": r["hard_deadline"],
                "collection_protected": bool(r["collection_protected"]),
                "created_at": r["created_at"],
            }
            for r in rows[:page_limit]
        ]
        return {
            "sessions": items,
            "next_cursor": str(offset + page_limit) if has_more else None,
        }

    def get_job(self, auth: AuthContext, *, job_id: str) -> dict[str, Any]:
        job = self.authorizer.check_job_access(auth, job_id)
        with self.db.read_conn() as conn:
            cnt_row = conn.execute(
                "SELECT COUNT(*) FROM job_files WHERE job_id = ? AND role = 'artifact'",
                (job_id,),
            ).fetchone()
        return {
            "job_id": job["job_id"],
            "workspace_id": job["workspace_id"],
            "state": job["state"],
            "stage": job["stage"],
            "waiting_reason": job.get("waiting_reason") if job["state"] == "QUEUED" else None,
            "storage_backend": job["storage_backend"],
            "execution_state": job["execution_state"],
            "exit_code": job["exit_code"],
            "artifact_state": job["artifact_state"],
            "cleanup_state": job["cleanup_state"],
            "requested_accelerator": job["requested_accelerator"],
            "actual_accelerator": job["actual_accelerator"],
            "timeout_s": job["timeout_s"],
            "artifact_count": int(cnt_row[0]) if cnt_row else 0,
            "error": json.loads(job["error_json"]) if job["error_json"] else None,
            "created_at": job["created_at"],
            "started_at": job["started_at"],
            "finished_at": job["finished_at"],
        }

    def list_jobs(
        self,
        auth: AuthContext,
        *,
        workspace_id: str | None = None,
        state: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        self.authorizer.require_scope(auth, "job:read")
        page_limit = self._parse_page_limit(limit)
        offset = self._parse_offset_cursor(cursor)

        if workspace_id is not None:
            self.authorizer.check_workspace_access(auth, workspace_id)
            target_ws = [workspace_id]
        else:
            target_ws = sorted(self.authorizer.visible_workspace_ids(auth))

        if not target_ws:
            return {"jobs": [], "next_cursor": None}

        placeholders = ",".join("?" for _ in target_ws)
        sql = f"""
            SELECT job_id, workspace_id, state, stage, execution_state, artifact_state,
                   cleanup_state, requested_accelerator, actual_accelerator, created_at
            FROM jobs
            WHERE workspace_id IN ({placeholders})
        """
        params: list[Any] = [*target_ws]
        if state is not None:
            sql += " AND state = ?"
            params.append(state)
        sql += " ORDER BY created_at DESC, job_id DESC LIMIT ? OFFSET ?"
        params.extend([page_limit + 1, offset])

        with self.db.read_conn() as conn:
            rows = conn.execute(sql, params).fetchall()

        has_more = len(rows) > page_limit
        return {
            "jobs": [dict(r) for r in rows[:page_limit]],
            "next_cursor": str(offset + page_limit) if has_more else None,
        }

    def get_logs(
        self,
        auth: AuthContext,
        *,
        job_id: str,
        cursor: int | None = None,
        limit_bytes: int | None = None,
    ) -> dict[str, Any]:
        job = self.authorizer.check_job_access(auth, job_id, need_shared_logs=True)
        lim = self.config.limits.default_log_bytes if limit_bytes is None else limit_bytes
        if lim < 1 or lim > self.config.limits.max_log_bytes:
            raise AppError(
                ErrorCode.INVALID_INPUT,
                f"limit_bytes must be between 1 and {self.config.limits.max_log_bytes}",
                http_status=400,
            )
        start_offset = 0 if cursor is None else cursor
        if start_offset < 0:
            raise AppError(ErrorCode.INVALID_INPUT, "cursor must be >= 0", http_status=400)

        with self.db.read_conn() as conn:
            rows = conn.execute(
                "SELECT text FROM log_chunks WHERE job_id = ? ORDER BY byte_offset ASC, chunk_id ASC",
                (job_id,),
            ).fetchall()

        full_text = redact_text("".join(r["text"] for r in rows))
        raw = full_text.encode("utf-8")
        if start_offset > len(raw):
            return {"text": "", "next_cursor": len(raw), "truncated": False, "eof": True}
        chunk = raw[start_offset : start_offset + lim]
        text = chunk.decode("utf-8", errors="ignore")
        next_cursor = start_offset + len(chunk)
        truncated = next_cursor < len(raw)
        terminal_states = {"SUCCEEDED", "FAILED", "TIMED_OUT", "RUNTIME_LOST", "CANCELLED", "REJECTED", "EXPIRED"}
        eof = (not truncated) and (job["state"] in terminal_states)
        return {
            "text": text,
            "next_cursor": next_cursor,
            "truncated": truncated,
            "eof": eof,
        }

    def list_files(
        self,
        auth: AuthContext,
        *,
        workspace_id: str,
        prefix: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        self.authorizer.require_scope(auth, "file:read")
        self.authorizer.check_workspace_access(auth, workspace_id)
        page_limit = self._parse_page_limit(limit)
        offset = self._parse_offset_cursor(cursor)

        sql = """
            SELECT file_id, workspace_id, logical_path, size_bytes, sha256,
                   storage_backend, drive_file_id, drive_revision_id, created_at
            FROM files
            WHERE workspace_id = ? AND published = 1 AND deleted_at IS NULL
        """
        params: list[Any] = [workspace_id]
        if prefix:
            sql += " AND logical_path LIKE ?"
            params.append(f"{prefix}%")
        sql += " ORDER BY created_at DESC, file_id DESC LIMIT ? OFFSET ?"
        params.extend([page_limit + 1, offset])

        with self.db.read_conn() as conn:
            rows = conn.execute(sql, params).fetchall()

        has_more = len(rows) > page_limit
        items = []
        for r in rows[:page_limit]:
            entry: dict[str, Any] = {
                "file_id": r["file_id"],
                "workspace_id": r["workspace_id"],
                "path": r["logical_path"],
                "size": r["size_bytes"],
                "sha256": r["sha256"],
                "storage_backend": r["storage_backend"],
                "created_at": r["created_at"],
            }
            if r["drive_file_id"]:
                entry["drive_file_id"] = r["drive_file_id"]
                entry["drive_revision_id"] = r["drive_revision_id"]
            items.append(entry)
        return {
            "files": items,
            "next_cursor": str(offset + page_limit) if has_more else None,
        }

    def read_file(
        self,
        auth: AuthContext,
        *,
        file_id: str,
        offset: int = 0,
        limit_bytes: int | None = None,
    ) -> dict[str, Any]:
        f = self.authorizer.check_file_access(auth, file_id)
        lim = self.config.limits.max_text_bytes if limit_bytes is None else limit_bytes
        if offset < 0 or lim < 1 or lim > self.config.limits.max_text_bytes:
            raise AppError(
                ErrorCode.INVALID_INPUT,
                f"offset >= 0 and 1 <= limit_bytes <= {self.config.limits.max_text_bytes} required",
                http_status=400,
            )
        if not f["disk_relpath"]:
            raise AppError(
                ErrorCode.INVALID_INPUT,
                "File is not stored on local text backend",
                http_status=400,
            )
        full_path = (self.config.paths.files_dir / f["disk_relpath"]).resolve()
        files_root = self.config.paths.files_dir.resolve()
        if files_root not in full_path.parents or not full_path.is_file():
            raise AppError(ErrorCode.NOT_FOUND, "File content not found", http_status=404)

        with open(full_path, "rb") as fp:
            fp.seek(offset)
            data = fp.read(lim)
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AppError(
                ErrorCode.INVALID_INPUT,
                "File is binary; use HTTP download endpoint instead of read_file",
                http_status=400,
            ) from exc
        next_offset = offset + len(data)
        return {
            "file_id": file_id,
            "path": f["logical_path"],
            "text": text,
            "next_offset": next_offset,
            "eof": next_offset >= int(f["size_bytes"]),
        }

    def get_artifacts(
        self,
        auth: AuthContext,
        *,
        job_id: str,
        issue_links: bool = False,
    ) -> dict[str, Any]:
        self.authorizer.require_scope(auth, "file:read")
        job = self.authorizer.check_job_access(auth, job_id)
        with self.db.read_conn() as conn:
            rows = conn.execute(
                """
                SELECT f.file_id, jf.logical_path, f.size_bytes, f.sha256,
                       f.storage_backend, f.drive_file_id, f.drive_revision_id, jf.verified
                FROM job_files jf
                JOIN files f ON f.file_id = jf.file_id
                WHERE jf.job_id = ? AND jf.role = 'artifact'
                  AND f.published = 1 AND f.deleted_at IS NULL
                ORDER BY jf.logical_path ASC
                """,
                (job_id,),
            ).fetchall()

        artifacts = []
        for r in rows:
            item: dict[str, Any] = {
                "file_id": r["file_id"],
                "path": r["logical_path"],
                "size": r["size_bytes"],
                "sha256": r["sha256"],
                "storage_backend": r["storage_backend"],
                "verified": bool(r["verified"]),
            }
            if r["drive_file_id"]:
                item["drive_file_id"] = r["drive_file_id"]
                item["drive_revision_id"] = r["drive_revision_id"]
            if issue_links and self.file_service is not None and r["storage_backend"] == "local":
                tkt = self.file_service.issue_download_ticket(auth, r["file_id"])
                item["download_url"] = tkt["url"]
                item["download_expires_at"] = tkt["expires_at"]
            artifacts.append(item)

        return {
            "job_id": job["job_id"],
            "artifact_state": job["artifact_state"],
            "artifacts": artifacts,
        }
