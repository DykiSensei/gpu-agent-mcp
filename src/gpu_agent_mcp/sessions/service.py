"""Interactive Colab sessions: create, execute_python, install_packages, stop with kernel mutex."""

from __future__ import annotations

import asyncio
import json
import secrets
from datetime import timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

from gpu_agent_mcp.budget.service import BudgetService
from gpu_agent_mcp.clock import format_rfc3339
from gpu_agent_mcp.config import SUPPORTED_ACCELERATORS, AppConfig
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.files.service import FileService, normalize_relative_path
from gpu_agent_mcp.jobs.service import validate_package_spec
from gpu_agent_mcp.providers.colab.protocol import ColabProvider
from gpu_agent_mcp.security.audit import AuditLogger, redact_text
from gpu_agent_mcp.security.authz import AuthContext, Authorizer
from gpu_agent_mcp.security.passkey import APPROVAL_TTL_S, OwnerApprovalService
from gpu_agent_mcp.storage.db import Database


class SessionService:
    def __init__(
        self,
        *,
        config: AppConfig,
        db: Database,
        authorizer: Authorizer,
        provider: ColabProvider,
        file_service: FileService,
        budget_service: BudgetService,
        approval_service: OwnerApprovalService,
        audit: AuditLogger | None = None,
    ) -> None:
        self.config = config
        self.db = db
        self.authorizer = authorizer
        self.provider = provider
        self.file_service = file_service
        self.budget_service = budget_service
        self.approval_service = approval_service
        self.audit = audit or AuditLogger(db)
        self._kernel_locks: dict[str, asyncio.Lock] = {}

    def _get_kernel_lock(self, session_id: str) -> asyncio.Lock:
        return self._kernel_locks.setdefault(session_id, asyncio.Lock())

    def _session_config_file(self, session_id: str) -> Path:
        return self.config.paths.worker_home / "sessions" / f"{session_id}.json"

    def _needs_owner_approval(self, accelerator: str) -> bool:
        acc = accelerator.upper()
        if acc == "CPU":
            return False
        return acc not in {a.upper() for a in self.config.policy.allocation.auto_approve}

    def create_session(
        self,
        auth: AuthContext,
        *,
        workspace_id: str,
        accelerator: str,
        request_id: str,
        timeout_s: int | None = None,
    ) -> dict[str, Any]:
        self.authorizer.require_scope(auth, "session:write")
        self.authorizer.check_workspace_access(auth, workspace_id, need_write=True)

        acc = accelerator.upper().strip()
        if acc not in SUPPORTED_ACCELERATORS:
            raise AppError(ErrorCode.INVALID_INPUT, f"Unsupported accelerator: {accelerator}", http_status=400)

        max_s = self.config.policy.allocation.max_session_minutes * 60
        eff_timeout = max_s if timeout_s is None else timeout_s
        if not isinstance(eff_timeout, int) or eff_timeout < 60 or eff_timeout > max_s:
            raise AppError(
                ErrorCode.INVALID_INPUT, f"timeout_s must be between 60 and {max_s}", http_status=400
            )

        needs_approval = self._needs_owner_approval(acc)
        idle_s = self.config.policy.idle_minutes.seconds_for(acc)

        # Track whether this call minted a fresh approval link (never re-expose plaintext ticket on replay!)
        fresh_approval_url: list[str] = []

        def creator(conn) -> tuple[str, dict[str, Any]]:
            session_id = f"sess_{secrets.token_hex(6)}"
            now = self.db.clock.now()
            now_iso = format_rfc3339(now)
            state = "AWAITING_APPROVAL" if needs_approval else "REQUESTED"
            is_gpu = 1 if acc != "CPU" else 0
            # Never occupy GPU slot while AWAITING_APPROVAL!
            conn.execute(
                """
                INSERT INTO sessions(
                    session_id, workspace_id, owner_principal_id, requested_accelerator,
                    state, cleanup_state, is_gpu_slot, slot_active,
                    idle_timeout_s, hard_deadline, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'NOT_ALLOCATED', ?, 0, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    workspace_id,
                    auth.principal_id,
                    acc,
                    state,
                    is_gpu,
                    idle_s,
                    format_rfc3339(now + timedelta(seconds=eff_timeout)),
                    now_iso,
                    now_iso,
                ),
            )
            if needs_approval:
                ap = self.approval_service.create_approval(
                    kind="session",
                    target_id=session_id,
                    requester_principal_id=auth.principal_id,
                    summary={
                        "workspace_id": workspace_id,
                        "accelerator": acc,
                        "timeout_s": eff_timeout,
                        "requester": auth.principal_name,
                    },
                    ttl_s=APPROVAL_TTL_S,
                    conn=conn,
                )
                fresh_approval_url.append(ap["approval_url"])
                stored_resp = {
                    "session_id": session_id,
                    "state": "AWAITING_APPROVAL",
                    "approval_id": ap["approval_id"],
                    "expires_in_s": APPROVAL_TTL_S,
                    "poll_after_s": 30,
                }
            else:
                stored_resp = {"session_id": session_id, "state": "REQUESTED", "idle_timeout_s": idle_s}
            return session_id, stored_resp

        resp, replayed = self.db.idempotent_execute(
            principal_id=auth.principal_id,
            tool="create_session",
            request_id=request_id,
            params={"workspace_id": workspace_id, "accelerator": acc, "timeout_s": eff_timeout},
            creator=creator,
        )
        out = dict(resp)
        if not replayed and fresh_approval_url:
            out["approval_url"] = fresh_approval_url[0]
        return out

    async def provision_session(self, session_id: str) -> dict[str, Any]:
        """Provision a REQUESTED interactive session (enforcing 1-GPU slot, 10 CU floor, and daily budget)."""
        with self.db.read_conn() as conn:
            srow = conn.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
        if srow is None:
            raise AppError(ErrorCode.NOT_FOUND, "Session not found", http_status=404)
        if srow["state"] != "REQUESTED":
            raise AppError(
                ErrorCode.CONFLICT, f"Session {session_id} is in state {srow['state']}", http_status=409
            )

        acc = srow["requested_accelerator"]
        is_gpu = acc.upper() != "CPU"
        usage = await self.provider.usage()

        if is_gpu:
            self.budget_service.reserve_for_allocation(
                target_id=session_id,
                accelerator=acc,
                duration_s=int(srow["idle_timeout_s"]),
                account_balance_cu=usage.balance_cu,
            )

        colab_name = f"ga-{session_id[-8:]}"
        cfg_file = self._session_config_file(session_id)
        now = self.db.clock.now()
        now_iso = format_rfc3339(now)
        max_gpu = self.config.policy.allocation.max_gpu_sessions
        max_cpu = self.config.policy.allocation.max_cpu_sessions
        try:
            with self.db.transaction() as conn:
                if is_gpu and max_gpu > 0:
                    active_gpu = int(
                        conn.execute(
                            "SELECT COUNT(*) FROM sessions WHERE is_gpu_slot = 1 AND slot_active = 1"
                        ).fetchone()[0]
                    )
                    if active_gpu >= max_gpu:
                        raise AppError(
                            ErrorCode.RESOURCE_UNAVAILABLE,
                            f"GPU concurrency cap reached ({active_gpu}/{max_gpu})",
                            http_status=409,
                            retryable=True,
                        )
                elif not is_gpu and max_cpu > 0:
                    active_cpu = int(
                        conn.execute(
                            "SELECT COUNT(*) FROM sessions WHERE is_gpu_slot = 0 AND released_at IS NULL AND state IN ('ALLOCATING','READY','BUSY','RELEASING')"
                        ).fetchone()[0]
                    )
                    if active_cpu >= max_cpu:
                        raise AppError(
                            ErrorCode.RESOURCE_UNAVAILABLE,
                            f"CPU concurrency cap reached ({active_cpu}/{max_cpu})",
                            http_status=409,
                            retryable=True,
                        )
                conn.execute(
                    """
                    UPDATE sessions
                    SET colab_name = ?, state = 'ALLOCATING', cleanup_state = 'PENDING',
                        slot_active = ?, updated_at = ?
                    WHERE session_id = ? AND state = 'REQUESTED'
                    """,
                    (colab_name, 1 if is_gpu else 0, now_iso, session_id),
                )
        except AppError:
            if is_gpu:
                self.budget_service.settle_reservation(target_id=session_id, actual_used_cu=Decimal("0"))
            raise
        except Exception as exc:
            if is_gpu:
                self.budget_service.settle_reservation(target_id=session_id, actual_used_cu=Decimal("0"))
            raise AppError(
                ErrorCode.RESOURCE_UNAVAILABLE,
                "GPU slot is currently occupied",
                http_status=409,
                retryable=True,
            ) from exc

        try:
            info = await self.provider.new_session(name=colab_name, accelerator=acc, config_file=cfg_file)
        except AppError:
            if is_gpu:
                self.budget_service.settle_reservation(target_id=session_id, actual_used_cu=Decimal("0"))
            with self.db.transaction() as conn:
                conn.execute(
                    """
                    UPDATE sessions
                    SET state = 'REQUESTED', cleanup_state = 'NOT_ALLOCATED', slot_active = 0,
                        colab_name = NULL, updated_at = ?
                    WHERE session_id = ?
                    """,
                    (self.db.clock.now_iso(), session_id),
                )
            raise
        ready_now = self.db.clock.now()
        idle_dl = ready_now + timedelta(seconds=int(srow["idle_timeout_s"]))
        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE sessions
                SET endpoint_id = ?, actual_accelerator = ?, machine_shape = ?,
                    state = 'READY', idle_since = ?, idle_deadline = ?, updated_at = ?
                WHERE session_id = ?
                """,
                (
                    info.endpoint,
                    info.hardware,
                    info.shape,
                    format_rfc3339(ready_now),
                    format_rfc3339(idle_dl),
                    format_rfc3339(ready_now),
                    session_id,
                ),
            )
        return {
            "session_id": session_id,
            "state": "READY",
            "endpoint_id": info.endpoint,
            "actual_accelerator": info.hardware,
            "idle_deadline": format_rfc3339(idle_dl),
        }

    async def execute_python(
        self,
        auth: AuthContext,
        *,
        session_id: str,
        code: str,
        request_id: str,
        timeout_s: int | None = None,
        outputs: list[str] | None = None,
    ) -> dict[str, Any]:
        self.authorizer.require_scope(auth, "job:write")
        sess = self.authorizer.check_session_access(auth, session_id, need_kernel_control=True)
        if not code or len(code.encode("utf-8")) > self.config.limits.max_text_bytes:
            raise AppError(ErrorCode.INVALID_INPUT, "code must be non-empty UTF-8 up to 64 KiB", http_status=400)
        norm_outputs = [normalize_relative_path(o) for o in (outputs or [])]

        def creator(conn) -> tuple[str, dict[str, Any]]:
            s = conn.execute("SELECT state FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
            if s is None or s["state"] not in ("READY", "BUSY"):
                raise AppError(
                    ErrorCode.CONFLICT,
                    f"Session {session_id} is not active (state={s['state'] if s else 'missing'})",
                    http_status=409,
                )
            job_id = f"job_{secrets.token_hex(8)}"
            now_iso = self.db.clock.now_iso()
            conn.execute(
                """
                INSERT INTO jobs(
                    job_id, workspace_id, owner_principal_id, session_id, storage_backend,
                    requested_accelerator, actual_accelerator, state, stage, execution_state,
                    artifact_state, cleanup_state, outputs_json, timeout_s, created_at, updated_at
                ) VALUES (?, ?, ?, ?, 'local', ?, ?, 'QUEUED', 'QUEUED', 'PENDING', ?, 'RETAINED', ?, ?, ?, ?)
                """,
                (
                    job_id,
                    sess["workspace_id"],
                    auth.principal_id,
                    session_id,
                    sess["requested_accelerator"],
                    sess["actual_accelerator"],
                    "PENDING" if norm_outputs else "NONE",
                    json.dumps(norm_outputs),
                    timeout_s or 300,
                    now_iso,
                    now_iso,
                ),
            )
            return job_id, {"job_id": job_id, "state": "QUEUED"}

        resp, replayed = self.db.idempotent_execute(
            principal_id=auth.principal_id,
            tool="execute_python",
            request_id=request_id,
            params={"session_id": session_id, "code": code, "outputs": norm_outputs},
            creator=creator,
        )
        if replayed:
            return resp

        job_id = resp["job_id"]
        async with self._get_kernel_lock(session_id):
            now_iso = self.db.clock.now_iso()
            with self.db.transaction() as conn:
                conn.execute(
                    "UPDATE sessions SET state = 'BUSY', idle_since = NULL, idle_deadline = NULL, updated_at = ? WHERE session_id = ?",
                    (now_iso, session_id),
                )
                conn.execute(
                    "UPDATE jobs SET state = 'RUNNING', stage = 'RUNNING', started_at = ?, updated_at = ? WHERE job_id = ?",
                    (now_iso, now_iso, job_id),
                )

            tmp_script = self.config.paths.files_dir / "staging" / f"{job_id}_cell.py"
            tmp_script.write_text(code, encoding="utf-8")
            try:
                res = await self.provider.exec_file(
                    name=sess["colab_name"],
                    script_path=tmp_script,
                    config_file=self._session_config_file(session_id),
                    silence_timeout_s=0.0,
                )
            finally:
                tmp_script.unlink(missing_ok=True)

            fin = self.db.clock.now()
            fin_iso = format_rfc3339(fin)
            idle_dl = format_rfc3339(fin + timedelta(seconds=int(sess["idle_timeout_s"])))
            final_state = "SUCCEEDED" if res.exit_code == 0 else "FAILED"
            with self.db.transaction() as conn:
                if res.stdout or res.stderr:
                    conn.execute(
                        "INSERT INTO log_chunks(job_id, byte_offset, text, created_at) VALUES (?, 0, ?, ?)",
                        (job_id, redact_text(res.stdout + res.stderr), fin_iso),
                    )
                conn.execute(
                    """
                    UPDATE jobs
                    SET state = ?, stage = ?, execution_state = ?, exit_code = ?,
                        cleanup_state = 'RETAINED', finished_at = ?, updated_at = ?
                    WHERE job_id = ?
                    """,
                    (final_state, final_state, final_state, res.exit_code, fin_iso, fin_iso, job_id),
                )
                conn.execute(
                    "UPDATE sessions SET state = 'READY', idle_since = ?, idle_deadline = ?, updated_at = ? WHERE session_id = ?",
                    (fin_iso, idle_dl, fin_iso, session_id),
                )
        return {"job_id": job_id, "state": final_state, "cleanup_state": "RETAINED"}

    async def install_packages(
        self,
        auth: AuthContext,
        *,
        session_id: str,
        packages: list[str],
        request_id: str,
    ) -> dict[str, Any]:
        self.authorizer.require_scope(auth, "job:write")
        sess = self.authorizer.check_session_access(auth, session_id, need_kernel_control=True)
        if not packages:
            raise AppError(ErrorCode.INVALID_INPUT, "packages must be non-empty", http_status=400)
        clean_pkgs = [validate_package_spec(p) for p in packages]

        def creator(conn) -> tuple[str, dict[str, Any]]:
            job_id = f"job_{secrets.token_hex(8)}"
            now_iso = self.db.clock.now_iso()
            conn.execute(
                """
                INSERT INTO jobs(
                    job_id, workspace_id, owner_principal_id, session_id, storage_backend,
                    requested_accelerator, actual_accelerator, state, stage, execution_state,
                    artifact_state, cleanup_state, dependencies_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, 'local', ?, ?, 'QUEUED', 'QUEUED', 'PENDING', 'NONE', 'RETAINED', ?, ?, ?)
                """,
                (
                    job_id,
                    sess["workspace_id"],
                    auth.principal_id,
                    session_id,
                    sess["requested_accelerator"],
                    sess["actual_accelerator"],
                    json.dumps(clean_pkgs),
                    now_iso,
                    now_iso,
                ),
            )
            return job_id, {"job_id": job_id, "state": "QUEUED"}

        resp, replayed = self.db.idempotent_execute(
            principal_id=auth.principal_id,
            tool="install_packages",
            request_id=request_id,
            params={"session_id": session_id, "packages": clean_pkgs},
            creator=creator,
        )
        if replayed:
            return resp

        job_id = resp["job_id"]
        async with self._get_kernel_lock(session_id):
            res = await self.provider.install_packages(
                name=sess["colab_name"],
                packages=clean_pkgs,
                config_file=self._session_config_file(session_id),
            )
            fin = self.db.clock.now()
            fin_iso = format_rfc3339(fin)
            idle_dl = format_rfc3339(fin + timedelta(seconds=int(sess["idle_timeout_s"])))
            final_state = "SUCCEEDED" if res.exit_code == 0 else "FAILED"
            with self.db.transaction() as conn:
                conn.execute(
                    """
                    UPDATE jobs
                    SET state = ?, stage = ?, execution_state = ?, exit_code = ?,
                        cleanup_state = 'RETAINED', finished_at = ?, updated_at = ?
                    WHERE job_id = ?
                    """,
                    (final_state, final_state, final_state, res.exit_code, fin_iso, fin_iso, job_id),
                )
                conn.execute(
                    "UPDATE sessions SET state = 'READY', idle_since = ?, idle_deadline = ?, updated_at = ? WHERE session_id = ?",
                    (fin_iso, idle_dl, fin_iso, session_id),
                )
        return {"job_id": job_id, "state": final_state, "cleanup_state": "RETAINED"}

    async def stop_session(
        self, auth: AuthContext, *, session_id: str, request_id: str
    ) -> dict[str, Any]:
        sess = self.authorizer.check_session_access(auth, session_id, need_stop=True)
        # A16: Never cut off protected artifact collection!
        if int(sess["collection_protected"]) == 1:
            raise AppError(
                ErrorCode.CONFLICT,
                "Session is currently protected during artifact collection and cannot be force-stopped",
                http_status=409,
            )

        def creator(conn) -> tuple[str, dict[str, Any]]:
            now_iso = self.db.clock.now_iso()
            if sess["state"] in ("AWAITING_APPROVAL", "REQUESTED"):
                conn.execute(
                    "UPDATE sessions SET state = 'RELEASED', cleanup_state = 'NOT_ALLOCATED', slot_active = 0, released_at = ?, updated_at = ? WHERE session_id = ?",
                    (now_iso, now_iso, session_id),
                )
                return session_id, {"session_id": session_id, "cleanup_state": "NOT_ALLOCATED"}
            conn.execute(
                "UPDATE sessions SET state = 'RELEASING', cleanup_state = 'PENDING', updated_at = ? WHERE session_id = ?",
                (now_iso, session_id),
            )
            return session_id, {"session_id": session_id, "cleanup_state": "PENDING"}

        resp, replayed = self.db.idempotent_execute(
            principal_id=auth.principal_id,
            tool="stop_session",
            request_id=request_id,
            params={"session_id": session_id},
            creator=creator,
        )
        if replayed or resp["cleanup_state"] == "NOT_ALLOCATED":
            return resp

        target = sess["colab_name"] or sess["endpoint_id"]
        if target:
            try:
                await self.provider.stop_session(
                    name_or_endpoint=target, config_file=self._session_config_file(session_id)
                )
                active_remote = await self.provider.sessions()
                still_alive = any(
                    (sess["endpoint_id"] and rs.endpoint == sess["endpoint_id"])
                    or (sess["colab_name"] and rs.name == sess["colab_name"])
                    for rs in active_remote
                )
                now_iso = self.db.clock.now_iso()
                if not still_alive:
                    with self.db.transaction() as conn:
                        conn.execute(
                            "UPDATE sessions SET state = 'RELEASED', cleanup_state = 'RELEASED', slot_active = 0, released_at = ?, updated_at = ? WHERE session_id = ?",
                            (now_iso, now_iso, session_id),
                        )
                    return {"session_id": session_id, "cleanup_state": "RELEASED"}
            except AppError:
                pass
            with self.db.transaction() as conn:
                conn.execute(
                    "UPDATE sessions SET cleanup_state = 'CLEANUP_FAILED', updated_at = ? WHERE session_id = ?",
                    (self.db.clock.now_iso(), session_id),
                )
            return {"session_id": session_id, "cleanup_state": "CLEANUP_FAILED"}
        return resp
