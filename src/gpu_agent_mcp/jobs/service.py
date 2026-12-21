"""Job submission, strict input/dependency validation, idempotent queuing, and cancellation."""

from __future__ import annotations

import json
import re
import secrets
from decimal import Decimal
from typing import TYPE_CHECKING, Any

from gpu_agent_mcp.config import SUPPORTED_ACCELERATORS, AppConfig
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.files.service import FileService, normalize_relative_path
from gpu_agent_mcp.security.audit import AuditLogger
from gpu_agent_mcp.security.authz import AuthContext, Authorizer
from gpu_agent_mcp.storage.db import Database

if TYPE_CHECKING:
    from gpu_agent_mcp.budget.service import BudgetService
    from gpu_agent_mcp.security.passkey import OwnerApprovalService

# Strict PEP 508 subset: package name + optional extras + optional version specifiers; forbids CLI switches & paths.
_PKG_SPEC_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
    r"(?:\[[A-Za-z0-9_,.-]{1,64}\])?"
    r"(?:(?:==|!=|>=|<=|>|<|~=)[A-Za-z0-9.*+_!-]{1,40}(?:,(?:==|!=|>=|<=|>|<|~=)[A-Za-z0-9.*+_!-]{1,40})*)?$"
)


def validate_package_spec(spec: str) -> str:
    clean = spec.strip()
    if not clean or clean.startswith("-") or "/" in clean or "\\" in clean or ".." in clean or "://" in clean:
        raise AppError(
            ErrorCode.INVALID_INPUT,
            f"Illegal package specifier (switches/paths/URLs forbidden): '{spec}'",
            http_status=400,
        )
    if not _PKG_SPEC_RE.match(clean):
        raise AppError(
            ErrorCode.INVALID_INPUT,
            f"Unsupported package specifier format: '{spec}'",
            http_status=400,
        )
    return clean


class JobService:
    def __init__(
        self,
        *,
        config: AppConfig,
        db: Database,
        authorizer: Authorizer,
        file_service: FileService,
        budget_service: BudgetService | None = None,
        approval_service: OwnerApprovalService | None = None,
        audit: AuditLogger | None = None,
    ) -> None:
        self.config = config
        self.db = db
        self.authorizer = authorizer
        self.file_service = file_service
        self.budget_service = budget_service
        self.approval_service = approval_service
        self.audit = audit or AuditLogger(db)

    def _needs_owner_approval(self, accelerator: str) -> bool:
        acc = accelerator.upper()
        if acc == "CPU":
            return False
        return acc not in {a.upper() for a in self.config.policy.allocation.auto_approve}

    def request_budget_increase(
        self,
        auth: AuthContext,
        *,
        budget_date: str,
        extra_cu: float,
        reason: str,
        request_id: str,
    ) -> dict[str, Any]:
        self.authorizer.require_scope(auth, "budget:request")
        if self.budget_service is None or self.approval_service is None:
            raise AppError(ErrorCode.POLICY_DENIED, "Budget approval service unavailable", http_status=503)
        cur_date, _ = self.budget_service.current_budget_date()
        if budget_date != cur_date:
            raise AppError(
                ErrorCode.INVALID_INPUT,
                f"budget_date must match current budget date ({cur_date})",
                http_status=400,
            )
        try:
            extra_dec = Decimal(str(extra_cu))
        except Exception as exc:
            raise AppError(ErrorCode.INVALID_INPUT, "Invalid extra_cu value", http_status=400) from exc
        if extra_dec <= Decimal("0") or extra_dec > Decimal("500"):
            raise AppError(ErrorCode.INVALID_INPUT, "extra_cu must be positive and <= 500", http_status=400)
        if not reason or len(reason.strip()) < 2:
            raise AppError(ErrorCode.INVALID_INPUT, "reason is required", http_status=400)

        fresh_url: list[str] = []

        def creator(conn) -> tuple[str, dict[str, Any]]:
            snap = self.budget_service.get_snapshot()
            ap = self.approval_service.create_approval(
                kind="budget",
                target_id=budget_date,
                requester_principal_id=auth.principal_id,
                summary={
                    "budget_date": budget_date,
                    "extra_cu": float(extra_dec),
                    "reason": reason.strip()[:256],
                    "current_base_cu": snap["base_limit_cu"],
                    "current_used_cu": snap["estimated_used_cu"],
                    "requester": auth.principal_name,
                },
                conn=conn,
            )
            fresh_url.append(ap["approval_url"])
            return ap["approval_id"], {
                "approval_id": ap["approval_id"],
                "state": "AWAITING_APPROVAL",
                "expires_in_s": ap["expires_in_s"],
            }

        resp, replayed = self.db.idempotent_execute(
            principal_id=auth.principal_id,
            tool="request_budget_increase",
            request_id=request_id,
            params={"budget_date": budget_date, "extra_cu": str(extra_dec), "reason": reason.strip()},
            creator=creator,
        )
        out = dict(resp)
        if not replayed and fresh_url:
            out["approval_url"] = fresh_url[0]
        return out

    def submit_job(
        self,
        auth: AuthContext,
        *,
        workspace_id: str,
        request_id: str,
        accelerator: str,
        inputs: list[dict[str, Any]],
        entrypoint: str,
        args: list[str] | None = None,
        dependencies: list[str] | None = None,
        outputs: list[str] | None = None,
        timeout_s: int = 300,
        storage_backend: str = "local",
    ) -> dict[str, Any]:
        self.authorizer.require_scope(auth, "job:write")
        ws, _, _ = self.authorizer.check_workspace_access(auth, workspace_id, need_write=True)

        acc = accelerator.upper().strip()
        if acc not in SUPPORTED_ACCELERATORS:
            raise AppError(
                ErrorCode.INVALID_INPUT,
                f"Unsupported accelerator: {accelerator}",
                http_status=400,
            )

        max_timeout_s = self.config.policy.allocation.max_task_minutes * 60
        if not isinstance(timeout_s, int) or timeout_s < 1 or timeout_s > max_timeout_s:
            raise AppError(
                ErrorCode.INVALID_INPUT,
                f"timeout_s must be an integer between 1 and {max_timeout_s}",
                http_status=400,
            )

        if storage_backend not in ("local", "google_drive"):
            raise AppError(
                ErrorCode.INVALID_INPUT,
                f"Unsupported storage_backend: {storage_backend}",
                http_status=400,
            )
        if storage_backend == "google_drive":
            if not self.config.policy.drive.enabled:
                raise AppError(
                    ErrorCode.POLICY_DENIED,
                    "Google Drive direct transfer is disabled by configuration",
                    http_status=403,
                )
            if not (ws.get("drive_root_folder_id") or self.config.policy.drive.root_folder_id):
                raise AppError(
                    ErrorCode.POLICY_DENIED,
                    "Workspace has no bound Google Drive root folder ID",
                    http_status=403,
                )

        if not inputs:
            raise AppError(ErrorCode.INVALID_INPUT, "inputs must contain at least one file", http_status=400)

        norm_inputs: list[dict[str, Any]] = []
        seen_paths: set[str] = set()
        local_file_ids: list[tuple[str, str]] = []
        for item in inputs:
            rel_path = normalize_relative_path(str(item.get("path", "")))
            if rel_path in seen_paths:
                raise AppError(
                    ErrorCode.INVALID_INPUT, f"Duplicate input path: {rel_path}", http_status=400
                )
            seen_paths.add(rel_path)

            if "file_id" in item and item["file_id"]:
                fid = str(item["file_id"])
                f_rec = self.authorizer.check_file_access(auth, fid)
                if f_rec.get("storage_backend") == "google_drive":
                    if storage_backend != "google_drive":
                        raise AppError(
                            ErrorCode.INVALID_INPUT,
                            f"Drive-backed input file {fid} requires storage_backend='google_drive'",
                            http_status=400,
                        )
                    rec_drive_id = str(f_rec.get("drive_file_id") or "").strip()
                    if not rec_drive_id:
                        raise AppError(
                            ErrorCode.NOT_FOUND,
                            f"Drive-backed input file {fid} has no drive_file_id",
                            http_status=404,
                        )
                    if item.get("drive_file_id") and str(item["drive_file_id"]) != rec_drive_id:
                        raise AppError(
                            ErrorCode.INVALID_INPUT,
                            f"Input file_id {fid} does not match provided drive_file_id",
                            http_status=400,
                        )
                    rev_id = item.get("revision_id") or f_rec.get("drive_revision_id")
                    sha = item.get("sha256") or f_rec.get("sha256")
                    local_file_ids.append((fid, rel_path))
                    norm_inputs.append(
                        {
                            "source": "google_drive",
                            "file_id": fid,
                            "drive_file_id": rec_drive_id,
                            "revision_id": str(rev_id) if rev_id else None,
                            "sha256": str(sha) if sha else None,
                            "path": rel_path,
                        }
                    )
                else:
                    if int(f_rec["size_bytes"]) > self.config.limits.max_local_file_bytes:
                        raise AppError(
                            ErrorCode.INVALID_INPUT,
                            f"Input file {fid} exceeds local channel size limit",
                            http_status=400,
                        )
                    local_file_ids.append((fid, rel_path))
                    norm_inputs.append(
                        {
                            "source": "local",
                            "file_id": fid,
                            "path": rel_path,
                            "size": int(f_rec["size_bytes"]),
                            "sha256": f_rec["sha256"],
                        }
                    )
            elif "drive_file_id" in item and item["drive_file_id"]:
                if storage_backend != "google_drive":
                    raise AppError(
                        ErrorCode.INVALID_INPUT,
                        "drive_file_id inputs require storage_backend='google_drive'",
                        http_status=400,
                    )
                rev_id = item.get("revision_id")
                sha = item.get("sha256")
                if not rev_id and not sha:
                    raise AppError(
                        ErrorCode.INVALID_INPUT,
                        "Drive inputs must pin revision_id or sha256",
                        http_status=400,
                    )
                norm_inputs.append(
                    {
                        "source": "google_drive",
                        "drive_file_id": str(item["drive_file_id"]),
                        "revision_id": str(rev_id) if rev_id else None,
                        "sha256": str(sha) if sha else None,
                        "path": rel_path,
                    }
                )
            else:
                raise AppError(
                    ErrorCode.INVALID_INPUT,
                    "Each input must specify file_id or drive_file_id",
                    http_status=400,
                )

        norm_entry = normalize_relative_path(entrypoint)
        if norm_entry not in seen_paths:
            raise AppError(
                ErrorCode.INVALID_INPUT,
                f"entrypoint '{norm_entry}' must match one of the declared input paths",
                http_status=400,
            )

        clean_args = [str(a) for a in (args or [])]
        clean_deps = [validate_package_spec(d) for d in (dependencies or [])]

        norm_outputs: list[str] = []
        seen_out: set[str] = set()
        for out_p in outputs or []:
            np = normalize_relative_path(out_p)
            if np in seen_out:
                raise AppError(ErrorCode.INVALID_INPUT, f"Duplicate output path: {np}", http_status=400)
            seen_out.add(np)
            norm_outputs.append(np)

        if norm_outputs:
            self.authorizer.require_scope(auth, "file:write")

        canonical_params = {
            "workspace_id": workspace_id,
            "accelerator": acc,
            "inputs": norm_inputs,
            "entrypoint": norm_entry,
            "args": clean_args,
            "dependencies": clean_deps,
            "outputs": norm_outputs,
            "timeout_s": timeout_s,
            "storage_backend": storage_backend,
        }

        needs_approval = self._needs_owner_approval(acc)
        fresh_approval_url: list[str] = []

        def creator(conn) -> tuple[str, dict[str, Any]]:
            job_id = f"job_{secrets.token_hex(8)}"
            now_iso = self.db.clock.now_iso()
            artifact_state = "PENDING" if norm_outputs else "NONE"
            init_state = "AWAITING_APPROVAL" if needs_approval else "QUEUED"
            conn.execute(
                """
                INSERT INTO jobs(
                    job_id, workspace_id, owner_principal_id, storage_backend,
                    requested_accelerator, state, stage, execution_state,
                    artifact_state, cleanup_state, input_manifest_json,
                    entrypoint, args_json, dependencies_json, outputs_json,
                    timeout_s, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, 'NOT_ALLOCATED', ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    workspace_id,
                    auth.principal_id,
                    storage_backend,
                    acc,
                    init_state,
                    init_state,
                    artifact_state,
                    json.dumps(norm_inputs, separators=(",", ":")),
                    norm_entry,
                    json.dumps(clean_args, separators=(",", ":")),
                    json.dumps(clean_deps, separators=(",", ":")),
                    json.dumps(norm_outputs, separators=(",", ":")),
                    timeout_s,
                    now_iso,
                    now_iso,
                ),
            )
            for fid, rel_p in local_file_ids:
                conn.execute(
                    """
                    INSERT INTO job_files(job_id, file_id, role, logical_path, verified, created_at)
                    VALUES (?, ?, 'input', ?, 1, ?)
                    """,
                    (job_id, fid, rel_p, now_iso),
                )
            self.audit.record(
                trace_id=auth.trace_id,
                principal_id=auth.principal_id,
                key_id=auth.key_id,
                action="job.submit",
                resource_type="job",
                resource_id=job_id,
                outcome=init_state.lower(),
                detail={"workspace_id": workspace_id, "accelerator": acc, "storage_backend": storage_backend},
                conn=conn,
            )
            if needs_approval and self.approval_service is not None:
                ap = self.approval_service.create_approval(
                    kind="job",
                    target_id=job_id,
                    requester_principal_id=auth.principal_id,
                    summary={
                        "workspace_id": workspace_id,
                        "accelerator": acc,
                        "entrypoint": norm_entry,
                        "timeout_s": timeout_s,
                        "inputs": norm_inputs,
                        "dependencies": clean_deps,
                        "requester": auth.principal_name,
                    },
                    conn=conn,
                )
                fresh_approval_url.append(ap["approval_url"])
                return job_id, {
                    "job_id": job_id,
                    "state": "AWAITING_APPROVAL",
                    "approval_id": ap["approval_id"],
                    "expires_in_s": ap["expires_in_s"],
                    "poll_after_s": 30,
                }
            return job_id, {"job_id": job_id, "state": "QUEUED", "poll_after_s": 5}

        resp, replayed = self.db.idempotent_execute(
            principal_id=auth.principal_id,
            tool="submit_job",
            request_id=request_id,
            params=canonical_params,
            creator=creator,
        )
        out = dict(resp)
        if not replayed and fresh_approval_url:
            out["approval_url"] = fresh_approval_url[0]
        return out

    def cancel_job(self, auth: AuthContext, *, job_id: str, request_id: str) -> dict[str, Any]:
        job = self.authorizer.check_job_access(auth, job_id, need_cancel=True)

        def creator(conn) -> tuple[str, dict[str, Any]]:
            row = conn.execute(
                "SELECT state, cleanup_state, session_id FROM jobs WHERE job_id = ?", (job_id,)
            ).fetchone()
            assert row is not None
            cur_state = row["state"]
            cur_cleanup = row["cleanup_state"]
            sid = row["session_id"]
            now_iso = self.db.clock.now_iso()

            if cur_state in ("QUEUED", "AWAITING_APPROVAL", "PREFLIGHT"):
                conn.execute(
                    """
                    UPDATE jobs
                    SET state = 'CANCELLED', stage = 'CANCELLED', execution_state = 'CANCELLED',
                        cleanup_state = 'NOT_ALLOCATED', waiting_reason = NULL,
                        finished_at = ?, updated_at = ?
                    WHERE job_id = ?
                    """,
                    (now_iso, now_iso, job_id),
                )
                new_state, new_cleanup = "CANCELLED", "NOT_ALLOCATED"
            elif cur_state in ("PROVISIONING", "PREPARING", "RUNNING"):
                conn.execute(
                    "UPDATE jobs SET state = 'CANCEL_REQUESTED', updated_at = ? WHERE job_id = ?",
                    (now_iso, job_id),
                )
                new_state, new_cleanup = "CANCEL_REQUESTED", cur_cleanup
            elif cur_state == "UNKNOWN":
                srow = (
                    conn.execute("SELECT state, released_at FROM sessions WHERE session_id = ?", (sid,)).fetchone()
                    if sid
                    else None
                )
                if srow is None or srow["released_at"] is not None:
                    # Session was never created or already confirmed absent on Google -> finalize immediately
                    final_cleanup = "RELEASED" if srow is not None else "NOT_ALLOCATED"
                    conn.execute(
                        """
                        UPDATE jobs
                        SET state = 'CANCELLED', stage = 'CANCELLED', execution_state = 'CANCELLED',
                            cleanup_state = ?, waiting_reason = NULL,
                            finished_at = COALESCE(finished_at, ?), updated_at = ?
                        WHERE job_id = ?
                        """,
                        (final_cleanup, now_iso, now_iso, job_id),
                    )
                    # Release any lingering ACTIVE budget reservation for this job
                    bres = conn.execute(
                        "SELECT reservation_id, budget_date, amount_cu FROM budget_reservations WHERE target_id = ? AND status = 'ACTIVE'",
                        (job_id,),
                    ).fetchone()
                    if bres is not None:
                        bday = conn.execute(
                            "SELECT reserved_cu FROM budget_days WHERE budget_date = ?", (bres["budget_date"],)
                        ).fetchone()
                        if bday is not None:
                            new_res = max(Decimal("0"), Decimal(bday["reserved_cu"]) - Decimal(bres["amount_cu"]))
                            conn.execute(
                                "UPDATE budget_days SET reserved_cu = ?, updated_at = ? WHERE budget_date = ?",
                                (str(new_res), now_iso, bres["budget_date"]),
                            )
                        conn.execute(
                            "UPDATE budget_reservations SET status = 'SETTLED', updated_at = ? WHERE reservation_id = ?",
                            (now_iso, bres["reservation_id"]),
                        )
                    new_state, new_cleanup = "CANCELLED", final_cleanup
                else:
                    # Session still unverified -> mark CANCEL_REQUESTED and trigger Watchdog reconciliation
                    conn.execute(
                        "UPDATE jobs SET state = 'CANCEL_REQUESTED', updated_at = ? WHERE job_id = ?",
                        (now_iso, job_id),
                    )
                    if srow["state"] in ("UNKNOWN", "ALLOCATING"):
                        conn.execute(
                            "UPDATE sessions SET state = 'RELEASING', cleanup_state = 'PENDING', updated_at = ? WHERE session_id = ?",
                            (now_iso, sid),
                        )
                    new_state, new_cleanup = "CANCEL_REQUESTED", "PENDING"
            else:
                # COLLECTING / CLEANING / terminal states: never abort protected collection!
                new_state, new_cleanup = cur_state, cur_cleanup

            self.audit.record(
                trace_id=auth.trace_id,
                principal_id=auth.principal_id,
                key_id=auth.key_id,
                action="job.cancel",
                resource_type="job",
                resource_id=job_id,
                outcome=new_state.lower(),
                conn=conn,
            )
            return job_id, {"job_id": job_id, "state": new_state, "cleanup_state": new_cleanup}

        resp, _ = self.db.idempotent_execute(
            principal_id=auth.principal_id,
            tool="cancel_job",
            request_id=request_id,
            params={"job_id": job["job_id"]},
            creator=creator,
        )
        return resp
