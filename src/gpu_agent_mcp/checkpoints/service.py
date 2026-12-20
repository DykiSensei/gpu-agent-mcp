"""Checkpoint lifecycle (WRITING->UPLOADING->VERIFYING->VERIFIED), keep-3 pruning, and safe resume (A25/A26)."""

from __future__ import annotations

import json
import secrets
from typing import Any

from gpu_agent_mcp.config import AppConfig
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.providers.drive.client import DriveVerifier
from gpu_agent_mcp.storage.db import Database


class CheckpointService:
    def __init__(
        self,
        *,
        config: AppConfig,
        db: Database,
        drive_verifier: DriveVerifier,
    ) -> None:
        self.config = config
        self.db = db
        self.drive_verifier = drive_verifier

    def create_run(self, *, workspace_id: str, owner_principal_id: str) -> str:
        run_id = f"run_{secrets.token_hex(6)}"
        now_iso = self.db.clock.now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO training_runs(run_id, workspace_id, owner_principal_id, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (run_id, workspace_id, owner_principal_id, now_iso, now_iso),
            )
        return run_id

    async def publish_and_verify_checkpoint(
        self,
        *,
        run_id: str,
        job_id: str,
        attempt_no: int,
        step: int,
        epoch: int,
        parts: list[dict[str, Any]],
        manifest: dict[str, Any],
    ) -> dict[str, Any]:
        """Verify all checkpoint parts via Drive REST SHA-256; update latest pointer monotonically; prune > keep_verified."""
        ckpt_id = f"ckpt_{secrets.token_hex(6)}"
        now_iso = self.db.clock.now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO checkpoints(
                    checkpoint_id, run_id, job_id, attempt_no, step, epoch,
                    state, manifest_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'VERIFYING', ?, ?)
                """,
                (ckpt_id, run_id, job_id, attempt_no, step, epoch, json.dumps(manifest), now_iso),
            )
            for p in parts:
                conn.execute(
                    """
                    INSERT INTO checkpoint_parts(
                        part_id, checkpoint_id, logical_path, drive_file_id,
                        drive_revision_id, size_bytes, sha256, verified, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                    """,
                    (
                        f"cpart_{secrets.token_hex(6)}",
                        ckpt_id,
                        p["path"],
                        p["drive_file_id"],
                        p.get("drive_revision_id"),
                        int(p["size_bytes"]),
                        p["sha256"],
                        now_iso,
                    ),
                )

        # Independently verify every part via DriveVerifier (SHA-256 + size + not trashed)
        all_ok = True
        for p in parts:
            try:
                meta = await self.drive_verifier.get_metadata(p["drive_file_id"])
                if (
                    meta.trashed
                    or meta.size_bytes != int(p["size_bytes"])
                    or meta.sha256 != p["sha256"]
                ):
                    all_ok = False
                    break
            except AppError:
                all_ok = False
                break

        if not all_ok:
            # Corrupted generation MUST FAIL and MUST NOT prune any existing verified generations (A25)!
            with self.db.transaction() as conn:
                conn.execute(
                    "UPDATE checkpoints SET state = 'FAILED' WHERE checkpoint_id = ?", (ckpt_id,)
                )
            return {"checkpoint_id": ckpt_id, "state": "FAILED", "pruned": []}

        # Mark verified & update monotonic latest_verified pointer (late older step cannot overwrite newer!)
        ver_iso = self.db.clock.now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE checkpoint_parts SET verified = 1 WHERE checkpoint_id = ?", (ckpt_id,)
            )
            conn.execute(
                "UPDATE checkpoints SET state = 'VERIFIED', verified_at = ? WHERE checkpoint_id = ?",
                (ver_iso, ckpt_id),
            )
            run_row = conn.execute(
                "SELECT latest_verified_step FROM training_runs WHERE run_id = ?", (run_id,)
            ).fetchone()
            if run_row is not None and step > int(run_row["latest_verified_step"]):
                conn.execute(
                    """
                    UPDATE training_runs
                    SET latest_verified_checkpoint_id = ?, latest_verified_step = ?, updated_at = ?
                    WHERE run_id = ?
                    """,
                    (ckpt_id, step, ver_iso, run_id),
                )

            # Determine pruning candidates: keep last N verified + any referenced checkpoint (A25)
            keep_n = self.config.policy.checkpoint.keep_verified
            verified_rows = conn.execute(
                """
                SELECT checkpoint_id, step, is_referenced
                FROM checkpoints
                WHERE run_id = ? AND state = 'VERIFIED'
                ORDER BY step DESC, created_at DESC
                """,
                (run_id,),
            ).fetchall()

        to_prune_ids: list[str] = []
        for idx, r in enumerate(verified_rows):
            if idx >= keep_n and int(r["is_referenced"]) == 0:
                to_prune_ids.append(r["checkpoint_id"])

        pruned: list[str] = []
        for old_cid in to_prune_ids:
            with self.db.read_conn() as conn:
                old_parts = conn.execute(
                    "SELECT drive_file_id FROM checkpoint_parts WHERE checkpoint_id = ?", (old_cid,)
                ).fetchall()
            prune_ok = True
            for op in old_parts:
                try:
                    await self.drive_verifier.trash_file(op["drive_file_id"])
                except AppError:
                    prune_ok = False
            if prune_ok:
                with self.db.transaction() as conn:
                    conn.execute(
                        "UPDATE checkpoints SET state = 'PRUNED' WHERE checkpoint_id = ?", (old_cid,)
                    )
                pruned.append(old_cid)

        return {"checkpoint_id": ckpt_id, "state": "VERIFIED", "pruned": pruned}

    def set_referenced(self, checkpoint_id: str, referenced: bool) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE checkpoints SET is_referenced = ? WHERE checkpoint_id = ?",
                (1 if referenced else 0, checkpoint_id),
            )

    def resolve_resume_checkpoint(
        self, *, run_id: str, resume_from: str = "latest_verified"
    ) -> dict[str, Any]:
        """A26: Resolve verified checkpoint for resume; explicit unverified/corrupted ID MUST FAIL."""
        with self.db.read_conn() as conn:
            if resume_from == "latest_verified":
                row = conn.execute(
                    """
                    SELECT * FROM checkpoints
                    WHERE run_id = ? AND state = 'VERIFIED'
                    ORDER BY step DESC, created_at DESC
                    LIMIT 1
                    """,
                    (run_id,),
                ).fetchone()
                if row is None:
                    raise AppError(
                        ErrorCode.NOT_FOUND,
                        f"No verified checkpoint available for run {run_id}",
                        http_status=404,
                    )
            else:
                row = conn.execute(
                    "SELECT * FROM checkpoints WHERE run_id = ? AND checkpoint_id = ?",
                    (run_id, resume_from),
                ).fetchone()
                if row is None:
                    raise AppError(
                        ErrorCode.NOT_FOUND,
                        f"Checkpoint '{resume_from}' not found in run {run_id}",
                        http_status=404,
                    )
                if row["state"] != "VERIFIED":
                    raise AppError(
                        ErrorCode.CONFLICT,
                        f"Checkpoint '{resume_from}' is not VERIFIED (state={row['state']}); refusing unsafe resume",
                        http_status=409,
                    )
            parts = [
                dict(p)
                for p in conn.execute(
                    "SELECT logical_path, drive_file_id, drive_revision_id, size_bytes, sha256 FROM checkpoint_parts WHERE checkpoint_id = ?",
                    (row["checkpoint_id"],),
                ).fetchall()
            ]
        return {
            "checkpoint_id": row["checkpoint_id"],
            "run_id": row["run_id"],
            "step": row["step"],
            "epoch": row["epoch"],
            "manifest": json.loads(row["manifest_json"]),
            "parts": parts,
        }
