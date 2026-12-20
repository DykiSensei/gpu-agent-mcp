"""P3.8/P3.9 tests: A25 keep-3 retention/corrupt protection/monotonic pointer, A26 safe resume + example script."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from gpu_agent_mcp.checkpoints.service import CheckpointService
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.providers.drive.client import DriveFileMetadata, FakeDriveVerifier
from gpu_agent_mcp.security.authz import IdentityService
from gpu_agent_mcp.storage.db import Database

REPO_ROOT = Path(__file__).resolve().parent.parent


async def test_a25_a26_checkpoint_keep3_corrupt_rejection_monotonic_and_resume(
    app, db: Database
) -> None:
    ident: IdentityService = app.state.identity
    verifier: FakeDriveVerifier = app.state.drive_verifier
    ckpt_svc: CheckpointService = app.state.checkpoint_service

    bot = ident.create_principal(name="train_bot")
    now = db.clock.now_iso()
    with db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO jobs(
                job_id, workspace_id, owner_principal_id, storage_backend,
                requested_accelerator, state, created_at, updated_at
            ) VALUES ('job_tr_1', ?, ?, 'google_drive', 'T4', 'RUNNING', ?, ?)
            """,
            (bot["private_workspace_id"], bot["principal_id"], now, now),
        )
    run_id = ckpt_svc.create_run(
        workspace_id=bot["private_workspace_id"], owner_principal_id=bot["principal_id"]
    )

    def put_part(fid: str, sha: str, size: int = 1024) -> dict:
        verifier.put(
            DriveFileMetadata(
                file_id=fid, name=f"{fid}.npz", size_bytes=size, sha256=sha,
                head_revision_id=f"rev_{fid}", parents=["root_1"], trashed=False,
            )
        )
        return {"path": f"{fid}.npz", "drive_file_id": fid, "drive_revision_id": f"rev_{fid}", "size_bytes": size, "sha256": sha}

    # Publish 3 valid generations (steps 10, 20, 30)
    c1 = await ckpt_svc.publish_and_verify_checkpoint(
        run_id=run_id, job_id="job_tr_1", attempt_no=1, step=10, epoch=1,
        parts=[put_part("f_g1", "sha_g1")], manifest={"step": 10},
    )
    c2 = await ckpt_svc.publish_and_verify_checkpoint(
        run_id=run_id, job_id="job_tr_1", attempt_no=1, step=20, epoch=2,
        parts=[put_part("f_g2", "sha_g2")], manifest={"step": 20},
    )
    c3 = await ckpt_svc.publish_and_verify_checkpoint(
        run_id=run_id, job_id="job_tr_1", attempt_no=1, step=30, epoch=3,
        parts=[put_part("f_g3", "sha_g3")], manifest={"step": 30},
    )
    assert c1["state"] == c2["state"] == c3["state"] == "VERIFIED"
    assert c3["pruned"] == []

    # A25: Corrupted 4th generation (Drive SHA mismatches claimed SHA) MUST FAIL & keep Gens 1-3 intact!
    put_part("f_g4_bad", "sha_ACTUAL_CORRUPT")
    c4_bad = await ckpt_svc.publish_and_verify_checkpoint(
        run_id=run_id, job_id="job_tr_1", attempt_no=1, step=35, epoch=3,
        parts=[{"path": "g4.npz", "drive_file_id": "f_g4_bad", "size_bytes": 1024, "sha256": "sha_EXPECTED"}],
        manifest={"step": 35},
    )
    assert c4_bad["state"] == "FAILED" and c4_bad["pruned"] == []
    assert not verifier.files["f_g1"].trashed

    # Valid 4th generation -> prunes oldest unreferenced Gen 1 (only Gens 2, 3, 4 remain!)
    c4_ok = await ckpt_svc.publish_and_verify_checkpoint(
        run_id=run_id, job_id="job_tr_1", attempt_no=1, step=35, epoch=3,
        parts=[put_part("f_g4_ok", "sha_g4_ok")], manifest={"step": 35},
    )
    assert c4_ok["state"] == "VERIFIED"
    assert c4_ok["pruned"] == [c1["checkpoint_id"]]
    assert verifier.files["f_g1"].trashed is True
    assert not verifier.files["f_g2"].trashed

    # Referenced checkpoint (Gen 2) is protected from pruning even when Gen 5 arrives!
    ckpt_svc.set_referenced(c2["checkpoint_id"], True)
    c5 = await ckpt_svc.publish_and_verify_checkpoint(
        run_id=run_id, job_id="job_tr_1", attempt_no=1, step=40, epoch=4,
        parts=[put_part("f_g5", "sha_g5")], manifest={"step": 40},
    )
    assert c5["state"] == "VERIFIED" and c2["checkpoint_id"] not in c5["pruned"]
    assert not verifier.files["f_g2"].trashed

    # Late arriving older step (step=15) does NOT regress monotonic latest_verified pointer!
    await ckpt_svc.publish_and_verify_checkpoint(
        run_id=run_id, job_id="job_tr_1", attempt_no=1, step=15, epoch=1,
        parts=[put_part("f_late", "sha_late")], manifest={"step": 15},
    )
    latest = ckpt_svc.resolve_resume_checkpoint(run_id=run_id, resume_from="latest_verified")
    assert latest["step"] == 40 and latest["checkpoint_id"] == c5["checkpoint_id"]

    # A26: Explicitly specifying corrupted/failed checkpoint ID MUST FAIL (refuses unsafe resume)!
    with pytest.raises(AppError) as exc:
        ckpt_svc.resolve_resume_checkpoint(run_id=run_id, resume_from=c4_bad["checkpoint_id"])
    assert exc.value.code == ErrorCode.CONFLICT


def test_example_train_resumable_script_bit_exact_resume(tmp_path: Path) -> None:
    script = REPO_ROOT / "examples" / "train_resumable.py"
    assert script.is_file()

    base_dir = tmp_path / "base"
    base_dir.mkdir()
    r_base = subprocess.run(
        [sys.executable, str(script), "--total-steps", "40", "--save-every-steps", "40"],
        cwd=base_dir, capture_output=True, text=True, check=True,
    )
    base_metrics = json.loads(r_base.stdout.strip())

    res_dir = tmp_path / "resumed"
    res_dir.mkdir()
    subprocess.run(
        [sys.executable, str(script), "--total-steps", "30", "--save-every-steps", "10"],
        cwd=res_dir, capture_output=True, text=True, check=True,
    )
    m30 = json.loads((res_dir / "checkpoints" / "ckpt_step_30.manifest.json").read_text(encoding="utf-8"))
    part = m30["parts"][0]
    r_res = subprocess.run(
        [
            sys.executable, str(script),
            "--total-steps", "40",
            "--resume-file", str(res_dir / "checkpoints" / part["path"]),
            "--resume-sha256", part["sha256"],
        ],
        cwd=res_dir, capture_output=True, text=True, check=True,
    )
    res_metrics = json.loads(r_res.stdout.strip())
    assert res_metrics == base_metrics
