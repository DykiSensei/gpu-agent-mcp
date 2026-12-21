"""Tests for uncapped upstream-delegated concurrency, Google cap backoff, 30m rolling budget, and 12h/2h duration limits."""

from __future__ import annotations

import asyncio
import json
from decimal import Decimal

import pytest

from gpu_agent_mcp.api.app import create_app
from gpu_agent_mcp.clock import FakeClock
from gpu_agent_mcp.config import (
    AllocationConfig,
    AppConfig,
    BudgetConfig,
    PathsConfig,
    PolicyConfig,
    SecurityConfig,
)
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.providers.colab.mock import FakeColabProvider
from tests.conftest import TEST_HMAC_SECRET


def _make_cfg(tmp_path, *, daily_cu_limit: float = 6.0, rolling_slice_s: int = 1800) -> AppConfig:
    return AppConfig(
        policy=PolicyConfig(
            budget=BudgetConfig(daily_cu_limit=daily_cu_limit, rolling_slice_s=rolling_slice_s),
            allocation=AllocationConfig(
                max_gpu_sessions=0,
                max_cpu_sessions=0,
                max_task_minutes=720,
                max_session_minutes=120,
            ),
        ),
        paths=PathsConfig(
            state_dir=tmp_path / "state",
            files_dir=tmp_path / "files",
            worker_home=tmp_path / "worker",
        ),
        security=SecurityConfig(key_hmac_secret=TEST_HMAC_SECRET),
    )


async def test_concurrent_gpu_and_cpu_jobs_with_upstream_cap_backoff_and_wakeup(
    tmp_path, fake_clock: FakeClock
) -> None:
    cfg = _make_cfg(tmp_path, daily_cu_limit=30.0)
    provider = FakeColabProvider(clock=fake_clock)
    app = create_app(cfg, provider=provider, clock=fake_clock, host_free_floor_bytes=0)
    worker = app.state.worker
    worker.release_check_delay_s = 0.0
    worker.upstream_backoff_s = 30.0

    bot = app.state.identity.create_principal(name="conc_bot")
    ctx = app.state.identity.authenticate_api_key(
        app.state.identity.create_api_key(principal_id=bot["principal_id"])["api_key"]
    )
    ws_id = bot["private_workspace_id"]
    wf = app.state.file_service.write_text_file(
        ctx, workspace_id=ws_id, path="run.py", text="print('hi')\n", request_id="wf-1"
    )

    # Submit 2 T4 jobs + 1 CPU job (advance clock by 1s each so FIFO order is deterministic)
    j1 = app.state.job_service.submit_job(
        ctx, workspace_id=ws_id, request_id="j1", accelerator="T4",
        inputs=[{"file_id": wf["file_id"], "path": "run.py"}], entrypoint="run.py", timeout_s=600,
    )["job_id"]
    fake_clock.advance(seconds=1)
    j2 = app.state.job_service.submit_job(
        ctx, workspace_id=ws_id, request_id="j2", accelerator="T4",
        inputs=[{"file_id": wf["file_id"], "path": "run.py"}], entrypoint="run.py", timeout_s=600,
    )["job_id"]
    fake_clock.advance(seconds=1)
    j_cpu = app.state.job_service.submit_job(
        ctx, workspace_id=ws_id, request_id="j3", accelerator="CPU",
        inputs=[{"file_id": wf["file_id"], "path": "run.py"}], entrypoint="run.py", timeout_s=600,
    )["job_id"]

    # Simulate Google allowing only 1 concurrent GPU right now ("Too many active sessions"), while CPU is fine!
    j1_running = asyncio.Event()
    release_j1 = asyncio.Event()
    orig_new = provider.new_session
    orig_exec = provider.exec_file

    async def capped_new_session(*, name, accelerator, config_file, high_mem=False):
        active_gpus = [s for s in provider._sessions.values() if s.hardware.upper() != "CPU"]
        if accelerator.upper() != "CPU" and len(active_gpus) >= 1:
            raise AppError(
                ErrorCode.RESOURCE_UNAVAILABLE,
                "colab new failed (rc=1): Too many active sessions",
                http_status=503,
                retryable=True,
            )
        return await orig_new(name=name, accelerator=accelerator, config_file=config_file, high_mem=high_mem)

    async def gated_exec(*args, **kwargs):
        if kwargs["script_path"].name == "_gpu_agent_run.py" and not j1_running.is_set():
            j1_running.set()
            await release_j1.wait()
        return await orig_exec(*args, **kwargs)

    provider.new_session = capped_new_session  # type: ignore[method-assign]
    provider.exec_file = gated_exec  # type: ignore[method-assign]

    # Claim and launch j1 concurrently
    c1 = worker.claim_next_queued_job()
    assert c1 is not None and c1["job_id"] == j1
    t1 = asyncio.create_task(worker.run_claimed_job(c1))
    await asyncio.wait_for(j1_running.wait(), timeout=2.0)

    # While j1 is running, claim & attempt j2 -> Google rejects -> j2 MUST re-queue cleanly with WAITING_UPSTREAM_CAPACITY!
    c2 = worker.claim_next_queued_job()
    assert c2 is not None and c2["job_id"] == j2
    await worker.run_claimed_job(c2)

    j2_info = app.state.query_service.get_job(ctx, job_id=j2)
    assert j2_info["state"] == "QUEUED"
    assert j2_info["waiting_reason"] == "WAITING_UPSTREAM_CAPACITY"

    # get_usage() exposes live concurrency state & upstream GPU backoff
    u = await app.state.query_service.get_usage(ctx)
    assert u["concurrency"]["mode"] == "upstream_managed"
    assert u["concurrency"]["active_gpu_sessions"] == 1
    assert u["concurrency"]["upstream_gpu_backoff_until"] is not None
    assert u["concurrency"]["upstream_gpu_backoff_reason"] == "WAITING_UPSTREAM_CAPACITY"

    # CPU job MUST bypass GPU backoff and run immediately in parallel!
    c_cpu = worker.claim_next_queued_job()
    assert c_cpu is not None and c_cpu["job_id"] == j_cpu
    await worker.run_claimed_job(c_cpu)
    assert app.state.query_service.get_job(ctx, job_id=j_cpu)["state"] == "SUCCEEDED"

    # Finish j1 -> immediately clears upstream GPU backoff so j2 can claim & succeed without waiting 30s!
    release_j1.set()
    await asyncio.wait_for(t1, timeout=2.0)
    assert app.state.query_service.get_job(ctx, job_id=j1)["state"] == "SUCCEEDED"

    c2_retry = worker.claim_next_queued_job()
    assert c2_retry is not None and c2_retry["job_id"] == j2
    await worker.run_claimed_job(c2_retry)
    assert app.state.query_service.get_job(ctx, job_id=j2)["state"] == "SUCCEEDED"


async def test_rolling_30m_budget_reservation_allows_6h_job_and_collects_artifacts_on_budget_exhaustion(
    tmp_path, fake_clock: FakeClock
) -> None:
    # Daily limit = 1.5 CU, T4 = 1.32 CU/h -> 30m slice = 0.66 CU!
    # A 6-hour (21600s) T4 job needs 7.92 CU full, which WOULD fail without rolling slices,
    # but starts immediately with rolling 30m reservation, then stops gracefully & collects outputs when daily CU hits 0!
    cfg = _make_cfg(tmp_path, daily_cu_limit=1.5, rolling_slice_s=1800)
    provider = FakeColabProvider(clock=fake_clock)
    app = create_app(cfg, provider=provider, clock=fake_clock, host_free_floor_bytes=0)
    worker = app.state.worker
    worker.release_check_delay_s = 0.0
    worker.cancel_poll_s = 0.02
    worker.rolling_poll_s = 0.02

    bot = app.state.identity.create_principal(name="rolling_bot")
    ctx = app.state.identity.authenticate_api_key(
        app.state.identity.create_api_key(principal_id=bot["principal_id"])["api_key"]
    )
    ws_id = bot["private_workspace_id"]
    wf = app.state.file_service.write_text_file(
        ctx, workspace_id=ws_id, path="train.py", text="print('train')\n", request_id="wf-r1"
    )

    # Verify 12h async allowed (43200s) & >12h rejected; interactive session capped at 2h (7200s)!
    with pytest.raises(AppError) as exc_12h:
        app.state.job_service.submit_job(
            ctx, workspace_id=ws_id, request_id="too-long", accelerator="T4",
            inputs=[{"file_id": wf["file_id"], "path": "train.py"}], entrypoint="train.py", timeout_s=43201,
        )
    assert exc_12h.value.code == ErrorCode.INVALID_INPUT

    with pytest.raises(AppError) as exc_sess_2h:
        app.state.session_service.create_session(
            ctx, workspace_id=ws_id, accelerator="T4", request_id="sess-too-long", timeout_s=7201
        )
    assert exc_sess_2h.value.code == ErrorCode.INVALID_INPUT

    # Submit 6-hour T4 job (21600s) with output checkpoint
    sub = app.state.job_service.submit_job(
        ctx, workspace_id=ws_id, request_id="j-6h", accelerator="T4",
        inputs=[{"file_id": wf["file_id"], "path": "train.py"}],
        entrypoint="train.py", outputs=["ckpt.json"], timeout_s=21600,
    )
    jid = sub["job_id"]

    # Simulate long run: seed ckpt.json into remote fs before advancing fake_clock past 1.5 CU (~70 min of T4)
    orig_exec = provider.exec_file

    async def rolling_exec(*args, **kwargs):
        if kwargs["script_path"].name == "_gpu_agent_run.py":
            name = kwargs["name"]
            fs = provider._remote_fs.setdefault(name, {})
            for rpath, raw in list(fs.items()):
                if rpath.endswith("/_gpu_agent_spec.json"):
                    spec = json.loads(raw.decode("utf-8"))
                    fs[f"{spec['job_dir']}/ckpt.json"] = b'{"epoch": 5}\n'
            # Advance fake_clock by 40 minutes (0.88 CU) then another 40 minutes (total 1.76 CU > 1.5 CU!)
            fake_clock.advance(seconds=2400)
            await asyncio.sleep(0.06)
            fake_clock.advance(seconds=2400)
            await asyncio.sleep(5.0)  # Should be interrupted promptly by _BudgetExhausted!
        return await orig_exec(*args, **kwargs)

    provider.exec_file = rolling_exec  # type: ignore[method-assign]
    await asyncio.wait_for(worker.process_next_job(), timeout=3.0)

    j = app.state.query_service.get_job(ctx, job_id=jid)
    assert j["state"] == "FAILED"
    assert j["error"]["code"] == ErrorCode.BUDGET_LOW
    assert j["artifact_state"] == "VERIFIED"  # Checkpoint was rescued before VM shutdown!
    assert j["cleanup_state"] == "RELEASED"

    arts = app.state.query_service.get_artifacts(ctx, job_id=jid)
    assert len(arts["artifacts"]) == 1 and arts["artifacts"][0]["path"] == "ckpt.json"

    # Reservation must be 0 and estimated_used_cu must reflect real consumption (~1.76 CU, no double-count!)
    u = await app.state.query_service.get_usage(ctx)
    assert u["daily_budget"]["reserved_cu"] == 0.0
    assert 1.5 <= u["daily_budget"]["estimated_used_cu"] <= 2.0


async def test_temporary_budget_reservation_contention_queues_instead_of_failing(
    tmp_path, fake_clock: FakeClock
) -> None:
    # Daily limit = 1.0 CU, 30m T4 slice = 0.66 CU.
    # Job 1 reserves 0.66 CU (leaving 0.34 CU available now, while unreserved daily is still 1.0 >= 0.66).
    # Job 2 should stay QUEUED with WAITING_BUDGET_SETTLEMENT instead of failing!
    cfg = _make_cfg(tmp_path, daily_cu_limit=1.0, rolling_slice_s=1800)
    provider = FakeColabProvider(clock=fake_clock)
    app = create_app(cfg, provider=provider, clock=fake_clock, host_free_floor_bytes=0)
    worker = app.state.worker
    worker.release_check_delay_s = 0.0

    bot = app.state.identity.create_principal(name="budget_wait_bot")
    ctx = app.state.identity.authenticate_api_key(
        app.state.identity.create_api_key(principal_id=bot["principal_id"])["api_key"]
    )
    ws_id = bot["private_workspace_id"]
    wf = app.state.file_service.write_text_file(
        ctx, workspace_id=ws_id, path="m.py", text="print(1)\n", request_id="wf-bw"
    )

    # Pre-lock an active reservation from another running job (0.66 CU)
    app.state.budget_service.reserve_for_allocation(
        target_id="other_running_job",
        accelerator="T4",
        duration_s=1800,
        account_balance_cu=Decimal("390.00"),
    )

    j2 = app.state.job_service.submit_job(
        ctx, workspace_id=ws_id, request_id="j-wait-budget", accelerator="T4",
        inputs=[{"file_id": wf["file_id"], "path": "m.py"}], entrypoint="m.py", timeout_s=1800,
    )["job_id"]

    await worker.process_next_job()
    info = app.state.query_service.get_job(ctx, job_id=j2)
    assert info["state"] == "QUEUED"
    assert info["waiting_reason"] == "WAITING_BUDGET_SETTLEMENT"

    # Once other_running_job settles (used only 0.05 CU), backoff clears and j2 succeeds!
    app.state.budget_service.settle_reservation(target_id="other_running_job", actual_used_cu=Decimal("0.05"))
    worker.notify_session_released(is_gpu=True)
    await worker.process_next_job()
    assert app.state.query_service.get_job(ctx, job_id=j2)["state"] == "SUCCEEDED"


async def test_allocation_unknown_timeout_verifies_backend_and_frees_reservation(
    tmp_path, fake_clock: FakeClock
) -> None:
    cfg = _make_cfg(tmp_path, daily_cu_limit=30.0, rolling_slice_s=1800)
    provider = FakeColabProvider(clock=fake_clock)
    app = create_app(cfg, provider=provider, clock=fake_clock, host_free_floor_bytes=0)
    worker = app.state.worker
    worker.release_check_delay_s = 0.0

    bot = app.state.identity.create_principal(name="alloc_timeout_bot")
    ctx = app.state.identity.authenticate_api_key(
        app.state.identity.create_api_key(principal_id=bot["principal_id"])["api_key"]
    )
    ws_id = bot["private_workspace_id"]
    wf = app.state.file_service.write_text_file(
        ctx, workspace_id=ws_id, path="m.py", text="print(1)\n", request_id="wf-at"
    )

    async def timeout_new_session(**_kwargs):
        raise AppError(ErrorCode.ALLOCATION_UNKNOWN, "Colab CLI 'new' timed out after 150.0s", http_status=504)

    provider.new_session = timeout_new_session  # type: ignore[method-assign]

    jid = app.state.job_service.submit_job(
        ctx, workspace_id=ws_id, request_id="j-l4-timeout", accelerator="L4",
        inputs=[{"file_id": wf["file_id"], "path": "m.py"}], entrypoint="m.py", timeout_s=3600,
    )["job_id"]

    await worker.process_next_job()
    info = app.state.query_service.get_job(ctx, job_id=jid)
    assert info["state"] == "FAILED"
    assert info["cleanup_state"] == "NOT_ALLOCATED"
    assert info["error"]["code"] == ErrorCode.ALLOCATION_UNKNOWN

    # Budget reservation (1.20 CU for L4 30m slice) must be immediately freed!
    u = await app.state.query_service.get_usage(ctx)
    assert u["daily_budget"]["reserved_cu"] == 0.0
    assert u["concurrency"]["active_gpu_sessions"] == 0


async def test_cancel_during_provisioning_and_cancel_unknown_job_frees_budget(
    tmp_path, fake_clock: FakeClock
) -> None:
    cfg = _make_cfg(tmp_path, daily_cu_limit=30.0, rolling_slice_s=1800)
    provider = FakeColabProvider(clock=fake_clock)
    app = create_app(cfg, provider=provider, clock=fake_clock, host_free_floor_bytes=0)
    worker = app.state.worker
    worker.release_check_delay_s = 0.0
    worker.cancel_poll_s = 0.02

    bot = app.state.identity.create_principal(name="cancel_prov_bot")
    ctx = app.state.identity.authenticate_api_key(
        app.state.identity.create_api_key(principal_id=bot["principal_id"])["api_key"]
    )
    ws_id = bot["private_workspace_id"]
    wf = app.state.file_service.write_text_file(
        ctx, workspace_id=ws_id, path="m.py", text="print(1)\n", request_id="wf-cp"
    )

    entered = asyncio.Event()

    async def slow_new_session(**_kwargs):
        entered.set()
        await asyncio.sleep(10.0)
        raise AssertionError("should have been cancelled")

    provider.new_session = slow_new_session  # type: ignore[method-assign]

    jid = app.state.job_service.submit_job(
        ctx, workspace_id=ws_id, request_id="j-cancel-prov", accelerator="L4",
        inputs=[{"file_id": wf["file_id"], "path": "m.py"}], entrypoint="m.py", timeout_s=3600,
    )["job_id"]

    task = asyncio.create_task(worker.process_next_job())
    await asyncio.wait_for(entered.wait(), timeout=2.0)

    c_res = app.state.job_service.cancel_job(ctx, job_id=jid, request_id="cancel-1")
    assert c_res["state"] == "CANCEL_REQUESTED"
    await asyncio.wait_for(task, timeout=2.0)

    info = app.state.query_service.get_job(ctx, job_id=jid)
    assert info["state"] == "CANCELLED"
    assert info["cleanup_state"] == "NOT_ALLOCATED"
    u = await app.state.query_service.get_usage(ctx)
    assert u["daily_budget"]["reserved_cu"] == 0.0

    # Also verify cancel_job works on a legacy UNKNOWN job whose session was already released
    jid2 = app.state.job_service.submit_job(
        ctx, workspace_id=ws_id, request_id="j-legacy-unk", accelerator="L4",
        inputs=[{"file_id": wf["file_id"], "path": "m.py"}], entrypoint="m.py", timeout_s=3600,
    )["job_id"]
    now_iso = app.state.db.clock.now_iso()
    app.state.budget_service.reserve_for_allocation(
        target_id=jid2, accelerator="L4", duration_s=1800, account_balance_cu=Decimal("380.0")
    )
    with app.state.db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO sessions(
                session_id, workspace_id, owner_principal_id, colab_name, requested_accelerator,
                state, cleanup_state, is_gpu_slot, slot_active, idle_timeout_s,
                released_at, created_at, updated_at
            ) VALUES ('sess_rel_unk', ?, ?, 'ga-relunk', 'L4', 'RELEASED', 'RELEASED', 1, 0, 180, ?, ?, ?)
            """,
            (ws_id, bot["principal_id"], now_iso, now_iso, now_iso),
        )
        conn.execute(
            "UPDATE jobs SET session_id = 'sess_rel_unk', state = 'UNKNOWN', cleanup_state = 'UNKNOWN' WHERE job_id = ?",
            (jid2,),
        )

    c2 = app.state.job_service.cancel_job(ctx, job_id=jid2, request_id="cancel-unk")
    assert c2["state"] == "CANCELLED"
    assert c2["cleanup_state"] == "RELEASED"
    u2 = await app.state.query_service.get_usage(ctx)
    assert u2["daily_budget"]["reserved_cu"] == 0.0


async def test_watchdog_reconciles_unknown_session_and_cascades_to_job_and_budget(
    tmp_path, fake_clock: FakeClock
) -> None:
    cfg = _make_cfg(tmp_path, daily_cu_limit=30.0, rolling_slice_s=1800)
    provider = FakeColabProvider(clock=fake_clock)
    app = create_app(cfg, provider=provider, clock=fake_clock, host_free_floor_bytes=0)
    watchdog = app.state.watchdog
    watchdog.release_check_delay_s = 0.0

    bot = app.state.identity.create_principal(name="wd_unk_bot")
    ctx = app.state.identity.authenticate_api_key(
        app.state.identity.create_api_key(principal_id=bot["principal_id"])["api_key"]
    )
    ws_id = bot["private_workspace_id"]
    wf = app.state.file_service.write_text_file(
        ctx, workspace_id=ws_id, path="m.py", text="print(1)\n", request_id="wf-wd"
    )
    jid = app.state.job_service.submit_job(
        ctx, workspace_id=ws_id, request_id="j-wd-unk", accelerator="L4",
        inputs=[{"file_id": wf["file_id"], "path": "m.py"}], entrypoint="m.py", timeout_s=3600,
    )["job_id"]
    now_iso = app.state.db.clock.now_iso()
    app.state.budget_service.reserve_for_allocation(
        target_id=jid, accelerator="L4", duration_s=1800, account_balance_cu=Decimal("380.0")
    )
    with app.state.db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO sessions(
                session_id, workspace_id, owner_principal_id, colab_name, requested_accelerator,
                state, cleanup_state, is_gpu_slot, slot_active, idle_timeout_s,
                created_at, updated_at
            ) VALUES ('sess_wd_unk', ?, ?, 'ga-wdunk', 'L4', 'UNKNOWN', 'UNKNOWN', 1, 1, 180, ?, ?)
            """,
            (ws_id, bot["principal_id"], now_iso, now_iso),
        )
        conn.execute(
            "UPDATE jobs SET session_id = 'sess_wd_unk', state = 'UNKNOWN', cleanup_state = 'UNKNOWN' WHERE job_id = ?",
            (jid,),
        )

    summary = await watchdog.run_once()
    assert "sess_wd_unk" in summary["reaped_cleanup"]
    info = app.state.query_service.get_job(ctx, job_id=jid)
    assert info["state"] == "FAILED"
    assert info["cleanup_state"] == "RELEASED"
    u = await app.state.query_service.get_usage(ctx)
    assert u["daily_budget"]["reserved_cu"] == 0.0


async def test_drive_backed_large_file_id_input_bypasses_local_size_cap(
    tmp_path, fake_clock: FakeClock
) -> None:
    from gpu_agent_mcp.config import DriveConfig
    from gpu_agent_mcp.providers.drive.client import DriveFileMetadata, FakeDriveVerifier

    cfg = _make_cfg(tmp_path, daily_cu_limit=30.0)
    cfg.policy.drive = DriveConfig(enabled=True, root_folder_id="drv_root_01")
    provider = FakeColabProvider(clock=fake_clock)
    verifier = FakeDriveVerifier()
    sha = "a" * 64
    verifier.put(
        DriveFileMetadata(
            file_id="drv_sdxl_vae_167m",
            name="sdxl_vae.safetensors",
            size_bytes=167 * 1024 * 1024,
            sha256=sha,
            head_revision_id="rev_vae_1",
            parents=["drv_root_01"],
            trashed=False,
        )
    )
    app = create_app(cfg, provider=provider, drive_verifier=verifier, clock=fake_clock, host_free_floor_bytes=0)
    worker = app.state.worker
    worker.release_check_delay_s = 0.0

    bot = app.state.identity.create_principal(name="drive_coldread_bot")
    ctx = app.state.identity.authenticate_api_key(
        app.state.identity.create_api_key(principal_id=bot["principal_id"])["api_key"]
    )
    ws_id = bot["private_workspace_id"]
    wf = app.state.file_service.write_text_file(
        ctx, workspace_id=ws_id, path="run.py", text="print('ok')\n", request_id="wf-vae-run"
    )
    prev = app.state.job_service.submit_job(
        ctx,
        workspace_id=ws_id,
        request_id="j-vae-prev",
        accelerator="CPU",
        storage_backend="google_drive",
        inputs=[{"file_id": wf["file_id"], "path": "run.py"}],
        entrypoint="run.py",
    )
    # Publish a 167 MiB Drive artifact into files table (simulating output of previous job)
    pub = app.state.file_service.publish_drive_artifact(
        workspace_id=ws_id,
        owner_principal_id=bot["principal_id"],
        job_id=prev["job_id"],
        logical_path="weights/sdxl_vae.safetensors",
        drive_file_id="drv_sdxl_vae_167m",
        drive_revision_id="rev_vae_1",
        size_bytes=167 * 1024 * 1024,
        sha256=sha,
    )
    drive_file_rec_id = pub["file_id"]

    # Passing Drive-backed file_id with local backend must clearly tell caller to use google_drive
    with pytest.raises(AppError) as exc_local:
        app.state.job_service.submit_job(
            ctx,
            workspace_id=ws_id,
            request_id="j-vae-local-err",
            accelerator="CPU",
            storage_backend="local",
            inputs=[
                {"file_id": wf["file_id"], "path": "run.py"},
                {"file_id": drive_file_rec_id, "path": "weights/sdxl_vae.safetensors"},
            ],
            entrypoint="run.py",
        )
    assert exc_local.value.code == ErrorCode.INVALID_INPUT

    # Passing Drive-backed 167 MiB file_id with storage_backend='google_drive' must bypass 16 MiB local cap!
    sub = app.state.job_service.submit_job(
        ctx,
        workspace_id=ws_id,
        request_id="j-vae-drive-ok",
        accelerator="CPU",
        storage_backend="google_drive",
        inputs=[
            {"file_id": wf["file_id"], "path": "run.py"},
            {"file_id": drive_file_rec_id, "path": "weights/sdxl_vae.safetensors"},
        ],
        entrypoint="run.py",
    )
    jid = sub["job_id"]
    with app.state.db.read_conn() as conn:
        manifest = json.loads(
            conn.execute("SELECT input_manifest_json FROM jobs WHERE job_id = ?", (jid,)).fetchone()[0]
        )
    vae_entry = next(m for m in manifest if m["path"] == "weights/sdxl_vae.safetensors")
    assert vae_entry["source"] == "google_drive"
    assert vae_entry["drive_file_id"] == "drv_sdxl_vae_167m"
    assert vae_entry["revision_id"] == "rev_vae_1"
    assert vae_entry["sha256"] == sha

    await worker.process_next_job()
    assert app.state.query_service.get_job(ctx, job_id=jid)["state"] == "SUCCEEDED"


async def test_interactive_session_worker_rpc_and_scheduler_isolation(
    tmp_path, fake_clock: FakeClock
) -> None:
    import httpx

    from gpu_agent_mcp.sessions.service import compute_internal_worker_token
    from gpu_agent_mcp.worker.main import _build_internal_broker_app

    cfg = _make_cfg(tmp_path, daily_cu_limit=30.0)
    provider = FakeColabProvider(clock=fake_clock)
    app = create_app(cfg, provider=provider, clock=fake_clock, host_free_floor_bytes=0)

    bot = app.state.identity.create_principal(name="sess_rpc_bot")
    ctx = app.state.identity.authenticate_api_key(
        app.state.identity.create_api_key(principal_id=bot["principal_id"])["api_key"]
    )
    ws_id = bot["private_workspace_id"]

    created = app.state.session_service.create_session(
        ctx, workspace_id=ws_id, accelerator="CPU", request_id="sess-rpc-1"
    )
    sid = created["session_id"]
    assert created["state"] == "REQUESTED"

    # Worker provisions REQUESTED session
    prov = await app.state.session_service.provision_session(sid)
    assert prov["state"] == "READY"

    # Verify standalone job scheduler never claims interactive subjobs (session_id IS NOT NULL)
    now_iso = app.state.db.clock.now_iso()
    with app.state.db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO jobs(
                job_id, workspace_id, owner_principal_id, session_id, storage_backend,
                requested_accelerator, state, stage, execution_state, artifact_state, cleanup_state,
                created_at, updated_at
            ) VALUES ('job_inter_1', ?, ?, ?, 'local', 'CPU', 'QUEUED', 'QUEUED', 'PENDING', 'NONE', 'RETAINED', ?, ?)
            """,
            (ws_id, bot["principal_id"], sid, now_iso, now_iso),
        )
    assert app.state.worker.claim_next_queued_job() is None

    # Verify internal worker RPC endpoints authenticate via X-Internal-Secret and execute/stop cleanly
    broker_app = _build_internal_broker_app(
        app.state.drive_creds,
        session_service=app.state.session_service,
        internal_secret=cfg.security.key_hmac_secret,
    )
    tok = compute_internal_worker_token(cfg.security.key_hmac_secret)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=broker_app), base_url="http://worker") as client:
        r_bad = await client.post(
            f"/internal/sessions/{sid}/execute",
            json={"job_id": "job_inter_1", "code": "print('hi')"},
            headers={"X-Internal-Secret": "wrong"},
        )
        assert r_bad.status_code == 403

        r_ok = await client.post(
            f"/internal/sessions/{sid}/execute",
            json={"job_id": "job_inter_1", "code": "print('hi')"},
            headers={"X-Internal-Secret": tok},
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["state"] == "SUCCEEDED"

        r_stop = await client.post(
            f"/internal/sessions/{sid}/stop",
            json={},
            headers={"X-Internal-Secret": tok},
        )
        assert r_stop.status_code == 200
        assert r_stop.json()["cleanup_state"] == "RELEASED"
