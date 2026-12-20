"""P2.7/P2.8 tests: A22 Drive credential broker/refresh/revocation & A23 dual-backend Drive preflight."""

from __future__ import annotations

import asyncio
from datetime import timedelta

import pytest

from gpu_agent_mcp.api.app import create_app
from gpu_agent_mcp.clock import FakeClock
from gpu_agent_mcp.config import AppConfig, DriveConfig, PathsConfig, PolicyConfig, SecurityConfig
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.providers.colab.mock import FakeColabProvider
from gpu_agent_mcp.providers.drive.client import DriveFileMetadata, FakeDriveVerifier
from gpu_agent_mcp.providers.drive.credentials import DriveCredentialService, DriveTokenState
from gpu_agent_mcp.storage.db import Database
from tests.conftest import TEST_HMAC_SECRET, open_test_client


async def test_a22_drive_credential_broker_serialized_refresh_and_one_time_bootstrap(
    tmp_path, fake_clock: FakeClock
) -> None:
    cfg = AppConfig(
        policy=PolicyConfig(drive=DriveConfig(enabled=True, refresh_margin_s=300, root_folder_id="root_drv_1")),
        paths=PathsConfig(
            state_dir=tmp_path / "state",
            files_dir=tmp_path / "files",
            worker_home=tmp_path / "worker",
        ),
        security=SecurityConfig(key_hmac_secret=TEST_HMAC_SECRET),
    )
    db = Database(cfg.paths.db_path, clock=fake_clock)
    db.migrate()

    refresh_calls = 0

    async def fake_refresher() -> DriveTokenState:
        nonlocal refresh_calls
        refresh_calls += 1
        await asyncio.sleep(0.02)
        return DriveTokenState(
            access_token=f"ya29.SHORT_TOKEN_{refresh_calls}",
            expires_at=fake_clock.now() + timedelta(seconds=3600),
        )

    creds = DriveCredentialService(db=db, clock=fake_clock, refresh_margin_s=300, refresher=fake_refresher)

    # 5 concurrent callers serialize into exactly 1 refresh!
    tokens = await asyncio.gather(*(creds.get_valid_access_token() for _ in range(5)))
    assert refresh_calls == 1
    assert all(t[0] == "ya29.SHORT_TOKEN_1" for t in tokens)

    # Advance within 300s refresh margin -> triggers proactive 2nd refresh!
    fake_clock.advance(seconds=3350)
    t2, rem2 = await creds.get_valid_access_token()
    assert refresh_calls == 2 and t2 == "ya29.SHORT_TOKEN_2" and rem2 == 3600

    # Test HTTP /internal/drive-token one-time bootstrap exchange
    app = create_app(cfg, db=db, drive_creds=creds, clock=fake_clock, host_free_floor_bytes=0)
    bot = app.state.identity.create_principal(name="train_bot")
    now = fake_clock.now_iso()
    with db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO jobs(
                job_id, workspace_id, owner_principal_id, storage_backend,
                requested_accelerator, state, created_at, updated_at
            ) VALUES ('job_drv_1', ?, ?, 'google_drive', 'CPU', 'RUNNING', ?, ?)
            """,
            (bot["private_workspace_id"], bot["principal_id"], now, now),
        )

    b1 = creds.issue_bootstrap(
        job_id="job_drv_1", endpoint_id="m-s-ep1", attempt_no=1, principal_id=bot["principal_id"], ttl_s=120
    )

    async with open_test_client(app) as client:
        # Wrong endpoint rejected (403)
        r_bad = await client.post(
            "/internal/drive-token",
            headers={"Host": "gpu.example.com", "X-Bootstrap-Token": b1},
            json={"job_id": "job_drv_1", "endpoint": "m-s-WRONG", "attempt": 1},
        )
        assert r_bad.status_code == 403

        # Valid exchange returns short-lived access_token (no refresh_token!)
        r_ok = await client.post(
            "/internal/drive-token",
            headers={"Host": "gpu.example.com", "X-Bootstrap-Token": b1},
            json={"job_id": "job_drv_1", "endpoint": "m-s-ep1", "attempt": 1},
        )
        assert r_ok.status_code == 200
        body = r_ok.json()
        assert body["access_token"] == "ya29.SHORT_TOKEN_2" and "refresh_token" not in body

        # Replay of consumed bootstrap rejected (403)
        r_rep = await client.post(
            "/internal/drive-token",
            headers={"Host": "gpu.example.com", "X-Bootstrap-Token": b1},
            json={"job_id": "job_drv_1", "endpoint": "m-s-ep1", "attempt": 1},
        )
        assert r_rep.status_code == 403

        # Revoked bootstrap rejected
        b2 = creds.issue_bootstrap(
            job_id="job_drv_1", endpoint_id="m-s-ep1", attempt_no=2, principal_id=bot["principal_id"], ttl_s=120
        )
        creds.revoke_job_bootstraps("job_drv_1")
        r_rev = await client.post(
            "/internal/drive-token",
            headers={"Host": "gpu.example.com", "X-Bootstrap-Token": b2},
            json={"job_id": "job_drv_1", "endpoint": "m-s-ep1", "attempt": 2},
        )
        assert r_rev.status_code == 403


async def test_a23_drive_input_revision_pinning_and_change_rejected_before_new(
    tmp_path, fake_clock: FakeClock
) -> None:
    cfg = AppConfig(
        policy=PolicyConfig(drive=DriveConfig(enabled=True, refresh_margin_s=300, root_folder_id="root_drv_1")),
        paths=PathsConfig(
            state_dir=tmp_path / "state",
            files_dir=tmp_path / "files",
            worker_home=tmp_path / "worker",
        ),
        security=SecurityConfig(key_hmac_secret=TEST_HMAC_SECRET),
    )
    provider = FakeColabProvider(clock=fake_clock)
    verifier = FakeDriveVerifier()
    verifier.put(
        DriveFileMetadata(
            file_id="drv_data_1",
            name="train.bin",
            size_bytes=104857600,
            sha256="abc123",
            head_revision_id="rev_v2",  # Modified!
            parents=["root_drv_1"],
            trashed=False,
        )
    )
    app = create_app(cfg, provider=provider, drive_verifier=verifier, clock=fake_clock, host_free_floor_bytes=0)
    app.state.worker.release_check_delay_s = 0.0

    bot = app.state.identity.create_principal(name="drv_bot")
    ctx = app.state.identity.authenticate_api_key(
        app.state.identity.create_api_key(principal_id=bot["principal_id"])["api_key"]
    )
    wf = app.state.file_service.write_text_file(
        ctx, workspace_id=bot["private_workspace_id"], path="train.py", text="print('train')\n", request_id="t1"
    )

    # Unpinned Drive input rejected at submit_job
    with pytest.raises(AppError) as exc:
        app.state.job_service.submit_job(
            ctx,
            workspace_id=bot["private_workspace_id"],
            request_id="drv-unpinned",
            accelerator="CPU",
            storage_backend="google_drive",
            inputs=[
                {"file_id": wf["file_id"], "path": "train.py"},
                {"drive_file_id": "drv_data_1", "path": "data/train.bin"},
            ],
            entrypoint="train.py",
        )
    assert exc.value.code == ErrorCode.INVALID_INPUT

    # Pinned to rev_v1, but Drive now has rev_v2 -> preflight fails with ZERO new_session calls!
    sub = app.state.job_service.submit_job(
        ctx,
        workspace_id=bot["private_workspace_id"],
        request_id="drv-rev-changed",
        accelerator="CPU",
        storage_backend="google_drive",
        inputs=[
            {"file_id": wf["file_id"], "path": "train.py"},
            {"drive_file_id": "drv_data_1", "revision_id": "rev_v1", "path": "data/train.bin"},
        ],
        entrypoint="train.py",
    )
    await app.state.worker.process_next_job()
    assert provider.new_call_count == 0
    j = app.state.query_service.get_job(ctx, job_id=sub["job_id"])
    assert j["state"] == "FAILED" and j["error"]["code"] == ErrorCode.CONFLICT


async def test_drive_job_publishes_google_drive_artifacts_and_settles_gpu_daily_budget(
    tmp_path, fake_clock: FakeClock
) -> None:
    cfg = AppConfig(
        policy=PolicyConfig(drive=DriveConfig(enabled=True, refresh_margin_s=300, root_folder_id="root_drv_1")),
        paths=PathsConfig(
            state_dir=tmp_path / "state",
            files_dir=tmp_path / "files",
            worker_home=tmp_path / "worker",
        ),
        security=SecurityConfig(key_hmac_secret=TEST_HMAC_SECRET),
    )
    provider = FakeColabProvider(clock=fake_clock)
    verifier = FakeDriveVerifier()
    app = create_app(cfg, provider=provider, drive_verifier=verifier, clock=fake_clock, host_free_floor_bytes=0)
    app.state.worker.release_check_delay_s = 0.0

    bot = app.state.identity.create_principal(name="claude_drv_test")
    ctx = app.state.identity.authenticate_api_key(
        app.state.identity.create_api_key(principal_id=bot["principal_id"])["api_key"]
    )
    wf = app.state.file_service.write_text_file(
        ctx,
        workspace_id=bot["private_workspace_id"],
        path="run_t4.py",
        text="print('ok')\n",
        request_id="req-wf-1",
    )

    sub = app.state.job_service.submit_job(
        ctx,
        workspace_id=bot["private_workspace_id"],
        request_id="req-t4-drv-1",
        accelerator="T4",
        storage_backend="google_drive",
        inputs=[{"file_id": wf["file_id"], "path": "run_t4.py"}],
        entrypoint="run_t4.py",
        outputs=["gpu_drive_test.json"],
        timeout_s=300,
    )
    assert sub["state"] == "QUEUED"

    # Simulate 60s elapsed before settlement by advancing clock inside a wrapped exec hook
    orig_exec = provider.exec_file

    async def timed_exec(*args, **kwargs):
        fake_clock.advance(seconds=60)
        return await orig_exec(*args, **kwargs)

    provider.exec_file = timed_exec  # type: ignore[method-assign]
    await app.state.worker.process_next_job()

    j = app.state.query_service.get_job(ctx, job_id=sub["job_id"])
    assert j["state"] == "SUCCEEDED"
    assert j["artifact_state"] == "VERIFIED"
    assert j["cleanup_state"] == "RELEASED"

    # Artifact MUST be stored in google_drive with real drive_file_id & drive_revision_id, NOT local!
    arts = app.state.query_service.get_artifacts(ctx, job_id=sub["job_id"], issue_links=True)
    assert len(arts["artifacts"]) == 1
    art = arts["artifacts"][0]
    assert art["storage_backend"] == "google_drive"
    assert art["drive_file_id"].startswith("drv_")
    assert art["drive_revision_id"] is not None
    assert "download_url" not in art
    assert art["verified"] is True

    # list_files also exposes drive_file_id / drive_revision_id
    listed = app.state.query_service.list_files(ctx, workspace_id=bot["private_workspace_id"])
    drv_items = [f for f in listed["files"] if f["storage_backend"] == "google_drive"]
    assert len(drv_items) == 1 and drv_items[0]["drive_file_id"] == art["drive_file_id"]

    # Daily GPU CU budget MUST be settled (> 0 used, 0 reserved)!
    usage = await app.state.query_service.get_usage(ctx)
    assert usage["daily_budget"]["reserved_cu"] == 0.0
    assert usage["daily_budget"]["estimated_used_cu"] > 0.0
    assert usage["daily_budget"]["remaining_cu"] < usage["daily_budget"]["base_limit_cu"]


async def test_usage_from_db_stale_flag_and_submit_job_storage_backend_enum(
    tmp_path, fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GPU_AGENT_USAGE_FROM_DB", "true")
    cfg = AppConfig(
        policy=PolicyConfig(drive=DriveConfig(enabled=True, refresh_margin_s=300, root_folder_id="root_drv_1")),
        paths=PathsConfig(
            state_dir=tmp_path / "state",
            files_dir=tmp_path / "files",
            worker_home=tmp_path / "worker",
        ),
        security=SecurityConfig(key_hmac_secret=TEST_HMAC_SECRET),
    )
    app = create_app(cfg, clock=fake_clock, host_free_floor_bytes=0)
    bot = app.state.identity.create_principal(name="usage_reader")
    ctx = app.state.identity.authenticate_api_key(
        app.state.identity.create_api_key(principal_id=bot["principal_id"])["api_key"]
    )

    # Fresh worker sample in SQLite -> stale=False
    with app.state.db.transaction() as conn:
        conn.execute(
            "INSERT INTO usage_samples(balance_cu, account_rate_cu_h, active_count, observed_at) VALUES (?, ?, ?, ?)",
            ("399.50", "0.00", 0, fake_clock.now_iso()),
        )
    u_fresh = await app.state.query_service.get_usage(ctx)
    assert u_fresh["stale"] is False
    assert u_fresh["balance_cu"] == 399.5

    # Advance past 2 * sample_interval_s (120s) -> stale=True
    fake_clock.advance(seconds=150)
    u_stale = await app.state.query_service.get_usage(ctx)
    assert u_stale["stale"] is True

    # MCP submit_job schema exposes explicit enum ["local", "google_drive"] for storage_backend
    tools = await app.state.mcp.list_tools()
    submit_tool = next(t for t in tools if t.name == "submit_job")
    sb_schema = submit_tool.inputSchema["properties"]["storage_backend"]
    assert sb_schema.get("enum") == ["local", "google_drive"]


async def test_live_cancel_interrupts_running_job_and_preparing_failure_skips_collecting(
    tmp_path, fake_clock: FakeClock
) -> None:
    cfg = AppConfig(
        policy=PolicyConfig(drive=DriveConfig(enabled=True, refresh_margin_s=300, root_folder_id="root_drv_1")),
        paths=PathsConfig(
            state_dir=tmp_path / "state",
            files_dir=tmp_path / "files",
            worker_home=tmp_path / "worker",
        ),
        security=SecurityConfig(key_hmac_secret=TEST_HMAC_SECRET),
    )
    provider = FakeColabProvider(clock=fake_clock)
    verifier = FakeDriveVerifier()
    app = create_app(cfg, provider=provider, drive_verifier=verifier, clock=fake_clock, host_free_floor_bytes=0)
    app.state.worker.release_check_delay_s = 0.0
    app.state.worker.cancel_poll_s = 0.02

    bot = app.state.identity.create_principal(name="cancel_and_prep_bot")
    ctx = app.state.identity.authenticate_api_key(
        app.state.identity.create_api_key(principal_id=bot["principal_id"])["api_key"]
    )
    wf = app.state.file_service.write_text_file(
        ctx,
        workspace_id=bot["private_workspace_id"],
        path="strawberry/data_check.py",
        text="print('check')\n",
        request_id="req-wf-prep",
    )

    # 1. Live cancel during RUNNING interrupts exec promptly, releases VM, skips COLLECTING, settles budget
    sub_cancel = app.state.job_service.submit_job(
        ctx,
        workspace_id=bot["private_workspace_id"],
        request_id="req-cancel-live",
        accelerator="T4",
        storage_backend="google_drive",
        inputs=[{"file_id": wf["file_id"], "path": "strawberry/data_check.py"}],
        entrypoint="strawberry/data_check.py",
        outputs=["outputs/data_check.json"],
        timeout_s=600,
    )

    mkdir_calls: list[tuple[float, float | None]] = []
    orig_exec = provider.exec_file
    started_run = asyncio.Event()

    async def slow_run_exec(*args, **kwargs):
        sp = kwargs["script_path"]
        if sp.name == "_mkdir.py":
            mkdir_calls.append((kwargs.get("silence_timeout_s", 0.0), kwargs.get("wall_timeout_s")))
            return await orig_exec(*args, **kwargs)
        started_run.set()
        await asyncio.sleep(5.0)
        return await orig_exec(*args, **kwargs)

    provider.exec_file = slow_run_exec  # type: ignore[method-assign]
    worker_task = asyncio.create_task(app.state.worker.process_next_job())
    await asyncio.wait_for(started_run.wait(), timeout=2.0)
    app.state.job_service.cancel_job(ctx, job_id=sub_cancel["job_id"], request_id="req-do-cancel")
    await asyncio.wait_for(worker_task, timeout=2.0)

    # Exactly 1 batched _mkdir.py call with short timeouts (30s silence / 45s wall)!
    assert mkdir_calls == [(30.0, 45.0)]
    jc = app.state.query_service.get_job(ctx, job_id=sub_cancel["job_id"])
    assert jc["state"] == "CANCELLED"
    assert jc["execution_state"] == "CANCELLED"
    assert jc["artifact_state"] == "NONE"
    assert jc["cleanup_state"] == "RELEASED"
    # No empty Drive subfolder created because COLLECTING was skipped!
    assert len(verifier.files) == 0
    u_after = await app.state.query_service.get_usage(ctx)
    assert u_after["daily_budget"]["reserved_cu"] == 0.0

    # 2. Failure during PREPARING (e.g. upload failure) must NOT enter COLLECTING or create Drive folder
    provider.exec_file = orig_exec  # type: ignore[method-assign]
    orig_upload = provider.upload_file

    async def fail_upload(*args, **kwargs):
        raise AppError(ErrorCode.TRANSFER_FAILED, "Simulated upload failure", http_status=502)

    provider.upload_file = fail_upload  # type: ignore[method-assign]
    sub_prep_fail = app.state.job_service.submit_job(
        ctx,
        workspace_id=bot["private_workspace_id"],
        request_id="req-prep-fail",
        accelerator="CPU",
        storage_backend="google_drive",
        inputs=[{"file_id": wf["file_id"], "path": "strawberry/data_check.py"}],
        entrypoint="strawberry/data_check.py",
        outputs=["outputs/data_check.json"],
        timeout_s=300,
    )
    await app.state.worker.process_next_job()
    provider.upload_file = orig_upload  # type: ignore[method-assign]

    jf = app.state.query_service.get_job(ctx, job_id=sub_prep_fail["job_id"])
    assert jf["state"] == "FAILED"
    assert jf["artifact_state"] == "NONE"
    assert jf["cleanup_state"] == "RELEASED"
    assert len(verifier.files) == 0
