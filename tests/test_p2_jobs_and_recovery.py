"""P2.3/P2.4/P2.6 tests: A03, A05, A06, A14, A16, A17, fair queue, and crash recovery."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

import pytest

from gpu_agent_mcp.clock import FakeClock
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.files.service import FileService
from gpu_agent_mcp.jobs.service import JobService, validate_package_spec
from gpu_agent_mcp.providers.colab.mock import FakeColabProvider
from gpu_agent_mcp.security.authz import IdentityService
from gpu_agent_mcp.storage.db import Database
from gpu_agent_mcp.worker.scheduler import JobWorker
from tests.conftest import mcp_rpc, open_test_client


def test_package_spec_rejects_cli_switches_and_paths() -> None:
    assert validate_package_spec("numpy==2.1.0") == "numpy==2.1.0"
    assert validate_package_spec("torch>=2.0,<3.0") == "torch>=2.0,<3.0"
    for bad in ("-e .", "--index-url=http://evil", "/tmp/pkg.whl", "../evil", "pkg;rm -rf /"):
        with pytest.raises(AppError):
            validate_package_spec(bad)


async def test_a03_a14_job_submission_idempotency_and_zero_new_on_preflight_failure(
    app, provider: FakeColabProvider
) -> None:
    ident: IdentityService = app.state.identity
    fs: FileService = app.state.file_service
    fs.host_free_floor_bytes = 0
    worker: JobWorker = app.state.worker
    worker.release_check_delay_s = 0.0

    bot = ident.create_principal(name="openclaw")
    key = ident.create_api_key(principal_id=bot["principal_id"])["api_key"]
    ws_id = bot["private_workspace_id"]

    async with open_test_client(app) as client:
        # Upload main.py via MCP write_file
        wf = await mcp_rpc(
            client, api_key=key, method="tools/call",
            params={
                "name": "write_file",
                "arguments": {
                    "workspace_id": ws_id,
                    "path": "main.py",
                    "text": "from pathlib import Path\nPath('result.txt').write_text('42\\n')\n",
                    "request_id": "wf-smoke",
                },
            },
        )
        fid = wf.json()["result"]["structuredContent"]["file_id"]

        # A03: Repeated submit_job with same request_id returns identical job_id
        submit_args = {
            "workspace_id": ws_id,
            "request_id": "job-req-1",
            "accelerator": "CPU",
            "inputs": [{"file_id": fid, "path": "main.py"}],
            "entrypoint": "main.py",
            "outputs": ["result.txt"],
            "timeout_s": 300,
        }
        r1 = await mcp_rpc(client, api_key=key, method="tools/call", params={"name": "submit_job", "arguments": submit_args})
        r2 = await mcp_rpc(client, api_key=key, method="tools/call", params={"name": "submit_job", "arguments": submit_args})
        j1 = r1.json()["result"]["structuredContent"]["job_id"]
        j2 = r2.json()["result"]["structuredContent"]["job_id"]
        assert j1 == j2

        # Changed params with same request_id -> IDEMPOTENCY_CONFLICT
        bad_args = {**submit_args, "accelerator": "T4"}
        r_conf = await mcp_rpc(client, api_key=key, method="tools/call", params={"name": "submit_job", "arguments": bad_args})
        assert r_conf.json()["result"]["isError"] is True
        assert r_conf.json()["result"]["structuredContent"]["error"]["code"] == ErrorCode.IDEMPOTENCY_CONFLICT

        # A14: Before worker runs preflight, new_call_count is 0; if input disappears, new_call_count stays 0!
        assert provider.new_call_count == 0
        # Run job successfully end-to-end
        ran = await worker.process_next_job()
        assert ran == j1
        assert provider.new_call_count == 1
        assert (await provider.sessions()) == []

        r_get = await mcp_rpc(client, api_key=key, method="tools/call", params={"name": "get_job", "arguments": {"job_id": j1}})
        sc = r_get.json()["result"]["structuredContent"]
        assert sc["state"] == "SUCCEEDED"
        assert sc["execution_state"] == "SUCCEEDED"
        assert sc["artifact_state"] == "VERIFIED"
        assert sc["cleanup_state"] == "RELEASED"
        assert sc["artifact_count"] == 1

        # get_artifacts(issue_links=True) returns real downloadable /d/{ticket} URL
        r_art = await mcp_rpc(
            client, api_key=key, method="tools/call",
            params={"name": "get_artifacts", "arguments": {"job_id": j1, "issue_links": True}},
        )
        arts = r_art.json()["result"]["structuredContent"]["artifacts"]
        assert len(arts) == 1 and arts[0]["download_url"].startswith("/d/")
        dl = await client.get(arts[0]["download_url"], headers={"Host": "gpu.example.com"})
        assert dl.status_code == 200 and f"mock-output:{j1}:result.txt" in dl.text


async def test_a14_preflight_blocks_new_when_balance_low_or_external_gpu(app, provider: FakeColabProvider) -> None:
    ident: IdentityService = app.state.identity
    fs: FileService = app.state.file_service
    fs.host_free_floor_bytes = 0
    jobs: JobService = app.state.job_service
    worker: JobWorker = app.state.worker
    worker.release_check_delay_s = 0.0

    bot = ident.create_principal(name="preflight_bot")
    ctx = ident.authenticate_api_key(ident.create_api_key(principal_id=bot["principal_id"])["api_key"])
    wf = fs.write_text_file(ctx, workspace_id=bot["private_workspace_id"], path="a.py", text="print(1)\n", request_id="f1")

    # Balance at 10.0 CU floor blocks T4 allocation -> new_call_count == 0
    provider.balance_cu = Decimal("10.00")
    sub = jobs.submit_job(
        ctx, workspace_id=bot["private_workspace_id"], request_id="j-low",
        accelerator="T4", inputs=[{"file_id": wf["file_id"], "path": "a.py"}], entrypoint="a.py",
    )
    await worker.process_next_job()
    assert provider.new_call_count == 0
    j_state = app.state.query_service.get_job(ctx, job_id=sub["job_id"])
    assert j_state["state"] == "FAILED" and j_state["error"]["code"] == ErrorCode.BUDGET_LOW

    # External unmanaged GPU notebook pauses new GPU allocation without touching it
    provider.balance_cu = Decimal("400.00")
    provider.add_external_session("my-manual-notebook", "gpu-t4-s-manual-001", hardware="T4")
    sub2 = jobs.submit_job(
        ctx, workspace_id=bot["private_workspace_id"], request_id="j-ext",
        accelerator="T4", inputs=[{"file_id": wf["file_id"], "path": "a.py"}], entrypoint="a.py",
    )
    await worker.process_next_job()
    assert provider.new_call_count == 0
    assert provider.stop_call_count == 0
    assert app.state.query_service.get_job(ctx, job_id=sub2["job_id"])["state"] == "QUEUED"


async def test_a05_a06_crash_reconciliation_missing_output_and_stop_failure(
    app, db: Database, provider: FakeColabProvider
) -> None:
    ident: IdentityService = app.state.identity
    fs: FileService = app.state.file_service
    fs.host_free_floor_bytes = 0
    jobs: JobService = app.state.job_service
    worker: JobWorker = app.state.worker
    worker.release_check_delay_s = 0.0

    bot = ident.create_principal(name="fault_bot")
    ctx = ident.authenticate_api_key(ident.create_api_key(principal_id=bot["principal_id"])["api_key"])
    wf = fs.write_text_file(ctx, workspace_id=bot["private_workspace_id"], path="run.py", text="print(1)\n", request_id="r1")

    # A06 part 1: script succeeds (rc=0) but declared output missing -> FAILED, never fake SUCCEEDED
    provider.skip_output_generation = True
    s1 = jobs.submit_job(
        ctx, workspace_id=bot["private_workspace_id"], request_id="j-miss",
        accelerator="CPU", inputs=[{"file_id": wf["file_id"], "path": "run.py"}],
        entrypoint="run.py", outputs=["missing.bin"],
    )
    await worker.process_next_job()
    res1 = app.state.query_service.get_job(ctx, job_id=s1["job_id"])
    assert res1["execution_state"] == "SUCCEEDED"
    assert res1["artifact_state"] == "FAILED"
    assert res1["cleanup_state"] == "RELEASED"
    assert res1["state"] == "FAILED"
    provider.skip_output_generation = False

    # A06 part 2: stop leaves remote endpoint alive -> CLEANUP_FAILED, slot stays active, never SUCCEEDED
    provider.stop_leaves_remote_alive = True
    s2 = jobs.submit_job(
        ctx, workspace_id=bot["private_workspace_id"], request_id="j-stopfail",
        accelerator="T4", inputs=[{"file_id": wf["file_id"], "path": "run.py"}],
        entrypoint="run.py", outputs=["ok.txt"],
    )
    await worker.process_next_job()
    res2 = app.state.query_service.get_job(ctx, job_id=s2["job_id"])
    assert res2["execution_state"] == "SUCCEEDED"
    assert res2["artifact_state"] == "VERIFIED"
    assert res2["cleanup_state"] == "CLEANUP_FAILED"
    assert res2["state"] == "CLEANING"
    provider.stop_leaves_remote_alive = False

    # A05: Startup reconciliation with an external manual notebook + managed CLEANING job
    provider.add_external_session("owner-manual-nb", "gpu-l4-s-owner-999", hardware="L4")
    rec = await worker.reconcile_on_startup()
    assert rec["cleaned_sessions"] == 1
    assert "gpu-l4-s-owner-999" in rec["external_unmanaged_endpoints"]
    # External notebook is STILL alive and untouched!
    still = {s.endpoint for s in await provider.sessions()}
    assert "gpu-l4-s-owner-999" in still


async def test_a17_collection_hard_deadline_not_reset_by_restart(
    app, db: Database, provider: FakeColabProvider, fake_clock: FakeClock
) -> None:
    ident: IdentityService = app.state.identity
    fs: FileService = app.state.file_service
    fs.host_free_floor_bytes = 0
    jobs: JobService = app.state.job_service
    worker: JobWorker = app.state.worker
    worker.release_check_delay_s = 0.0

    bot = ident.create_principal(name="col_bot")
    ctx = ident.authenticate_api_key(ident.create_api_key(principal_id=bot["principal_id"])["api_key"])
    wf = fs.write_text_file(ctx, workspace_id=bot["private_workspace_id"], path="m.py", text="print(1)\n", request_id="m1")
    sub = jobs.submit_job(
        ctx, workspace_id=bot["private_workspace_id"], request_id="j-col-1",
        accelerator="CPU", inputs=[{"file_id": wf["file_id"], "path": "m.py"}],
        entrypoint="m.py", outputs=["a.txt", "b.txt"],
    )
    jid = sub["job_id"]
    now = db.clock.now_iso()
    # Pre-seed an existing collection record started 11 minutes ago (simulating Worker restart past 10m cap!)
    with db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO sessions(
                session_id, workspace_id, owner_principal_id, colab_name, requested_accelerator,
                state, is_gpu_slot, slot_active, idle_timeout_s, created_at, updated_at
            ) VALUES ('sess_col', ?, ?, 'ga-col', 'CPU', 'BUSY', 0, 0, 900, ?, ?)
            """,
            (bot["private_workspace_id"], bot["principal_id"], now, now),
        )
        conn.execute(
            """
            INSERT INTO collections(
                job_id, session_id, owner_id, generation, started_at,
                grace_deadline, hard_deadline, last_progress_at, files_total, status, updated_at
            ) VALUES (?, 'sess_col', 'worker-old', 1, '2026-12-19T23:49:00Z',
                      '2026-12-19T23:52:00Z', '2026-12-19T23:59:00Z', '2026-12-19T23:58:00Z', 2, 'ACTIVE', ?)
            """,
            (jid, now),
        )

    job_row = dict(db.connect().execute("SELECT * FROM jobs WHERE job_id = ?", (jid,)).fetchone())
    art_state, missing, stop_reason = await worker._collect_local_outputs(
        job=job_row,
        session_id="sess_col",
        colab_name="ga-col",
        cfg_file=Path("/tmp/unused.json"),
        job_dir=f"/content/jobs/{jid}",
        declared_outputs=["a.txt", "b.txt"],
    )
    assert stop_reason == "COLLECTION_TIMEOUT"
    assert art_state == "FAILED"
    assert missing == ["a.txt", "b.txt"]
