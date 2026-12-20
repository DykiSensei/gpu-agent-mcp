"""P3.1/P3.5/P3.7 tests: 16 MCP tools, A07 GPU slot/balance, A15 per-acc idle, A19 Watchdog, A20 stop verify."""

from __future__ import annotations

from datetime import timedelta
from decimal import Decimal

import pytest

from gpu_agent_mcp.clock import FakeClock, format_rfc3339
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.providers.colab.mock import FakeColabProvider
from gpu_agent_mcp.security.authz import IdentityService
from gpu_agent_mcp.sessions.service import SessionService
from gpu_agent_mcp.storage.db import Database
from gpu_agent_mcp.worker.watchdog import WatchdogService
from tests.conftest import mcp_rpc, open_test_client

EXPECTED_V01_TOOLS = {
    "get_usage",
    "request_budget_increase",
    "list_sessions",
    "create_session",
    "stop_session",
    "execute_python",
    "install_packages",
    "submit_job",
    "get_job",
    "list_jobs",
    "get_logs",
    "cancel_job",
    "write_file",
    "list_files",
    "read_file",
    "get_artifacts",
}


async def test_p35_all_16_mcp_tools_contract_and_interactive_session_lifecycle(
    app, provider: FakeColabProvider
) -> None:
    ident: IdentityService = app.state.identity
    sessions: SessionService = app.state.session_service
    bot = ident.create_principal(name="interactive_bot")
    key = ident.create_api_key(principal_id=bot["principal_id"])["api_key"]
    ws_id = bot["private_workspace_id"]

    async with open_test_client(app) as client:
        r_tools = await mcp_rpc(client, api_key=key, method="tools/list", params={})
        tools = {t["name"]: t for t in r_tools.json()["result"]["tools"]}
        assert EXPECTED_V01_TOOLS.issubset(set(tools.keys()))
        assert len(tools) == 18  # 16 v0.1 tools + P5 create_upload_ticket + list_workspaces

        # Create T4 session (auto-approved) -> provision -> execute_python -> install_packages -> stop_session
        r_cs = await mcp_rpc(
            client, api_key=key, method="tools/call",
            params={"name": "create_session", "arguments": {"workspace_id": ws_id, "accelerator": "T4", "request_id": "cs-1"}},
        )
        cs_sc = r_cs.json()["result"]["structuredContent"]
        assert cs_sc["state"] == "REQUESTED"
        sid = cs_sc["session_id"]

        prov = await sessions.provision_session(sid)
        assert prov["state"] == "READY" and prov["actual_accelerator"] == "T4"

        # A07: When max_gpu_sessions=1 is configured, second GPU (L4) is blocked while T4 slot is active!
        app.state.config.policy.allocation.max_gpu_sessions = 1
        r_l4 = await mcp_rpc(
            client, api_key=key, method="tools/call",
            params={"name": "create_session", "arguments": {"workspace_id": ws_id, "accelerator": "L4", "request_id": "cs-l4"}},
        )
        l4_sid = r_l4.json()["result"]["structuredContent"]["session_id"]
        with pytest.raises(AppError) as exc_slot:
            await sessions.provision_session(l4_sid)
        assert exc_slot.value.code == ErrorCode.RESOURCE_UNAVAILABLE
        app.state.config.policy.allocation.max_gpu_sessions = 0

        # execute_python & install_packages sub-jobs leave session READY with cleanup_state=RETAINED
        r_ex = await mcp_rpc(
            client, api_key=key, method="tools/call",
            params={"name": "execute_python", "arguments": {"session_id": sid, "code": "x = 42\nprint(x)", "request_id": "ex-1"}},
        )
        assert r_ex.json()["result"]["structuredContent"]["cleanup_state"] == "RETAINED"

        r_in = await mcp_rpc(
            client, api_key=key, method="tools/call",
            params={"name": "install_packages", "arguments": {"session_id": sid, "packages": ["humanize"], "request_id": "in-1"}},
        )
        assert r_in.json()["result"]["structuredContent"]["cleanup_state"] == "RETAINED"

        # Even if balance drops to 10 CU, stop_session is STILL allowed (A07)!
        provider.balance_cu = Decimal("10.00")
        r_stop = await mcp_rpc(
            client, api_key=key, method="tools/call",
            params={"name": "stop_session", "arguments": {"session_id": sid, "request_id": "st-1"}},
        )
        assert r_stop.json()["result"]["structuredContent"]["cleanup_state"] == "RELEASED"


@pytest.mark.parametrize(
    "accelerator,idle_minutes",
    [("CPU", 15), ("T4", 5), ("L4", 3), ("G4", 2), ("A100", 1), ("H100", 1), ("V5E1", 3)],
)
async def test_a15_per_accelerator_idle_boundaries(
    app, db: Database, provider: FakeColabProvider, fake_clock: FakeClock, accelerator: str, idle_minutes: int
) -> None:
    ident: IdentityService = app.state.identity
    wd: WatchdogService = app.state.watchdog
    wd.release_check_delay_s = 0.0
    wd.retry_delays_s = []

    bot = ident.create_principal(name=f"idle_{accelerator.lower()}")
    now = fake_clock.now()
    info = await provider.new_session(name=f"s-{accelerator.lower()}", accelerator=accelerator, config_file=app.state.config.paths.worker_home / "s.json")
    idle_s = app.state.config.policy.idle_minutes.seconds_for(accelerator)
    assert idle_s == idle_minutes * 60

    with db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO sessions(
                session_id, workspace_id, owner_principal_id, colab_name, endpoint_id,
                requested_accelerator, actual_accelerator, state, cleanup_state,
                is_gpu_slot, slot_active, idle_timeout_s, idle_since, idle_deadline,
                hard_deadline, created_at, updated_at
            ) VALUES ('sess_idle', ?, ?, ?, ?, ?, ?, 'READY', 'PENDING', ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                bot["private_workspace_id"],
                bot["principal_id"],
                info.name,
                info.endpoint,
                accelerator,
                accelerator,
                0 if accelerator == "CPU" else 1,
                0 if accelerator == "CPU" else 1,
                idle_s,
                format_rfc3339(now),
                format_rfc3339(now + timedelta(seconds=idle_s)),
                format_rfc3339(now + timedelta(minutes=120)),
                format_rfc3339(now),
                format_rfc3339(now),
            ),
        )

    # 1 second before boundary -> NOT reaped!
    fake_clock.advance(seconds=idle_s - 1)
    r_before = await wd.run_once()
    assert r_before["reaped_idle"] == []

    # Precisely at boundary -> reaped and verified absent from provider!
    fake_clock.advance(seconds=1)
    r_at = await wd.run_once()
    assert r_at["reaped_idle"] == ["sess_idle"]
    assert (await provider.sessions()) == []


async def test_a19_a20_watchdog_worker_takeover_collection_protection_and_stop_retry(
    app, db: Database, provider: FakeColabProvider, fake_clock: FakeClock
) -> None:
    ident: IdentityService = app.state.identity
    wd: WatchdogService = app.state.watchdog
    wd.release_check_delay_s = 0.0
    wd.retry_delays_s = [0.0, 0.0]

    bot = ident.create_principal(name="wd_bot")
    # Worker acquires lease, then goes silent > 90s (A19)
    gen1 = db.acquire_lease("worker:scheduler", "worker-1", ttl_s=90)
    assert gen1 == 1

    # Seed protected collection session + external unmanaged notebook + stubborn RELEASING session (A20)
    now = fake_clock.now()
    info_prot = await provider.new_session(name="ga-prot", accelerator="CPU", config_file=app.state.config.paths.worker_home / "p.json")
    info_stub = await provider.new_session(name="ga-stub", accelerator="T4", config_file=app.state.config.paths.worker_home / "t.json")
    provider.add_external_session("manual-ext", "gpu-l4-s-ext-1", hardware="L4")

    with db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO sessions(
                session_id, workspace_id, owner_principal_id, colab_name, endpoint_id,
                requested_accelerator, actual_accelerator, state, cleanup_state,
                is_gpu_slot, slot_active, idle_timeout_s, idle_deadline,
                collection_protected, created_at, updated_at
            ) VALUES ('sess_prot', ?, ?, ?, ?, 'CPU', 'CPU', 'READY', 'PENDING', 0, 0, 60, ?, 1, ?, ?)
            """,
            (
                bot["private_workspace_id"], bot["principal_id"], info_prot.name, info_prot.endpoint,
                format_rfc3339(now - timedelta(minutes=5)), format_rfc3339(now), format_rfc3339(now),
            ),
        )
        conn.execute(
            """
            INSERT INTO jobs(
                job_id, workspace_id, owner_principal_id, session_id, requested_accelerator,
                state, created_at, updated_at
            ) VALUES ('job_prot', ?, ?, 'sess_prot', 'CPU', 'COLLECTING', ?, ?)
            """,
            (bot["private_workspace_id"], bot["principal_id"], format_rfc3339(now), format_rfc3339(now)),
        )
        conn.execute(
            """
            INSERT INTO collections(
                job_id, session_id, owner_id, generation, started_at, grace_deadline,
                hard_deadline, last_progress_at, status, updated_at
            ) VALUES ('job_prot', 'sess_prot', 'worker-1', 1, ?, ?, ?, ?, 'ACTIVE', ?)
            """,
            (
                format_rfc3339(now),
                format_rfc3339(now + timedelta(minutes=3)),
                format_rfc3339(now + timedelta(minutes=10)),
                format_rfc3339(now),
                format_rfc3339(now),
            ),
        )
        conn.execute(
            """
            INSERT INTO sessions(
                session_id, workspace_id, owner_principal_id, colab_name, endpoint_id,
                requested_accelerator, actual_accelerator, state, cleanup_state,
                is_gpu_slot, slot_active, idle_timeout_s, created_at, updated_at
            ) VALUES ('sess_stub', ?, ?, ?, ?, 'T4', 'T4', 'RELEASING', 'PENDING', 1, 1, 300, ?, ?)
            """,
            (bot["private_workspace_id"], bot["principal_id"], info_stub.name, info_stub.endpoint, format_rfc3339(now), format_rfc3339(now)),
        )

    # Advance 95s -> Worker stale; stubborn stop leaves remote alive -> CLEANUP_FAILED & slot stays 1!
    fake_clock.advance(seconds=95)
    provider.stop_leaves_remote_alive = True
    res = await wd.run_once()
    assert res["took_over_worker"] is True
    assert "sess_prot" in res["skipped_protected"]  # Active collection NOT interrupted!
    assert "sess_stub" not in res["reaped_cleanup"]
    with db.read_conn() as conn:
        s_stub = conn.execute("SELECT cleanup_state, slot_active FROM sessions WHERE session_id = 'sess_stub'").fetchone()
        assert s_stub["cleanup_state"] == "CLEANUP_FAILED" and s_stub["slot_active"] == 1

    # Next sweep once remote actually stops -> verified absent -> RELEASED & slot_active == 0!
    provider.stop_leaves_remote_alive = False
    res2 = await wd.run_once()
    assert "sess_stub" in res2["reaped_cleanup"]
    # External manual notebook untouched!
    assert "gpu-l4-s-ext-1" in {s.endpoint for s in await provider.sessions()}
