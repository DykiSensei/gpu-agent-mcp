"""P1.3 tests: A01 API key auth/headers/revocation/audit/rate-limit, A02 isolation/ACL, admin CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from gpu_agent_mcp.admin.cli import app as cli_app
from gpu_agent_mcp.clock import FakeClock
from gpu_agent_mcp.config import AppConfig, PathsConfig, PolicyConfig, SecurityConfig
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.security.authz import Authorizer, IdentityService
from gpu_agent_mcp.storage.db import Database
from tests.conftest import TEST_HMAC_SECRET, mcp_rpc, open_test_client


async def test_a01_api_key_auth_ambiguous_headers_rotation_revocation_and_audit(
    app, db: Database, fake_clock: FakeClock
) -> None:
    identity: IdentityService = app.state.identity
    bot = identity.create_principal(name="openclaw")
    k1 = identity.create_api_key(principal_id=bot["principal_id"], label="primary")
    k1_plain = k1["api_key"]
    k1_id = k1["key_id"]

    async with open_test_client(app) as client:
        # Public health check is minimal and anonymous
        h = await client.get("/health", headers={"Host": "gpu.example.com"})
        assert h.status_code == 200
        assert h.json() == {"status": "ok"}

        # Invalid Host / Origin rejected with 403
        bad_host = await client.get("/health", headers={"Host": "evil.example.com"})
        assert bad_host.status_code == 403
        bad_origin = await client.post(
            "/mcp",
            headers={"Host": "gpu.example.com", "Origin": "https://evil.example.com", "X-API-Key": k1_plain},
            json={},
        )
        assert bad_origin.status_code == 403

        # Missing credentials -> 401
        r_anon = await client.post("/mcp", headers={"Host": "gpu.example.com"}, json={})
        assert r_anon.status_code == 401

        # Both X-API-Key and Authorization -> 400 AUTH_AMBIGUOUS
        r_both = await client.post(
            "/mcp",
            headers={
                "Host": "gpu.example.com",
                "X-API-Key": k1_plain,
                "Authorization": "Bearer some-token",
            },
            json={},
        )
        assert r_both.status_code == 400
        assert r_both.json()["error"]["code"] == ErrorCode.AUTH_AMBIGUOUS

        # Duplicate X-API-Key header -> 400 AUTH_AMBIGUOUS (raw header list)
        r_dup = await client.post(
            "/mcp",
            headers=[
                ("Host", "gpu.example.com"),
                ("X-API-Key", k1_plain),
                ("X-API-Key", k1_plain),
            ],
            json={},
        )
        assert r_dup.status_code == 400
        assert r_dup.json()["error"]["code"] == ErrorCode.AUTH_AMBIGUOUS

        # Invalid key -> 401
        r_bad = await client.post(
            "/mcp",
            headers={"Host": "gpu.example.com", "X-API-Key": "gpu_kid_000000000000." + "x" * 40},
            json={},
        )
        assert r_bad.status_code == 401

        # Valid key works (MCP initialize)
        r_ok = await mcp_rpc(
            client,
            api_key=k1_plain,
            method="initialize",
            params={
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "openclaw", "version": "1.0"},
            },
        )
        assert r_ok.status_code == 200

        # Rotate key: create k2, verify k2 works, revoke k1 -> k1 fails immediately while k2 works
        k2 = identity.create_api_key(principal_id=bot["principal_id"], label="rotated")
        identity.revoke_api_key(k1_id)

        r_revoked = await mcp_rpc(client, api_key=k1_plain, method="tools/list", params={})
        assert r_revoked.status_code == 401

        r_k2 = await mcp_rpc(client, api_key=k2["api_key"], method="tools/list", params={})
        assert r_k2.status_code == 200

        # Expiring key expires precisely on FakeClock
        k_exp = identity.create_api_key(
            principal_id=bot["principal_id"], label="short", expires_in_days=1
        )
        fake_clock.advance(hours=25)
        r_exp = await mcp_rpc(client, api_key=k_exp["api_key"], method="tools/list", params={})
        assert r_exp.status_code == 401

        # Audit table must NEVER store plaintext API keys
        with db.read_conn() as conn:
            rows = conn.execute("SELECT detail_json, resource_id, key_id FROM audit_events").fetchall()
            blob = json.dumps([dict(r) for r in rows])
            assert k1_plain not in blob
            assert k2["api_key"] not in blob
            assert k_exp["api_key"] not in blob


async def test_rate_limit_returns_429_with_retry_after(tmp_path: Path, fake_clock: FakeClock) -> None:
    cfg = AppConfig(
        policy=PolicyConfig(),
        paths=PathsConfig(
            state_dir=tmp_path / "state",
            files_dir=tmp_path / "files",
            worker_home=tmp_path / "worker",
        ),
        security=SecurityConfig(
            key_hmac_secret=TEST_HMAC_SECRET,
            rate_limit_requests=2,
            rate_limit_window_s=60,
        ),
    )
    from gpu_agent_mcp.api.app import create_app

    app = create_app(cfg, clock=fake_clock)
    bot = app.state.identity.create_principal(name="rl_bot")
    key = app.state.identity.create_api_key(principal_id=bot["principal_id"])["api_key"]

    async with open_test_client(app) as client:
        assert (await mcp_rpc(client, api_key=key, method="tools/list", params={})).status_code == 200
        assert (await mcp_rpc(client, api_key=key, method="tools/list", params={})).status_code == 200
        r3 = await mcp_rpc(client, api_key=key, method="tools/list", params={})
        assert r3.status_code == 429
        assert int(r3.headers["Retry-After"]) >= 1
        assert r3.json()["error"]["code"] == ErrorCode.RATE_LIMITED


def test_a02_private_isolation_project_sharing_kernel_grant_and_revocation(
    db: Database, fake_clock: FakeClock
) -> None:
    ident = IdentityService(db, hmac_secret=TEST_HMAC_SECRET)
    authz = Authorizer(db)

    bot_a = ident.create_principal(name="openclaw")
    bot_b = ident.create_principal(name="claude_bot")
    key_a = ident.create_api_key(principal_id=bot_a["principal_id"])["api_key"]
    key_b = ident.create_api_key(principal_id=bot_b["principal_id"])["api_key"]

    ctx_a = ident.authenticate_api_key(key_a, trace_id="tr_a")
    ctx_b = ident.authenticate_api_key(key_b, trace_id="tr_b")
    authz.check_workspace_access(ctx_a, bot_a["private_workspace_id"], need_write=True)

    # Private spaces are strictly isolated (cross-space lookup returns 404)
    with pytest.raises(AppError) as exc:
        authz.check_workspace_access(ctx_b, bot_a["private_workspace_id"])
    assert exc.value.http_status == 404

    # Shared project workspace: grant bot_b reader role
    proj = ident.create_project_workspace(project_slug="exp01", owner_principal_id=bot_a["principal_id"])
    ws_proj = proj["workspace_id"]
    ident.grant_workspace_role(workspace_id=ws_proj, principal_id=bot_b["principal_id"], role="reader")

    # Reader can read workspace, cannot write
    authz.check_workspace_access(ctx_b, ws_proj, need_write=False)
    with pytest.raises(AppError) as exc_w:
        authz.check_workspace_access(ctx_b, ws_proj, need_write=True)
    assert exc_w.value.http_status == 403

    # Seed a job and session owned by bot_a inside shared project
    now = db.clock.now_iso()
    with db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO sessions(
                session_id, workspace_id, owner_principal_id, requested_accelerator,
                state, is_gpu_slot, slot_active, idle_timeout_s, created_at, updated_at
            ) VALUES ('sess_shared', ?, ?, 'CPU', 'READY', 0, 0, 900, ?, ?)
            """,
            (ws_proj, bot_a["principal_id"], now, now),
        )
        conn.execute(
            """
            INSERT INTO jobs(
                job_id, workspace_id, owner_principal_id, requested_accelerator,
                state, created_at, updated_at
            ) VALUES ('job_shared', ?, ?, 'CPU', 'RUNNING', ?, ?)
            """,
            (ws_proj, bot_a["principal_id"], now, now),
        )

    # Project reader can read job summary, CANNOT read other bot's logs or control kernel!
    assert authz.check_job_access(ctx_b, "job_shared")["job_id"] == "job_shared"
    with pytest.raises(AppError) as exc_logs:
        authz.check_job_access(ctx_b, "job_shared", need_shared_logs=True)
    assert exc_logs.value.http_status == 403

    with pytest.raises(AppError) as exc_kern:
        authz.check_session_access(ctx_b, "sess_shared", need_kernel_control=True)
    assert exc_kern.value.http_status == 403

    # Time-limited kernel:control grant allows control (still NOT stop unless allow_stop=True)
    ident.grant_kernel_control(
        session_id="sess_shared", principal_id=bot_b["principal_id"], ttl_s=60, allow_stop=False
    )
    authz.check_session_access(ctx_b, "sess_shared", need_kernel_control=True)
    with pytest.raises(AppError) as exc_stop:
        authz.check_session_access(ctx_b, "sess_shared", need_stop=True)
    assert exc_stop.value.http_status == 403

    # Kernel grant expires automatically
    fake_clock.advance(seconds=61)
    with pytest.raises(AppError) as exc_kexp:
        authz.check_session_access(ctx_b, "sess_shared", need_kernel_control=True)
    assert exc_kexp.value.http_status == 403

    # Workspace grant revocation takes effect immediately
    ident.revoke_workspace_grants(workspace_id=ws_proj, principal_id=bot_b["principal_id"])
    with pytest.raises(AppError) as exc_rev:
        authz.check_job_access(ctx_b, "job_shared")
    assert exc_rev.value.http_status == 404


def test_admin_cli_lifecycle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GPU_AGENT_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("GPU_AGENT_FILES_DIR", str(tmp_path / "files"))
    monkeypatch.setenv("GPU_AGENT_WORKER_HOME", str(tmp_path / "worker"))
    monkeypatch.setenv("GPU_AGENT_KEY_HMAC_SECRET", TEST_HMAC_SECRET)

    runner = CliRunner()
    res_init = runner.invoke(cli_app, ["init-db"])
    assert res_init.exit_code == 0, res_init.output
    assert json.loads(res_init.output)["schema_version"] == 5

    res_key = runner.invoke(cli_app, ["key", "create", "--name", "openclaw", "--no-expiry"])
    assert res_key.exit_code == 0, res_key.output
    key_obj = json.loads(res_key.output)
    assert key_obj["api_key"].startswith("gpu_kid_")

    res_list = runner.invoke(cli_app, ["key", "list"])
    assert res_list.exit_code == 0
    assert key_obj["api_key"] not in res_list.output  # list never exposes plaintext

    res_rev = runner.invoke(cli_app, ["key", "revoke", "--id", key_obj["key_id"]])
    assert res_rev.exit_code == 0

    res_rec = runner.invoke(cli_app, ["reconcile", "--dry-run"])
    assert res_rec.exit_code == 0
    assert json.loads(res_rec.output)["local_unreleased_sessions"] == []
