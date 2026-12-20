"""P1.4 MCP Streamable HTTP endpoint discovery, protocol negotiation, and query tool tests."""

from __future__ import annotations

import hashlib

from gpu_agent_mcp.clock import FakeClock
from gpu_agent_mcp.config import AppConfig
from gpu_agent_mcp.errors import ErrorCode
from gpu_agent_mcp.providers.colab.mock import FakeColabProvider
from gpu_agent_mcp.security.authz import IdentityService
from gpu_agent_mcp.storage.db import Database
from tests.conftest import mcp_rpc, open_test_client


async def test_mcp_streamable_http_discovery_and_get_usage(
    app, provider: FakeColabProvider, fake_clock: FakeClock
) -> None:
    ident: IdentityService = app.state.identity
    bot = ident.create_principal(name="openclaw")
    key = ident.create_api_key(principal_id=bot["principal_id"])["api_key"]

    async with open_test_client(app) as client:
        # Protocol negotiation
        init_res = await mcp_rpc(
            client,
            api_key=key,
            method="initialize",
            params={
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "openclaw", "version": "0.1"},
            },
        )
        assert init_res.status_code == 200
        init_body = init_res.json()
        assert init_body["result"]["serverInfo"]["name"] == "gpu-agent-mcp"

        # Tool discovery
        list_res = await mcp_rpc(client, api_key=key, method="tools/list", params={}, req_id=2)
        assert list_res.status_code == 200
        tools = {t["name"]: t for t in list_res.json()["result"]["tools"]}
        expected_tools = {
            "get_usage",
            "list_sessions",
            "get_job",
            "list_jobs",
            "get_logs",
            "list_files",
            "read_file",
            "get_artifacts",
        }
        assert expected_tools.issubset(tools.keys())
        for name in expected_tools:
            assert tools[name]["annotations"]["readOnlyHint"] is True

        # get_usage returns balance + daily_budget
        usage_res = await mcp_rpc(
            client,
            api_key=key,
            method="tools/call",
            params={"name": "get_usage", "arguments": {}},
            req_id=3,
        )
        assert usage_res.status_code == 200
        u_payload = usage_res.json()["result"]
        assert u_payload["isError"] is False
        sc = u_payload["structuredContent"]
        assert sc["balance_cu"] == 400.0
        assert sc["stale"] is False
        assert sc["daily_budget"]["base_limit_cu"] == 6.0
        assert sc["daily_budget"]["remaining_cu"] == 6.0
        assert sc["daily_budget"]["reserve_floor_cu"] == 10.0

        # When provider fails after a prior sample, get_usage falls back with stale=True
        provider.fail_usage = True
        fake_clock.advance(minutes=5)
        stale_res = await mcp_rpc(
            client,
            api_key=key,
            method="tools/call",
            params={"name": "get_usage", "arguments": {}},
            req_id=4,
        )
        stale_sc = stale_res.json()["result"]["structuredContent"]
        assert stale_sc["stale"] is True
        assert stale_sc["balance_cu"] == 400.0


async def test_mcp_query_tools_enforce_isolation_and_redaction(
    app, db: Database, test_config: AppConfig
) -> None:
    ident: IdentityService = app.state.identity
    bot_a = ident.create_principal(name="bot_alpha")
    bot_b = ident.create_principal(name="bot_beta")
    key_a = ident.create_api_key(principal_id=bot_a["principal_id"])["api_key"]
    key_b = ident.create_api_key(principal_id=bot_b["principal_id"])["api_key"]

    # Seed published text file, job, log chunk with secret pattern, and artifact in bot_a private space
    f_dir = test_config.paths.files_dir / "inputs"
    f_dir.mkdir(parents=True, exist_ok=True)
    content = b"print('hello world')\n"
    (f_dir / "f_01.py").write_bytes(content)
    sha = hashlib.sha256(content).hexdigest()
    now = db.clock.now_iso()

    with db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO files(
                file_id, workspace_id, owner_principal_id, storage_backend,
                logical_path, size_bytes, sha256, disk_relpath, published, created_at
            ) VALUES ('file_01', ?, ?, 'local', 'main.py', ?, ?, 'inputs/f_01.py', 1, ?)
            """,
            (bot_a["private_workspace_id"], bot_a["principal_id"], len(content), sha, now),
        )
        conn.execute(
            """
            INSERT INTO jobs(
                job_id, workspace_id, owner_principal_id, requested_accelerator,
                actual_accelerator, state, stage, execution_state, exit_code,
                artifact_state, cleanup_state, created_at, updated_at
            ) VALUES ('job_01', ?, ?, 'CPU', 'CPU', 'SUCCEEDED', 'DONE', 'SUCCEEDED', 0, 'VERIFIED', 'RELEASED', ?, ?)
            """,
            (bot_a["private_workspace_id"], bot_a["principal_id"], now, now),
        )
        conn.execute(
            """
            INSERT INTO job_files(job_id, file_id, role, logical_path, verified, created_at)
            VALUES ('job_01', 'file_01', 'artifact', 'result.txt', 1, ?)
            """,
            (now,),
        )
        conn.execute(
            """
            INSERT INTO log_chunks(job_id, byte_offset, text, created_at)
            VALUES ('job_01', 0, ?, ?)
            """,
            (f"started with token {key_a} and ya29.SECRETTOKENVALUE1234567890\ndone\n", now),
        )

    async with open_test_client(app) as client:
        # bot_a can read job, logs (redacted!), files, read_file, artifacts
        r_job = await mcp_rpc(
            client, api_key=key_a, method="tools/call",
            params={"name": "get_job", "arguments": {"job_id": "job_01"}},
        )
        assert r_job.json()["result"]["isError"] is False
        assert r_job.json()["result"]["structuredContent"]["state"] == "SUCCEEDED"
        assert r_job.json()["result"]["structuredContent"]["artifact_count"] == 1

        r_logs = await mcp_rpc(
            client, api_key=key_a, method="tools/call",
            params={"name": "get_logs", "arguments": {"job_id": "job_01"}},
        )
        log_sc = r_logs.json()["result"]["structuredContent"]
        assert key_a not in log_sc["text"]
        assert "ya29.SECRETTOKENVALUE" not in log_sc["text"]
        assert "<REDACTED>" in log_sc["text"]
        assert log_sc["eof"] is True

        r_file = await mcp_rpc(
            client, api_key=key_a, method="tools/call",
            params={"name": "read_file", "arguments": {"file_id": "file_01"}},
        )
        assert r_file.json()["result"]["structuredContent"]["text"] == "print('hello world')\n"

        r_art = await mcp_rpc(
            client, api_key=key_a, method="tools/call",
            params={"name": "get_artifacts", "arguments": {"job_id": "job_01"}},
        )
        assert len(r_art.json()["result"]["structuredContent"]["artifacts"]) == 1

        # bot_b gets structured isError=True NOT_FOUND on bot_a's private job/file/workspace
        for tool_name, args in [
            ("get_job", {"job_id": "job_01"}),
            ("get_logs", {"job_id": "job_01"}),
            ("read_file", {"file_id": "file_01"}),
            ("list_files", {"workspace_id": bot_a["private_workspace_id"]}),
            ("get_artifacts", {"job_id": "job_01"}),
        ]:
            r_b = await mcp_rpc(
                client, api_key=key_b, method="tools/call",
                params={"name": tool_name, "arguments": args},
            )
            res = r_b.json()["result"]
            assert res["isError"] is True
            assert res["structuredContent"]["ok"] is False
            assert res["structuredContent"]["error"]["code"] == ErrorCode.NOT_FOUND

        # bot_b list_jobs sees empty list (never leaks bot_a's private jobs)
        r_lj = await mcp_rpc(
            client, api_key=key_b, method="tools/call",
            params={"name": "list_jobs", "arguments": {}},
        )
        assert r_lj.json()["result"]["structuredContent"]["jobs"] == []

        # list_workspaces shows own private + explicitly granted shared project only
        shared = ident.create_project_workspace(
            project_slug="team-alpha", owner_principal_id=bot_a["principal_id"]
        )
        ident.grant_workspace_role(
            workspace_id=shared["workspace_id"], principal_id=bot_b["principal_id"], role="contributor"
        )
        r_ws_b = await mcp_rpc(
            client, api_key=key_b, method="tools/call",
            params={"name": "list_workspaces", "arguments": {}},
        )
        ws_b = {w["workspace_id"]: w for w in r_ws_b.json()["result"]["structuredContent"]["workspaces"]}
        assert bot_b["private_workspace_id"] in ws_b
        assert shared["workspace_id"] in ws_b
        assert ws_b[shared["workspace_id"]]["role"] == "contributor"
        assert ws_b[shared["workspace_id"]]["can_write"] is True
        assert bot_a["private_workspace_id"] not in ws_b

        # Revoking project grant immediately hides it from list_workspaces
        ident.revoke_workspace_grants(workspace_id=shared["workspace_id"], principal_id=bot_b["principal_id"])
        r_ws_b2 = await mcp_rpc(
            client, api_key=key_b, method="tools/call",
            params={"name": "list_workspaces", "arguments": {"kind": "project"}},
        )
        assert r_ws_b2.json()["result"]["structuredContent"]["workspaces"] == []
