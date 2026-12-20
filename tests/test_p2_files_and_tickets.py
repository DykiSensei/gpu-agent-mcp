"""P2.1 tests: A04 files/Range/traversal/symlinks, A18 active-reader protection & ticket revocation."""

from __future__ import annotations

import hashlib

import pytest

from gpu_agent_mcp.clock import FakeClock
from gpu_agent_mcp.config import AppConfig
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.files.service import FileService, normalize_relative_path
from gpu_agent_mcp.security.authz import IdentityService
from tests.conftest import mcp_rpc, open_test_client


def test_path_normalization_rejects_traversal_and_unsafe_paths() -> None:
    assert normalize_relative_path("src/train.py") == "src/train.py"
    for bad in ("../secret.txt", "a/../../b", "/etc/passwd", "C:/Windows/win.ini", "a\\b.py", "a\x00b.py", "", "."):
        with pytest.raises(AppError) as exc:
            normalize_relative_path(bad)
        assert exc.value.code == ErrorCode.INVALID_INPUT


async def test_a04_a18_http_upload_range_download_delete_and_ticket_revocation(
    app, fake_clock: FakeClock, test_config: AppConfig
) -> None:
    ident: IdentityService = app.state.identity
    fs: FileService = app.state.file_service
    fs.host_free_floor_bytes = 0  # deterministic regardless of host disk

    bot_a = ident.create_principal(name="uploader")
    bot_b = ident.create_principal(name="reader_bot")
    key_a = ident.create_api_key(principal_id=bot_a["principal_id"])["api_key"]
    key_b = ident.create_api_key(principal_id=bot_b["principal_id"])["api_key"]

    proj = ident.create_project_workspace(project_slug="p2files", owner_principal_id=bot_a["principal_id"])
    ws_id = proj["workspace_id"]
    ident.grant_workspace_role(workspace_id=ws_id, principal_id=bot_b["principal_id"], role="reader")

    payload = bytes(range(256)) * 16  # 4096 bytes binary
    sha = hashlib.sha256(payload).hexdigest()

    async with open_test_client(app) as client:
        # Multipart upload with Idempotency-Key
        r_up = await client.post(
            "/api/v1/files",
            headers={"Host": "gpu.example.com", "X-API-Key": key_a, "Idempotency-Key": "up-001"},
            data={"workspace_id": ws_id, "path": "data/sample.bin"},
            files={"file": ("sample.bin", payload, "application/octet-stream")},
        )
        assert r_up.status_code == 201, r_up.text
        meta = r_up.json()
        fid = meta["file_id"]
        assert meta["size"] == len(payload) and meta["sha256"] == sha

        # Duplicate upload with same Idempotency-Key returns same file_id
        r_up2 = await client.post(
            "/api/v1/files",
            headers={"Host": "gpu.example.com", "X-API-Key": key_a, "Idempotency-Key": "up-001"},
            data={"workspace_id": ws_id, "path": "data/sample.bin"},
            files={"file": ("sample.bin", payload, "application/octet-stream")},
        )
        assert r_up2.status_code == 201
        assert r_up2.json()["file_id"] == fid

        # Range 206 partial download + ETag + 416 invalid range
        r_rng = await client.get(
            f"/api/v1/files/{fid}/download",
            headers={"Host": "gpu.example.com", "X-API-Key": key_b, "Range": "bytes=100-199"},
        )
        assert r_rng.status_code == 206
        assert r_rng.content == payload[100:200]
        assert r_rng.headers["etag"] == f'"{sha}"'
        assert r_rng.headers["content-range"] == f"bytes 100-199/{len(payload)}"

        r_416 = await client.get(
            f"/api/v1/files/{fid}/download",
            headers={"Host": "gpu.example.com", "X-API-Key": key_b, "Range": "bytes=99999-100000"},
        )
        assert r_416.status_code == 416

        # A18: Active reader blocks concurrent DELETE (409 Conflict)
        with fs.reader_guard(fid):
            r_del_busy = await client.delete(
                f"/api/v1/files/{fid}",
                headers={"Host": "gpu.example.com", "X-API-Key": key_a, "Idempotency-Key": "del-busy"},
            )
            assert r_del_busy.status_code == 409

        # Ticket download works with Range and NO API key header
        ctx_b = ident.authenticate_api_key(key_b, trace_id="tr_tkt")
        tkt = fs.issue_download_ticket(ctx_b, fid)
        r_tkt = await client.get(
            tkt["url"], headers={"Host": "gpu.example.com", "Range": "bytes=0-255"}
        )
        assert r_tkt.status_code == 206
        assert r_tkt.content == payload[:256]

        # A02: Revoking bot_b workspace grant IMMEDIATELY breaks already-issued download ticket!
        ident.revoke_workspace_grants(workspace_id=ws_id, principal_id=bot_b["principal_id"])
        r_tkt_rev = await client.get(tkt["url"], headers={"Host": "gpu.example.com"})
        assert r_tkt_rev.status_code == 403

        # Ticket expiry also enforced on FakeClock
        ctx_a = ident.authenticate_api_key(key_a, trace_id="tr_tkt_a")
        tkt_a = fs.issue_download_ticket(ctx_a, fid)
        fake_clock.advance(minutes=16)
        r_tkt_exp = await client.get(tkt_a["url"], headers={"Host": "gpu.example.com"})
        assert r_tkt_exp.status_code == 401

        # MCP write_file works idempotently
        r_wf = await mcp_rpc(
            client,
            api_key=key_a,
            method="tools/call",
            params={
                "name": "write_file",
                "arguments": {
                    "workspace_id": ws_id,
                    "path": "main.py",
                    "text": "print('ok')\n",
                    "request_id": "wf-1",
                },
            },
        )
        assert r_wf.json()["result"]["isError"] is False
        wf_id = r_wf.json()["result"]["structuredContent"]["file_id"]
        assert wf_id.startswith("file_")

        # DELETE succeeds once idle and revokes future reads
        r_del = await client.delete(
            f"/api/v1/files/{fid}",
            headers={"Host": "gpu.example.com", "X-API-Key": key_a, "Idempotency-Key": "del-ok"},
        )
        assert r_del.status_code == 200
        r_after = await client.get(
            f"/api/v1/files/{fid}", headers={"Host": "gpu.example.com", "X-API-Key": key_a}
        )
        assert r_after.status_code == 404
