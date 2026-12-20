"""P5 tests: OAuth 2.1 (PKCE S256, Passkey binding, refresh rotation & replay family revocation,
audience isolation, dual-auth identity equivalence 鈥?A12) and single-use upload tickets (`POST /u/{ticket}`)."""

from __future__ import annotations

import base64
import hashlib
import json
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from gpu_agent_mcp.clock import FakeClock
from gpu_agent_mcp.security.authz import IdentityService
from gpu_agent_mcp.security.oauth import DEFAULT_MCP_RESOURCE, OAuthService, compute_pkce_s256
from gpu_agent_mcp.security.passkey import ALLOWED_WEBAUTHN_ORIGIN, RP_ID, OwnerApprovalService
from tests.conftest import open_test_client


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_passkey():
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")
    return priv, pub_pem


def _sign_webauthn(priv, challenge_b64: str, *, sign_count: int = 1) -> tuple[str, str, str]:
    cdj = json.dumps(
        {"type": "webauthn.get", "challenge": challenge_b64, "origin": ALLOWED_WEBAUTHN_ORIGIN}
    ).encode("utf-8")
    rp_hash = hashlib.sha256(RP_ID.encode("utf-8")).digest()
    auth_data = rp_hash + bytes([0x05]) + struct.pack(">I", sign_count)
    sig = priv.sign(auth_data + hashlib.sha256(cdj).digest(), ec.ECDSA(hashes.SHA256()))
    return _b64u(cdj), _b64u(auth_data), _b64u(sig)


async def _mcp_call(client, *, headers: dict[str, str], method: str, params: dict, req_id: int = 1):
    hdrs = {"Accept": "application/json, text/event-stream", **headers}
    return await client.post(
        "/mcp",
        headers=hdrs,
        json={"jsonrpc": "2.0", "id": req_id, "method": method, "params": params},
    )


async def _do_oauth_flow(
    client,
    *,
    client_id: str,
    redirect_uri: str,
    principal_id: str,
    passkey_priv,
    credential_id: str,
    sign_count: int,
    resource: str = DEFAULT_MCP_RESOURCE,
    verifier: str = "verifier_abcdefghijklmnopqrstuvwxyz_0123456789_XYZ",
) -> dict:
    challenge = compute_pkce_s256(verifier)
    r_auth = await client.get(
        "/oauth/authorize",
        params={
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": resource,
            "state": "st-123",
        },
        headers={"Accept": "application/json"},
    )
    assert r_auth.status_code == 200, r_auth.text
    auth_req_id = r_auth.json()["auth_req_id"]

    r_opt = await client.post("/oauth/authorize/options", json={"auth_req_id": auth_req_id})
    assert r_opt.status_code == 200
    ch = r_opt.json()["challenge"]

    cdj, ad, sig = _sign_webauthn(passkey_priv, ch, sign_count=sign_count)
    r_conf = await client.post(
        "/oauth/authorize/confirm",
        json={
            "auth_req_id": auth_req_id,
            "principal_id": principal_id,
            "credential_id": credential_id,
            "client_data_json": cdj,
            "authenticator_data": ad,
            "signature": sig,
        },
    )
    assert r_conf.status_code == 200, r_conf.text
    code = r_conf.json()["code"]
    assert r_conf.json()["state"] == "st-123"

    # Wrong verifier must fail
    r_bad_pkce = await client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": "wrong_verifier_00000000000000000000000000000000000",
            "resource": resource,
        },
    )
    assert r_bad_pkce.status_code == 400

    # Valid exchange
    r_tok = await client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
            "resource": resource,
        },
    )
    assert r_tok.status_code == 200, r_tok.text
    return r_tok.json()


async def test_a12_oauth_discovery_dual_auth_audience_and_refresh_replay_revocation(
    app, fake_clock: FakeClock
) -> None:
    ident: IdentityService = app.state.identity
    approvals: OwnerApprovalService = app.state.approval_service
    priv, pub_pem = _make_passkey()
    boot = approvals.issue_passkey_bootstrap()
    approvals.register_passkey(
        credential_id="pk-owner-1", label="Primary", public_key_pem=pub_pem, bootstrap_token=boot
    )

    bot = ident.create_principal(name="openclaw")
    api_key = ident.create_api_key(principal_id=bot["principal_id"])["api_key"]
    ws_id = bot["private_workspace_id"]

    async with open_test_client(app) as client:
        # 1. Anonymous discovery endpoints + /skill.md + 401 WWW-Authenticate header
        r_skill = await client.get("/skill.md")
        assert r_skill.status_code == 200
        assert "text/markdown" in r_skill.headers.get("content-type", "")
        assert r_skill.headers.get("x-content-type-options") == "nosniff"
        assert "https://gpu.example.com/mcp" in r_skill.text
        assert "create_upload_ticket" in r_skill.text

        r_pr = await client.get("/.well-known/oauth-protected-resource")
        assert r_pr.status_code == 200
        assert r_pr.json()["resource"] == DEFAULT_MCP_RESOURCE
        assert r_pr.json()["authorization_servers"] == ["https://gpu.example.com"]

        r_as = await client.get("/.well-known/oauth-authorization-server")
        assert r_as.status_code == 200
        assert "S256" in r_as.json()["code_challenge_methods_supported"]

        r_anon = await _mcp_call(client, headers={}, method="tools/list", params={})
        assert r_anon.status_code == 401
        assert "oauth-protected-resource" in r_anon.headers.get("www-authenticate", "")

        # 2. Reject invalid redirect_uri, register valid client
        r_bad_reg = await client.post(
            "/oauth/register",
            json={"client_name": "evil", "redirect_uris": ["http://evil.example.com/cb"]},
        )
        assert r_bad_reg.status_code == 400

        r_reg = await client.post(
            "/oauth/register",
            json={"client_name": "OpenClaw CLI", "redirect_uris": ["http://127.0.0.1:8765/callback"]},
        )
        assert r_reg.status_code == 201
        client_id = r_reg.json()["client_id"]

        # Reject plain PKCE & unauthorized REST resource
        r_plain = await client.get(
            "/oauth/authorize",
            params={
                "client_id": client_id,
                "redirect_uri": "http://127.0.0.1:8765/callback",
                "response_type": "code",
                "code_challenge": "a" * 44,
                "code_challenge_method": "plain",
            },
        )
        assert r_plain.status_code == 400

        # Complete PKCE S256 + Passkey binding flow
        tok1 = await _do_oauth_flow(
            client,
            client_id=client_id,
            redirect_uri="http://127.0.0.1:8765/callback",
            principal_id=bot["principal_id"],
            passkey_priv=priv,
            credential_id="pk-owner-1",
            sign_count=1,
        )
        at1 = tok1["access_token"]
        rt1 = tok1["refresh_token"]

        # 3. Dual auth equivalence: write via X-API-Key, read same private file via OAuth Bearer!
        r_wf = await _mcp_call(
            client,
            headers={"X-API-Key": api_key},
            method="tools/call",
            params={
                "name": "write_file",
                "arguments": {
                    "workspace_id": ws_id,
                    "path": "shared_self.txt",
                    "text": "hello dual auth",
                    "request_id": "wf-dual-1",
                },
            },
        )
        assert r_wf.status_code == 200
        fid = r_wf.json()["result"]["structuredContent"]["file_id"]

        r_rf = await _mcp_call(
            client,
            headers={"Authorization": f"Bearer {at1}"},
            method="tools/call",
            params={"name": "read_file", "arguments": {"file_id": fid}},
        )
        assert r_rf.status_code == 200
        assert r_rf.json()["result"]["structuredContent"]["text"] == "hello dual auth"

        # 4. Reject BOTH X-API-Key and Authorization simultaneously (400 AUTH_AMBIGUOUS)
        r_dual = await _mcp_call(
            client,
            headers={"X-API-Key": api_key, "Authorization": f"Bearer {at1}"},
            method="tools/list",
            params={},
        )
        assert r_dual.status_code == 400
        assert r_dual.json()["error"]["code"] == "AUTH_AMBIGUOUS"

        # 5. Reject MCP-scoped OAuth token on unauthorized REST /api/v1/* path (403 audience mismatch!)
        r_rest_denied = await client.get(
            f"/api/v1/files/{fid}", headers={"Authorization": f"Bearer {at1}"}
        )
        assert r_rest_denied.status_code == 403

        # 6. Reject external/Google access token (401)
        r_google = await _mcp_call(
            client,
            headers={"Authorization": "Bearer ya29.fake_google_token_should_never_work_123456"},
            method="tools/list",
            params={},
        )
        assert r_google.status_code == 401

        # 7. Refresh token rotation -> new pair works
        r_ref = await client.post(
            "/oauth/token",
            data={"grant_type": "refresh_token", "client_id": client_id, "refresh_token": rt1},
        )
        assert r_ref.status_code == 200
        tok2 = r_ref.json()
        at2 = tok2["access_token"]
        rt2 = tok2["refresh_token"]
        assert at2 != at1 and rt2 != rt1

        r_ok2 = await _mcp_call(
            client,
            headers={"Authorization": f"Bearer {at2}"},
            method="tools/call",
            params={"name": "list_files", "arguments": {"workspace_id": ws_id}},
        )
        assert r_ok2.status_code == 200 and not r_ok2.json()["result"].get("isError")

        # 8. A12: Replaying OLD refresh_token rt1 revokes the ENTIRE token family (at2 & rt2 die immediately!)
        r_replay = await client.post(
            "/oauth/token",
            data={"grant_type": "refresh_token", "client_id": client_id, "refresh_token": rt1},
        )
        assert r_replay.status_code == 400

        r_at2_dead = await _mcp_call(
            client,
            headers={"Authorization": f"Bearer {at2}"},
            method="tools/list",
            params={},
        )
        assert r_at2_dead.status_code == 401

        r_rt2_dead = await client.post(
            "/oauth/token",
            data={"grant_type": "refresh_token", "client_id": client_id, "refresh_token": rt2},
        )
        assert r_rt2_dead.status_code == 400


async def test_p52_upload_ticket_lifecycle_integrity_expiry_and_independent_revocation(
    app, fake_clock: FakeClock
) -> None:
    ident: IdentityService = app.state.identity
    approvals: OwnerApprovalService = app.state.approval_service
    oauth: OAuthService = app.state.oauth_service

    priv, pub_pem = _make_passkey()
    boot = approvals.issue_passkey_bootstrap()
    approvals.register_passkey(
        credential_id="pk-owner-2", label="Primary", public_key_pem=pub_pem, bootstrap_token=boot
    )

    chatgpt_bot = ident.create_principal(name="chatgpt_bot")
    claude_bot = ident.create_principal(name="claude_bot")
    proj = ident.create_project_workspace(project_slug="shared-ml", owner_principal_id=chatgpt_bot["principal_id"])
    ident.grant_workspace_role(
        workspace_id=proj["workspace_id"], principal_id=claude_bot["principal_id"], role="contributor"
    )

    cli_gpt = oauth.register_client(
        client_name="ChatGPT Connector", redirect_uris=["https://chatgpt.com/connector_platform_oauth_redirect"]
    )
    cli_claude = oauth.register_client(
        client_name="Claude Connector", redirect_uris=["https://claude.ai/api/mcp/auth_callback"]
    )

    async with open_test_client(app) as client:
        tok_gpt = await _do_oauth_flow(
            client,
            client_id=cli_gpt["client_id"],
            redirect_uri="https://chatgpt.com/connector_platform_oauth_redirect",
            principal_id=chatgpt_bot["principal_id"],
            passkey_priv=priv,
            credential_id="pk-owner-2",
            sign_count=1,
        )
        tok_claude = await _do_oauth_flow(
            client,
            client_id=cli_claude["client_id"],
            redirect_uri="https://claude.ai/api/mcp/auth_callback",
            principal_id=claude_bot["principal_id"],
            passkey_priv=priv,
            credential_id="pk-owner-2",
            sign_count=2,
        )

        payload = b"binary-dataset-payload-v1-\x00\x01\x02\x03"
        sha = hashlib.sha256(payload).hexdigest()

        # 1. ChatGPT creates a single-use upload ticket via MCP tool #17
        r_tkt = await _mcp_call(
            client,
            headers={"Authorization": f"Bearer {tok_gpt['access_token']}"},
            method="tools/call",
            params={
                "name": "create_upload_ticket",
                "arguments": {
                    "workspace_id": proj["workspace_id"],
                    "path": "data/batch1.bin",
                    "size": len(payload),
                    "sha256": sha,
                    "request_id": "up-tkt-1",
                },
            },
        )
        assert r_tkt.status_code == 200
        sc = r_tkt.json()["result"]["structuredContent"]
        upload_url = sc["upload_url"]
        file_id = sc["file_id"]
        assert upload_url.startswith("/u/")

        # Idempotent replay returns same file_id without leaking ticket again
        r_tkt_rep = await _mcp_call(
            client,
            headers={"Authorization": f"Bearer {tok_gpt['access_token']}"},
            method="tools/call",
            params={
                "name": "create_upload_ticket",
                "arguments": {
                    "workspace_id": proj["workspace_id"],
                    "path": "data/batch1.bin",
                    "size": len(payload),
                    "sha256": sha,
                    "request_id": "up-tkt-1",
                },
            },
        )
        rep_sc = r_tkt_rep.json()["result"]["structuredContent"]
        assert rep_sc["file_id"] == file_id and rep_sc.get("already_issued") is True
        assert "upload_url" not in rep_sc

        # 2. Wrong size / wrong SHA-256 rejected cleanly before publishing
        r_wrong_size = await client.post(upload_url, content=b"short")
        assert r_wrong_size.status_code == 400
        r_wrong_sha = await client.post(upload_url, content=b"X" * len(payload))
        assert r_wrong_sha.status_code == 400

        # 3. Exact payload succeeds (201) and publishes pre-reserved file_id!
        r_ok = await client.post(upload_url, content=payload)
        assert r_ok.status_code == 201, r_ok.text
        assert r_ok.json()["file_id"] == file_id and r_ok.json()["sha256"] == sha

        # Second POST to same ticket is rejected (single-use -> 409)
        r_reuse = await client.post(upload_url, content=payload)
        assert r_reuse.status_code == 409

        # Claude (project contributor) sees the published file via MCP list_files!
        r_ls = await _mcp_call(
            client,
            headers={"Authorization": f"Bearer {tok_claude['access_token']}"},
            method="tools/call",
            params={"name": "list_files", "arguments": {"workspace_id": proj["workspace_id"]}},
        )
        assert any(f["file_id"] == file_id for f in r_ls.json()["result"]["structuredContent"]["files"])

        # 4. Ticket expiry + live revocation of unused upload ticket
        r_tkt2 = await _mcp_call(
            client,
            headers={"Authorization": f"Bearer {tok_gpt['access_token']}"},
            method="tools/call",
            params={
                "name": "create_upload_ticket",
                "arguments": {
                    "workspace_id": proj["workspace_id"],
                    "path": "data/batch2.bin",
                    "size": len(payload),
                    "sha256": sha,
                    "request_id": "up-tkt-2",
                },
            },
        )
        u2 = r_tkt2.json()["result"]["structuredContent"]["upload_url"]

        # Revoke ChatGPT's refresh token (entire family revoked!) -> ChatGPT token & upload ticket fail, Claude unaffected!
        r_rev = await client.post("/oauth/revoke", data={"token": tok_gpt["refresh_token"]})
        assert r_rev.status_code == 200

        assert (await client.post(u2, content=payload)).status_code == 401
        r_gpt_dead = await _mcp_call(
            client,
            headers={"Authorization": f"Bearer {tok_gpt['access_token']}"},
            method="tools/list",
            params={},
        )
        assert r_gpt_dead.status_code == 401

        # Claude's token still works!
        r_claude_alive = await _mcp_call(
            client,
            headers={"Authorization": f"Bearer {tok_claude['access_token']}"},
            method="tools/call",
            params={"name": "list_files", "arguments": {"workspace_id": proj["workspace_id"]}},
        )
        assert r_claude_alive.status_code == 200 and not r_claude_alive.json()["result"].get("isError")

        # 5. Claude creates upload ticket -> advance clock past 10m expiry -> rejected 401
        r_tkt3 = await _mcp_call(
            client,
            headers={"Authorization": f"Bearer {tok_claude['access_token']}"},
            method="tools/call",
            params={
                "name": "create_upload_ticket",
                "arguments": {
                    "workspace_id": proj["workspace_id"],
                    "path": "data/batch3.bin",
                    "size": len(payload),
                    "sha256": sha,
                    "request_id": "up-tkt-3",
                },
            },
        )
        u3 = r_tkt3.json()["result"]["structuredContent"]["upload_url"]
        fake_clock.advance(seconds=605)
        assert (await client.post(u3, content=payload)).status_code == 401
