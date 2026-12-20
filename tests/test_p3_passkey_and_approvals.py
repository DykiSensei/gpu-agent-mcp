"""P3.3/P3.4/P3.6 tests: A09 Passkey approval security, A10 backup/recovery, A21 daily budget ledger."""

from __future__ import annotations

import hashlib
import json
import struct
from decimal import Decimal

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from gpu_agent_mcp.budget.service import BudgetService
from gpu_agent_mcp.clock import FakeClock
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.security.authz import IdentityService
from gpu_agent_mcp.security.passkey import (
    ALLOWED_WEBAUTHN_ORIGIN,
    RP_ID,
    OwnerApprovalService,
    _b64u_encode,
)
from tests.conftest import mcp_rpc, open_test_client


def _make_es256_keypair() -> tuple[ec.EllipticCurvePrivateKey, str]:
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")
    return priv, pub_pem


def _sign_assertion(
    priv: ec.EllipticCurvePrivateKey,
    *,
    challenge_b64: str,
    origin: str = ALLOWED_WEBAUTHN_ORIGIN,
    rp_id: str = RP_ID,
    flags: int = 0x05,  # UP (0x01) | UV (0x04)
    sign_count: int = 1,
) -> tuple[str, str, str]:
    client_data = json.dumps(
        {"type": "webauthn.get", "challenge": challenge_b64, "origin": origin}
    ).encode("utf-8")
    auth_data = hashlib.sha256(rp_id.encode("utf-8")).digest() + bytes([flags]) + struct.pack(">I", sign_count)
    sig = priv.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
    return _b64u_encode(client_data), _b64u_encode(auth_data), _b64u_encode(sig)


async def test_a09_a10_passkey_approval_preview_replay_backup_and_local_recovery(
    app, fake_clock: FakeClock
) -> None:
    ident: IdentityService = app.state.identity
    ap_svc: OwnerApprovalService = app.state.approval_service
    app.state.file_service.host_free_floor_bytes = 0

    # A10: Public registration without bootstrap is forbidden
    priv1, pem1 = _make_es256_keypair()
    with pytest.raises(AppError):
        ap_svc.register_passkey(credential_id="pk_primary", label="YubiKey-1", public_key_pem=pem1)

    # Register primary Passkey via local bootstrap
    boot = ap_svc.issue_passkey_bootstrap()
    ap_svc.register_passkey(
        credential_id="pk_primary", label="YubiKey-1", public_key_pem=pem1, bootstrap_token=boot
    )

    bot = ident.create_principal(name="openclaw")
    key = ident.create_api_key(principal_id=bot["principal_id"])["api_key"]
    ws_id = bot["private_workspace_id"]

    async with open_test_client(app) as client:
        wf = await mcp_rpc(
            client, api_key=key, method="tools/call",
            params={"name": "write_file", "arguments": {"workspace_id": ws_id, "path": "train.py", "text": "print(1)\n", "request_id": "wf-a100"}},
        )
        fid = wf.json()["result"]["structuredContent"]["file_id"]

        # Request A100 -> AWAITING_APPROVAL + one-time approval_url (0 GPU allocated!)
        sub = await mcp_rpc(
            client, api_key=key, method="tools/call",
            params={
                "name": "submit_job",
                "arguments": {
                    "workspace_id": ws_id,
                    "request_id": "job-a100-1",
                    "accelerator": "A100",
                    "inputs": [{"file_id": fid, "path": "train.py"}],
                    "entrypoint": "train.py",
                },
            },
        )
        sc = sub.json()["result"]["structuredContent"]
        assert sc["state"] == "AWAITING_APPROVAL"
        assert "approval_url" in sc
        approval_id = sc["approval_id"]
        ticket = sc["approval_url"].rsplit("/", 1)[-1]
        assert app.state.provider.new_call_count == 0

        # Replay submit_job with same request_id returns approval_id WITHOUT re-exposing plaintext ticket!
        sub_replay = await mcp_rpc(
            client, api_key=key, method="tools/call",
            params={
                "name": "submit_job",
                "arguments": {
                    "workspace_id": ws_id,
                    "request_id": "job-a100-1",
                    "accelerator": "A100",
                    "inputs": [{"file_id": fid, "path": "train.py"}],
                    "entrypoint": "train.py",
                },
            },
        )
        sc_rep = sub_replay.json()["result"]["structuredContent"]
        assert sc_rep["approval_id"] == approval_id and "approval_url" not in sc_rep

        # A09: GET /approve/{ticket} link preview is read-only & sets no-store + no-referrer + DENY
        prev = await client.get(f"/approve/{ticket}", headers={"Host": "gpu.example.com"})
        assert prev.status_code == 200
        assert prev.headers["cache-control"] == "no-store"
        assert prev.headers["referrer-policy"] == "no-referrer"
        assert prev.headers["x-frame-options"] == "DENY"
        assert app.state.provider.new_call_count == 0

        # Request WebAuthn challenge
        opt_r = await client.post(
            "/owner/passkey/options",
            headers={"Host": "gpu.example.com", "Origin": ALLOWED_WEBAUTHN_ORIGIN},
            json={"ticket": ticket},
        )
        assert opt_r.status_code == 200
        opts = opt_r.json()

        # Missing UV flag (flags=0x01) MUST FAIL!
        cd_bad, ad_bad, sig_bad = _sign_assertion(priv1, challenge_b64=opts["challenge"], flags=0x01, sign_count=1)
        r_no_uv = await client.post(
            "/owner/passkey/verify",
            headers={"Host": "gpu.example.com", "Origin": ALLOWED_WEBAUTHN_ORIGIN},
            json={
                "challenge_id": opts["challenge_id"],
                "credential_id": "pk_primary",
                "clientDataJSON": cd_bad,
                "authenticatorData": ad_bad,
                "signature": sig_bad,
            },
        )
        assert r_no_uv.status_code == 401

        # Fresh challenge + valid ES256 UP+UV assertion succeeds!
        opts2 = (
            await client.post(
                "/owner/passkey/options",
                headers={"Host": "gpu.example.com", "Origin": ALLOWED_WEBAUTHN_ORIGIN},
                json={"ticket": ticket},
            )
        ).json()
        cd, ad, sig = _sign_assertion(priv1, challenge_b64=opts2["challenge"], flags=0x05, sign_count=1)
        ver_r = await client.post(
            "/owner/passkey/verify",
            headers={"Host": "gpu.example.com", "Origin": ALLOWED_WEBAUTHN_ORIGIN},
            json={
                "challenge_id": opts2["challenge_id"],
                "credential_id": "pk_primary",
                "clientDataJSON": cd,
                "authenticatorData": ad,
                "signature": sig,
            },
        )
        assert ver_r.status_code == 200
        ver_body = ver_r.json()
        csrf = ver_body["csrf_token"]
        digest = ver_body["request_digest"]
        cookie_val = ver_r.cookies["gpu_agent_owner_sess"]

        # Register backup Passkey using active owner session (A10)
        priv2, pem2 = _make_es256_keypair()
        ap_svc.register_passkey(
            credential_id="pk_backup", label="YubiKey-2", public_key_pem=pem2, admin_session_token=cookie_val
        )

        # Wrong CSRF or tampered request_digest rejected!
        r_bad_csrf = await client.post(
            f"/owner/approvals/{approval_id}/decision",
            headers={"Host": "gpu.example.com", "Origin": ALLOWED_WEBAUTHN_ORIGIN, "X-CSRF-Token": "wrong"},
            cookies={"gpu_agent_owner_sess": cookie_val},
            json={"request_digest": digest, "decision": "approve"},
        )
        assert r_bad_csrf.status_code == 403

        r_bad_dig = await client.post(
            f"/owner/approvals/{approval_id}/decision",
            headers={"Host": "gpu.example.com", "Origin": ALLOWED_WEBAUTHN_ORIGIN, "X-CSRF-Token": csrf},
            cookies={"gpu_agent_owner_sess": cookie_val},
            json={"request_digest": "tampered-digest", "decision": "approve"},
        )
        assert r_bad_dig.status_code == 409

        # Valid decision approves once and transitions job -> QUEUED!
        r_ok = await client.post(
            f"/owner/approvals/{approval_id}/decision",
            headers={"Host": "gpu.example.com", "Origin": ALLOWED_WEBAUTHN_ORIGIN, "X-CSRF-Token": csrf},
            cookies={"gpu_agent_owner_sess": cookie_val},
            json={"request_digest": digest, "decision": "approve"},
        )
        assert r_ok.status_code == 200 and r_ok.json()["state"] == "APPROVED"

        # Replay of decision rejected (401 because session revoked / 409 already decided)
        r_rep = await client.post(
            f"/owner/approvals/{approval_id}/decision",
            headers={"Host": "gpu.example.com", "Origin": ALLOWED_WEBAUTHN_ORIGIN, "X-CSRF-Token": csrf},
            cookies={"gpu_agent_owner_sess": cookie_val},
            json={"request_digest": digest, "decision": "approve"},
        )
        assert r_rep.status_code in (401, 409)

        # Verify job is now QUEUED
        gj = await mcp_rpc(
            client, api_key=key, method="tools/call",
            params={"name": "get_job", "arguments": {"job_id": sc["job_id"]}},
        )
        assert gj.json()["result"]["structuredContent"]["state"] == "QUEUED"

        # A10: Local recovery revokes BOTH primary & backup passkeys and cancels pending approvals!
        sub_h100 = await mcp_rpc(
            client, api_key=key, method="tools/call",
            params={
                "name": "submit_job",
                "arguments": {
                    "workspace_id": ws_id,
                    "request_id": "job-h100-pending",
                    "accelerator": "H100",
                    "inputs": [{"file_id": fid, "path": "train.py"}],
                    "entrypoint": "train.py",
                },
            },
        )
        pending_tkt = sub_h100.json()["result"]["structuredContent"]["approval_url"].rsplit("/", 1)[-1]
        rec = ap_svc.local_recover_all_passkeys()
        assert rec["revoked_passkeys"] == 2
        assert rec["cancelled_approvals"] >= 1
        assert ap_svc.preview_ticket(pending_tkt)["state"] == "CANCELLED"
        # Old backup key can no longer sign in!
        with pytest.raises(AppError):
            ap_svc.begin_passkey_assertion(pending_tkt)


async def test_a21_daily_budget_reservations_reload_passkey_topup_and_rollover(
    app, fake_clock: FakeClock
) -> None:
    budget: BudgetService = app.state.budget_service
    ap_svc: OwnerApprovalService = app.state.approval_service
    ident: IdentityService = app.state.identity

    priv, pem = _make_es256_keypair()
    boot = ap_svc.issue_passkey_bootstrap()
    ap_svc.register_passkey(credential_id="pk_b", label="Primary", public_key_pem=pem, bootstrap_token=boot)

    # Default daily limit is 6.0 CU; reserve 4.0 CU (T4 ~3h) -> remaining 2.0 CU
    reserved = budget.reserve_for_allocation(
        target_id="j_1", accelerator="T4", duration_s=3600, account_balance_cu=Decimal("400.00"), rate_cu_h=Decimal("4.00")
    )
    assert reserved == Decimal("4.0000")
    assert budget.get_snapshot()["remaining_cu"] == 2.0

    # Concurrent 2nd request needing 3.0 CU rejected (no double-spend!)
    with pytest.raises(AppError) as exc:
        budget.reserve_for_allocation(
            target_id="j_2", accelerator="T4", duration_s=3600, account_balance_cu=Decimal("400.00"), rate_cu_h=Decimal("3.00")
        )
    assert exc.value.code == ErrorCode.BUDGET_LOW

    # Settle j_1 with 2.0 CU used; then lower base config to 2.5 CU -> preserves 2.0 CU used, remaining = 0.5!
    budget.settle_reservation(target_id="j_1", actual_used_cu=Decimal("2.0"))
    app.state.config.policy.budget.daily_cu_limit = 2.5
    assert budget.get_snapshot()["estimated_used_cu"] == 2.0
    assert budget.get_snapshot()["remaining_cu"] == 0.5

    # Setting base config to 0.0 blocks new allocations
    app.state.config.policy.budget.daily_cu_limit = 0.0
    assert budget.get_snapshot()["remaining_cu"] == 0.0

    # Bot requests +5.0 CU top-up via MCP request_budget_increase -> approved once by owner Passkey!
    bot = ident.create_principal(name="budget_bot")
    key = ident.create_api_key(principal_id=bot["principal_id"])["api_key"]
    cur_date, _ = budget.current_budget_date()

    async with open_test_client(app) as client:
        req_r = await mcp_rpc(
            client, api_key=key, method="tools/call",
            params={
                "name": "request_budget_increase",
                "arguments": {
                    "budget_date": cur_date,
                    "extra_cu": 5.0,
                    "reason": "Need extra CU for training validation",
                    "request_id": "inc-1",
                },
            },
        )
        inc_sc = req_r.json()["result"]["structuredContent"]
        tkt = inc_sc["approval_url"].rsplit("/", 1)[-1]
        opts = ap_svc.begin_passkey_assertion(tkt)
        cd, ad, sig = _sign_assertion(priv, challenge_b64=opts["challenge"], flags=0x05, sign_count=1)
        ver = ap_svc.complete_passkey_assertion(
            challenge_id=opts["challenge_id"],
            credential_id="pk_b",
            client_data_json_b64=cd,
            authenticator_data_b64=ad,
            signature_b64=sig,
        )
        ap_svc.decide_approval(
            approval_id=inc_sc["approval_id"],
            session_cookie=ver["session_cookie"],
            csrf_token=ver["csrf_token"],
            request_digest=ver["request_digest"],
            decision="approve",
        )

    assert budget.get_snapshot()["approved_extra_cu"] == 5.0
    assert budget.get_snapshot()["remaining_cu"] == 3.0  # 0 base + 5 extra - 2 used

    # Day rollover: approved extra from previous day expires automatically!
    app.state.config.policy.budget.daily_cu_limit = 6.0
    fake_clock.advance(hours=25)
    snap_next = budget.get_snapshot()
    assert snap_next["budget_date"] != cur_date
    assert snap_next["approved_extra_cu"] == 0.0
    assert snap_next["remaining_cu"] == 6.0


async def test_browser_webauthn_passkey_setup_flow(app) -> None:
    ap_svc: OwnerApprovalService = app.state.approval_service
    boot = ap_svc.issue_passkey_bootstrap()
    priv = ec.generate_private_key(ec.SECP256R1())
    spki_der = priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )

    async with open_test_client(app) as client:
        r_page = await client.get("/owner/passkey/setup", headers={"Host": "gpu.example.com"})
        assert r_page.status_code == 200 and "/owner/webauthn.js" in r_page.text
        r_js = await client.get("/owner/webauthn.js", headers={"Host": "gpu.example.com"})
        assert r_js.status_code == 200 and "navigator.credentials.create" in r_js.text

        r_opt = await client.post(
            "/owner/passkey/register/options",
            headers={"Host": "gpu.example.com", "Origin": ALLOWED_WEBAUTHN_ORIGIN},
            json={"bootstrap_token": boot, "label": "MacBook TouchID"},
        )
        assert r_opt.status_code == 200
        d1 = r_opt.json()
        ch_b64 = d1["publicKey"]["challenge"]

        cdj = json.dumps(
            {"type": "webauthn.create", "challenge": ch_b64, "origin": ALLOWED_WEBAUTHN_ORIGIN}
        ).encode("utf-8")
        r_reg = await client.post(
            "/owner/passkey/register",
            headers={"Host": "gpu.example.com", "Origin": ALLOWED_WEBAUTHN_ORIGIN},
            json={
                "challenge_id": d1["challenge_id"],
                "bootstrap_token": boot,
                "label": "MacBook TouchID",
                "credential_id": "cred_browser_p256_1",
                "clientDataJSON": _b64u_encode(cdj),
                "publicKeySpki": _b64u_encode(spki_der),
            },
        )
        assert r_reg.status_code == 201, r_reg.text
        assert r_reg.json()["credential_id"] == "cred_browser_p256_1"

        # Second registration with same bootstrap must be rejected (403)
        r_dup = await client.post(
            "/owner/passkey/register/options",
            headers={"Host": "gpu.example.com", "Origin": ALLOWED_WEBAUTHN_ORIGIN},
            json={"bootstrap_token": boot, "label": "Second"},
        )
        assert r_dup.status_code == 403

        # Fresh local bootstrap allows binding a backup device and includes excludeCredentials
        boot2 = ap_svc.issue_passkey_bootstrap()
        r_opt2 = await client.post(
            "/owner/passkey/register/options",
            headers={"Host": "gpu.example.com", "Origin": ALLOWED_WEBAUTHN_ORIGIN},
            json={"bootstrap_token": boot2, "label": "Phone Backup"},
        )
        assert r_opt2.status_code == 200
        d2 = r_opt2.json()
        assert any(c["id"] == "cred_browser_p256_1" for c in d2["publicKey"]["excludeCredentials"])
        priv2 = ec.generate_private_key(ec.SECP256R1())
        spki_der2 = priv2.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        cdj2 = json.dumps(
            {"type": "webauthn.create", "challenge": d2["publicKey"]["challenge"], "origin": ALLOWED_WEBAUTHN_ORIGIN}
        ).encode("utf-8")
        r_reg2 = await client.post(
            "/owner/passkey/register",
            headers={"Host": "gpu.example.com", "Origin": ALLOWED_WEBAUTHN_ORIGIN},
            json={
                "challenge_id": d2["challenge_id"],
                "bootstrap_token": boot2,
                "label": "Phone Backup",
                "credential_id": "cred_browser_p256_2",
                "clientDataJSON": _b64u_encode(cdj2),
                "publicKeySpki": _b64u_encode(spki_der2),
            },
        )
        assert r_reg2.status_code == 201 and r_reg2.json()["credential_id"] == "cred_browser_p256_2"
