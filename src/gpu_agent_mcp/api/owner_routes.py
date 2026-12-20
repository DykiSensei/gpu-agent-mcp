"""Owner browser-only Passkey registration & approval routes (NEVER registered as MCP tools)."""

from __future__ import annotations

import html

from fastapi import APIRouter, Cookie, Header, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from gpu_agent_mcp.errors import AppError
from gpu_agent_mcp.security.passkey import OwnerApprovalService

_SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Permissions-Policy": "publickey-credentials-get=(self), publickey-credentials-create=(self)",
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
}

_COOKIE_NAME = "gpu_agent_owner_sess"

_BASE_STYLE = (
    "<style>"
    "body{font-family:system-ui,-apple-system,sans-serif;max-width:560px;margin:48px auto;padding:0 18px;color:#111;line-height:1.5}"
    ".card{border:1px solid #d4d4d8;border-radius:12px;padding:22px;background:#fff;box-shadow:0 2px 10px rgba(0,0,0,.04)}"
    "h1{font-size:20px;margin:0 0 12px}p{margin:8px 0;color:#3f3f46;font-size:14px}"
    "label{display:block;font-size:13px;font-weight:600;margin:14px 0 6px}"
    "input,select{width:100%;box-sizing:border-box;padding:10px;border:1px solid #d4d4d8;border-radius:8px;font-size:14px}"
    "button{margin-top:14px;padding:10px 16px;border:0;border-radius:8px;background:#111827;color:#fff;font-size:14px;font-weight:600;cursor:pointer}"
    "button.secondary{background:#dc2626;margin-left:8px}button:disabled{opacity:.5;cursor:not-allowed}"
    "pre{background:#f4f4f5;padding:12px;border-radius:8px;overflow:auto;font-size:12px}"
    ".msg{margin-top:14px;padding:10px 12px;border-radius:8px;font-size:13px;display:none}"
    ".msg.ok{display:block;background:#ecfdf5;color:#065f46;border:1px solid #a7f3d0}"
    ".msg.err{display:block;background:#fef2f2;color:#991b1b;border:1px solid #fecaca}"
    "</style>"
)

_WEBAUTHN_JS = r"""
(function () {
  function b64uToBuf(s) {
    var b64 = s.replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4) b64 += '=';
    var bin = atob(b64);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bufToB64u(buf) {
    var bytes = new Uint8Array(buf);
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function setMsg(el, ok, text) {
    el.className = 'msg ' + (ok ? 'ok' : 'err');
    el.textContent = text;
  }

  // 1. First-time Passkey Registration (/owner/passkey/setup)
  var regBtn = document.getElementById('btn-register-passkey');
  if (regBtn) {
    regBtn.addEventListener('click', async function () {
      var msg = document.getElementById('status-msg');
      var token = document.getElementById('bootstrap-token').value.trim();
      var label = document.getElementById('device-label').value.trim() || 'Primary';
      if (!token) { setMsg(msg, false, '请先粘贴引导令牌 (bootstrap_token)'); return; }
      if (!window.PublicKeyCredential) { setMsg(msg, false, '当前浏览器不支持 WebAuthn / Passkey'); return; }
      regBtn.disabled = true;
      try {
        var r1 = await fetch('/owner/passkey/register/options', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ bootstrap_token: token, label: label })
        });
        var d1 = await r1.json();
        if (!r1.ok) throw new Error((d1.error && d1.error.message) || JSON.stringify(d1));

        var pk = d1.publicKey;
        pk.challenge = b64uToBuf(pk.challenge);
        pk.user.id = b64uToBuf(pk.user.id);
        if (pk.excludeCredentials) {
          pk.excludeCredentials = pk.excludeCredentials.map(function (c) {
            return { type: c.type, id: b64uToBuf(c.id) };
          });
        }

        var cred = await navigator.credentials.create({ publicKey: pk });
        if (!cred || !cred.response.getPublicKey) {
          throw new Error('浏览器未返回 SPKI 公钥 (需要支持 WebAuthn L3 getPublicKey)');
        }
        var spki = cred.response.getPublicKey();
        var r2 = await fetch('/owner/passkey/register', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            challenge_id: d1.challenge_id,
            bootstrap_token: token,
            label: label,
            credential_id: bufToB64u(cred.rawId),
            clientDataJSON: bufToB64u(cred.response.clientDataJSON),
            publicKeySpki: bufToB64u(spki)
          })
        });
        var d2 = await r2.json();
        if (!r2.ok) throw new Error((d2.error && d2.error.message) || JSON.stringify(d2));
        setMsg(msg, true, 'Passkey 绑定成功！凭据 ID: ' + d2.credential_id + '（标签: ' + d2.label + '）');
      } catch (e) {
        setMsg(msg, false, '绑定失败: ' + (e.message || e));
      } finally {
        regBtn.disabled = false;
      }
    });
  }

  function formatWebAuthnError(prefix, e) {
    var name = (e && e.name) ? (e.name + ': ') : '';
    var text = (e && e.message) ? e.message : String(e);
    var hint = '';
    if (e && (e.name === 'NotReadableError' || e.name === 'UnknownError' || text.indexOf('credential manager') !== -1)) {
      hint = '（提示：若在 App 内置窗口、扩展密码管理器冲突或跨设备环境，请点击“复制链接”并在系统浏览器 Chrome/Edge/Safari 中打开重试，或用“跨设备扫码”方式验证）';
    }
    return prefix + name + text + hint;
  }

  async function requestAssertion(d1, useAllowList) {
    var pk = {
      challenge: b64uToBuf(d1.challenge),
      rpId: d1.rpId,
      userVerification: d1.userVerification || 'required',
      timeout: d1.timeout || 180000
    };
    if (useAllowList && d1.allowCredentials && d1.allowCredentials.length > 0) {
      pk.allowCredentials = d1.allowCredentials.map(function (c) {
        return {
          type: c.type,
          id: b64uToBuf(c.id),
          transports: ['internal', 'hybrid', 'usb', 'nfc', 'ble']
        };
      });
    }
    return await navigator.credentials.get({ publicKey: pk });
  }

  var copyBtn = document.getElementById('btn-copy-url');
  if (copyBtn) {
    copyBtn.addEventListener('click', async function () {
      var msg = document.getElementById('status-msg');
      try {
        await navigator.clipboard.writeText(window.location.href);
        setMsg(msg, true, '已复制当前页面链接，请粘贴到系统浏览器（Chrome/Edge/Safari）中打开。');
      } catch (e) {
        setMsg(msg, false, '自动复制失败，请直接从浏览器地址栏复制完整 URL。');
      }
    });
  }

  // 2. Owner Approval Page (/approve/{ticket})
  var aprBtn = document.getElementById('btn-verify-approval');
  if (aprBtn) {
    var verifiedState = null;
    var ticket = document.getElementById('approval-ticket').value;
    var msg = document.getElementById('status-msg');
    var panel = document.getElementById('decision-panel');
    var summaryEl = document.getElementById('approval-summary');

    aprBtn.addEventListener('click', async function () {
      aprBtn.disabled = true;
      try {
        var r1 = await fetch('/owner/passkey/options', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ticket: ticket })
        });
        var d1 = await r1.json();
        if (!r1.ok) throw new Error((d1.error && d1.error.message) || JSON.stringify(d1));

        var assertion = await requestAssertion(d1, false);

        var r2 = await fetch('/owner/passkey/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            challenge_id: d1.challenge_id,
            credential_id: bufToB64u(assertion.rawId),
            clientDataJSON: bufToB64u(assertion.response.clientDataJSON),
            authenticatorData: bufToB64u(assertion.response.authenticatorData),
            signature: bufToB64u(assertion.response.signature)
          })
        });
        var d2 = await r2.json();
        if (!r2.ok) throw new Error((d2.error && d2.error.message) || JSON.stringify(d2));
        verifiedState = d2;
        summaryEl.textContent = JSON.stringify(d2.summary, null, 2);
        panel.style.display = 'block';
        setMsg(msg, true, 'Passkey 验证通过，请核对上方摘要后点击批准或拒绝。');
      } catch (e) {
        setMsg(msg, false, formatWebAuthnError('验证失败: ', e));
      } finally {
        aprBtn.disabled = false;
      }
    });

    async function sendDecision(decision) {
      if (!verifiedState) return;
      try {
        var r = await fetch('/owner/approvals/' + encodeURIComponent(verifiedState.approval_id) + '/decision', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-CSRF-Token': verifiedState.csrf_token
          },
          body: JSON.stringify({ decision: decision, request_digest: verifiedState.request_digest })
        });
        var d = await r.json();
        if (!r.ok) throw new Error((d.error && d.error.message) || JSON.stringify(d));
        setMsg(msg, true, '已提交决定: ' + d.state + '（请返回客户端继续轮询）');
        document.getElementById('btn-approve').disabled = true;
        document.getElementById('btn-reject').disabled = true;
      } catch (e) {
        setMsg(msg, false, '提交失败: ' + (e.message || e));
      }
    }

    document.getElementById('btn-approve').addEventListener('click', function () { sendDecision('approve'); });
    document.getElementById('btn-reject').addEventListener('click', function () { sendDecision('reject'); });
  }

  // 3. OAuth 2.1 Connector Authorization (/oauth/authorize)
  var oauthBtn = document.getElementById('btn-oauth-confirm');
  if (oauthBtn) {
    async function runOAuthPasskey(useAllowList) {
      var msg = document.getElementById('status-msg');
      var authReqId = document.getElementById('auth_req_id').value;
      var principalId = document.getElementById('oauth-principal').value;
      if (!principalId) { setMsg(msg, false, '请选择要绑定的 Bot 身份'); return; }
      oauthBtn.disabled = true;
      try {
        var r1 = await fetch('/oauth/authorize/options', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ auth_req_id: authReqId })
        });
        var d1 = await r1.json();
        if (!r1.ok) throw new Error((d1.error && d1.error.message) || JSON.stringify(d1));

        var assertion = await requestAssertion(d1, useAllowList);

        var r2 = await fetch('/oauth/authorize/confirm', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            auth_req_id: authReqId,
            principal_id: principalId,
            credential_id: bufToB64u(assertion.rawId),
            client_data_json: bufToB64u(assertion.response.clientDataJSON),
            authenticator_data: bufToB64u(assertion.response.authenticatorData),
            signature: bufToB64u(assertion.response.signature)
          })
        });
        var d2 = await r2.json();
        if (!r2.ok) throw new Error((d2.error && d2.error.message) || JSON.stringify(d2));
        setMsg(msg, true, '授权成功，正在跳转回客户端...');
        window.location.assign(d2.redirect_url);
      } catch (e) {
        setMsg(msg, false, formatWebAuthnError('授权失败: ', e));
        oauthBtn.disabled = false;
      }
    }
    oauthBtn.addEventListener('click', function () { runOAuthPasskey(false); });
    var compatBtn = document.getElementById('btn-oauth-compat');
    if (compatBtn) {
      compatBtn.addEventListener('click', function () { runOAuthPasskey(true); });
    }
  }
})();
"""


def build_owner_router(approval_service: OwnerApprovalService) -> APIRouter:
    router = APIRouter()

    @router.get("/owner/webauthn.js")
    async def webauthn_js() -> PlainTextResponse:
        return PlainTextResponse(
            _WEBAUTHN_JS,
            media_type="application/javascript; charset=utf-8",
            headers={
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )

    @router.get("/owner/passkey/setup")
    async def passkey_setup_page() -> HTMLResponse:
        page = (
            "<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>GPU Agent MCP · Passkey 绑定</title>{_BASE_STYLE}</head><body><div class='card'>"
            "<h1>所有者 Passkey 绑定（主设备 / 备用设备）</h1>"
            "<p>仅支持使用本机 VPS <code>gpu-agent passkey bootstrap</code> 签发的一次性引导令牌（10 分钟有效，可用于首枚或备用设备）。</p>"
            "<label for='bootstrap-token'>一次性引导令牌 (bootstrap_token)</label>"
            "<input id='bootstrap-token' type='password' autocomplete='off' placeholder='粘贴引导令牌...'/>"
            "<label for='device-label'>设备标签（可选）</label>"
            "<input id='device-label' type='text' value='Primary' placeholder='例如 MacBook TouchID / Windows Hello'/>"
            "<button id='btn-register-passkey' type='button'>使用 Passkey 绑定本设备</button>"
            "<div id='status-msg' class='msg'></div>"
            "</div><script src='/owner/webauthn.js'></script></body></html>"
        )
        return HTMLResponse(page, status_code=200, headers=_SECURITY_HEADERS)

    @router.post("/owner/passkey/register/options")
    async def passkey_register_options(request: Request) -> JSONResponse:
        try:
            body = await request.json()
            res = approval_service.begin_passkey_registration(
                bootstrap_token=str(body.get("bootstrap_token", "")),
                label=str(body.get("label", "Primary")),
            )
            return JSONResponse(res, headers=_SECURITY_HEADERS)
        except AppError as exc:
            return JSONResponse(exc.to_payload("owner"), status_code=exc.http_status, headers=_SECURITY_HEADERS)

    @router.post("/owner/passkey/register")
    async def passkey_register_complete(request: Request) -> JSONResponse:
        try:
            body = await request.json()
            res = approval_service.complete_passkey_registration(
                challenge_id=str(body.get("challenge_id", "")),
                bootstrap_token=str(body.get("bootstrap_token", "")),
                label=str(body.get("label", "Primary")),
                credential_id=str(body.get("credential_id", "")),
                client_data_json_b64=str(body.get("clientDataJSON", "")),
                public_key_spki_b64=str(body.get("publicKeySpki", "")),
            )
            return JSONResponse(res, status_code=201, headers=_SECURITY_HEADERS)
        except AppError as exc:
            return JSONResponse(exc.to_payload("owner"), status_code=exc.http_status, headers=_SECURITY_HEADERS)

    @router.get("/approve/{ticket}")
    async def approve_landing(ticket: str):
        """Read-only login landing page: zero side effects, link preview cannot consume ticket."""
        try:
            info = approval_service.preview_ticket(ticket)
            safe_ticket = html.escape(ticket)
            safe_aid = html.escape(str(info["approval_id"]))
            safe_state = html.escape(str(info["state"]))
            page = (
                "<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
                f"<title>GPU Agent Owner Approval</title>{_BASE_STYLE}</head><body><div class='card'>"
                "<h1>Owner Passkey Login Required</h1>"
                f"<p>Approval ID: <code>{safe_aid}</code> | State: <strong>{safe_state}</strong></p>"
                "<p>使用已注册的所有者 Passkey 验证后查看完整请求摘要并决定批准或拒绝。</p>"
                f"<input type='hidden' id='approval-ticket' value='{safe_ticket}'/>"
                "<button id='btn-verify-approval' type='button'>使用 Passkey 验证并查看详情</button>"
                "<div id='decision-panel' style='display:none;margin-top:16px'>"
                "<pre id='approval-summary'></pre>"
                "<button id='btn-approve' type='button'>批准一次 (Approve)</button>"
                "<button id='btn-reject' class='secondary' type='button'>拒绝 (Reject)</button>"
                "</div>"
                "<div id='status-msg' class='msg'></div>"
                "</div><script src='/owner/webauthn.js'></script></body></html>"
            )
            return HTMLResponse(page, status_code=200, headers=_SECURITY_HEADERS)
        except AppError as exc:
            return JSONResponse(exc.to_payload("owner"), status_code=exc.http_status, headers=_SECURITY_HEADERS)

    @router.post("/owner/passkey/options")
    async def passkey_options(request: Request) -> JSONResponse:
        try:
            body = await request.json()
            opts = approval_service.begin_passkey_assertion(str(body.get("ticket", "")))
            return JSONResponse(opts, headers=_SECURITY_HEADERS)
        except AppError as exc:
            return JSONResponse(exc.to_payload("owner"), status_code=exc.http_status, headers=_SECURITY_HEADERS)

    @router.post("/owner/passkey/verify")
    async def passkey_verify(request: Request) -> JSONResponse:
        try:
            body = await request.json()
            res = approval_service.complete_passkey_assertion(
                challenge_id=str(body.get("challenge_id", "")),
                credential_id=str(body.get("credential_id", "")),
                client_data_json_b64=str(body.get("clientDataJSON", "")),
                authenticator_data_b64=str(body.get("authenticatorData", "")),
                signature_b64=str(body.get("signature", "")),
            )
            resp = JSONResponse(
                {
                    "approval_id": res["approval_id"],
                    "request_digest": res["request_digest"],
                    "csrf_token": res["csrf_token"],
                    "summary": res["summary"],
                },
                headers=_SECURITY_HEADERS,
            )
            resp.set_cookie(
                key=_COOKIE_NAME,
                value=res["session_cookie"],
                httponly=True,
                secure=True,
                samesite="strict",
                max_age=300,
                path="/owner",
            )
            return resp
        except AppError as exc:
            return JSONResponse(exc.to_payload("owner"), status_code=exc.http_status, headers=_SECURITY_HEADERS)

    @router.post("/owner/approvals/{approval_id}/decision")
    async def approval_decision(
        approval_id: str,
        request: Request,
        session_cookie: str = Cookie("", alias=_COOKIE_NAME),
        csrf_token: str = Header("", alias="X-CSRF-Token"),
    ) -> JSONResponse:
        try:
            body = await request.json()
            res = approval_service.decide_approval(
                approval_id=approval_id,
                decision=str(body.get("decision", "")),
                request_digest=str(body.get("request_digest", "")),
                session_cookie=session_cookie,
                csrf_token=csrf_token,
            )
            return JSONResponse(res, headers=_SECURITY_HEADERS)
        except AppError as exc:
            return JSONResponse(exc.to_payload("owner"), status_code=exc.http_status, headers=_SECURITY_HEADERS)

    return router
