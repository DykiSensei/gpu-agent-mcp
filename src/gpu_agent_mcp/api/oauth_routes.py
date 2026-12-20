"""OAuth 2.1 Discovery, Dynamic Client Registration, Passkey Authorization, Token & Revocation routes."""

from __future__ import annotations

import html
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse

from gpu_agent_mcp.errors import AppError
from gpu_agent_mcp.security.oauth import OAuthService


async def _parse_form_or_json(request: Request) -> dict[str, Any]:
    ct = (request.headers.get("content-type") or "").lower()
    if "application/json" in ct:
        data = await request.json()
        return data if isinstance(data, dict) else {}
    form = await request.form()
    return {k: str(v) for k, v in form.items()}


def build_oauth_router(oauth_service: OAuthService) -> APIRouter:
    router = APIRouter()

    @router.get("/.well-known/oauth-protected-resource")
    @router.get("/.well-known/oauth-protected-resource/mcp")
    async def protected_resource_metadata() -> JSONResponse:
        return JSONResponse(
            oauth_service.protected_resource_metadata(),
            headers={"Cache-Control": "no-store"},
        )

    @router.get("/.well-known/oauth-authorization-server")
    async def authorization_server_metadata() -> JSONResponse:
        return JSONResponse(
            oauth_service.authorization_server_metadata(),
            headers={"Cache-Control": "no-store"},
        )

    @router.post("/oauth/register", status_code=201)
    async def register_client(request: Request) -> JSONResponse:
        try:
            body = await request.json()
            res = oauth_service.register_client(
                client_name=str(body.get("client_name", "")),
                redirect_uris=list(body.get("redirect_uris") or []),
                token_endpoint_auth_method=str(body.get("token_endpoint_auth_method", "none")),
                bound_principal_id=body.get("bound_principal_id"),
                allowed_scopes=body.get("allowed_scopes"),
                allowed_resources=body.get("allowed_resources"),
            )
            return JSONResponse(res, status_code=201, headers={"Cache-Control": "no-store"})
        except AppError as exc:
            return JSONResponse(
                {"error": "invalid_client_metadata", "error_description": exc.message},
                status_code=exc.http_status,
                headers={"Cache-Control": "no-store"},
            )

    @router.get("/oauth/authorize")
    async def authorize_start(
        request: Request,
        client_id: str,
        redirect_uri: str,
        response_type: str = "code",
        code_challenge: str = "",
        code_challenge_method: str = "",
        scope: str | None = None,
        resource: str | None = None,
        state: str | None = None,
    ):
        try:
            info = oauth_service.start_authorization(
                client_id=client_id,
                redirect_uri=redirect_uri,
                response_type=response_type,
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
                scope=scope,
                resource=resource,
                state=state,
            )
        except AppError as exc:
            return JSONResponse(
                {"error": "invalid_request", "error_description": exc.message},
                status_code=exc.http_status,
                headers={"Cache-Control": "no-store"},
            )

        accept = (request.headers.get("accept") or "").lower()
        if "application/json" in accept and "text/html" not in accept:
            return JSONResponse(info, headers={"Cache-Control": "no-store"})

        safe_name = html.escape(info["client_name"])
        safe_res = html.escape(info["resource"])
        safe_id = html.escape(info["auth_req_id"])
        safe_scopes = html.escape(", ".join(info["scopes"]))
        options_html = "".join(
            f"<option value='{html.escape(p['principal_id'])}'>{html.escape(p['name'])} ({html.escape(p['principal_id'])})</option>"
            for p in info["available_principals"]
        )
        page = (
            "<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>Authorize MCP Connector</title>"
            "<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:560px;margin:48px auto;padding:0 18px;color:#111;line-height:1.5}"
            ".card{border:1px solid #d4d4d8;border-radius:12px;padding:22px;background:#fff}h1{font-size:20px;margin:0 0 12px}"
            "p{margin:8px 0;color:#3f3f46;font-size:14px}label{display:block;font-size:13px;font-weight:600;margin:14px 0 6px}"
            "select{width:100%;padding:10px;border:1px solid #d4d4d8;border-radius:8px;font-size:14px}"
            "button{margin-top:14px;padding:10px 16px;border:0;border-radius:8px;background:#111827;color:#fff;font-size:14px;font-weight:600;cursor:pointer}"
            ".msg{margin-top:14px;padding:10px 12px;border-radius:8px;font-size:13px;display:none}"
            ".msg.ok{display:block;background:#ecfdf5;color:#065f46}.msg.err{display:block;background:#fef2f2;color:#991b1b}</style>"
            "</head><body><div class='card'><h1>Authorize MCP Connector</h1>"
            f"<p>Client: <strong>{safe_name}</strong></p>"
            f"<p>Resource: <code>{safe_res}</code></p>"
            f"<p>Scopes: <code>{safe_scopes}</code></p>"
            "<p>仅用于绑定 MCP 连接器身份，不会自动批准高成本 GPU 申请。</p>"
            f"<input type='hidden' id='auth_req_id' value='{safe_id}'/>"
            "<label for='oauth-principal'>绑定到目标 Bot 身份</label>"
            f"<select id='oauth-principal'>{options_html}</select>"
            "<button id='btn-oauth-confirm' type='button'>使用 Passkey 确认授权</button>"
            "<button id='btn-oauth-compat' type='button' style='background:#4b5563;margin-left:8px'>兼容模式</button>"
            "<button id='btn-copy-url' type='button' style='background:#6b7280;margin-left:8px'>复制链接</button>"
            "<div id='status-msg' class='msg'></div>"
            "</div><script src='/owner/webauthn.js'></script></body></html>"
        )
        return HTMLResponse(
            page,
            headers={
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "X-Frame-Options": "DENY",
                "Permissions-Policy": "publickey-credentials-get=(self), publickey-credentials-create=(self)",
                "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
            },
        )

    @router.post("/oauth/authorize/options")
    async def authorize_passkey_options(request: Request) -> JSONResponse:
        try:
            body = await request.json()
            opts = oauth_service.create_passkey_options(auth_req_id=str(body.get("auth_req_id", "")))
            return JSONResponse(opts, headers={"Cache-Control": "no-store"})
        except AppError as exc:
            return JSONResponse(
                exc.to_payload("oauth-opt"),
                status_code=exc.http_status,
                headers={"Cache-Control": "no-store"},
            )

    @router.post("/oauth/authorize/confirm")
    async def authorize_passkey_confirm(request: Request) -> JSONResponse:
        try:
            body = await request.json()
            res = oauth_service.confirm_authorization_with_passkey(
                auth_req_id=str(body.get("auth_req_id", "")),
                principal_id=str(body.get("principal_id", "")),
                credential_id=str(body.get("credential_id", "")),
                client_data_json_b64=str(body.get("client_data_json", "")),
                authenticator_data_b64=str(body.get("authenticator_data", "")),
                signature_b64=str(body.get("signature", "")),
            )
            return JSONResponse(res, headers={"Cache-Control": "no-store"})
        except AppError as exc:
            return JSONResponse(
                exc.to_payload("oauth-confirm"),
                status_code=exc.http_status,
                headers={"Cache-Control": "no-store"},
            )

    @router.post("/oauth/token")
    async def token_endpoint(request: Request) -> JSONResponse:
        body = await _parse_form_or_json(request)
        grant_type = str(body.get("grant_type", ""))
        client_id = str(body.get("client_id", ""))
        client_secret = body.get("client_secret")
        try:
            if grant_type == "authorization_code":
                res = oauth_service.exchange_authorization_code(
                    client_id=client_id,
                    code=str(body.get("code", "")),
                    redirect_uri=str(body.get("redirect_uri", "")),
                    code_verifier=str(body.get("code_verifier", "")),
                    resource=body.get("resource"),
                    client_secret=client_secret,
                )
            elif grant_type == "refresh_token":
                res = oauth_service.refresh_access_token(
                    client_id=client_id,
                    refresh_token=str(body.get("refresh_token", "")),
                    resource=body.get("resource"),
                    scope=body.get("scope"),
                    client_secret=client_secret,
                )
            else:
                return JSONResponse(
                    {"error": "unsupported_grant_type", "error_description": "Unsupported grant_type"},
                    status_code=400,
                    headers={"Cache-Control": "no-store"},
                )
            return JSONResponse(res, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})
        except AppError as exc:
            err_code = "invalid_client" if exc.http_status == 401 else "invalid_grant"
            return JSONResponse(
                {"error": err_code, "error_description": exc.message},
                status_code=exc.http_status,
                headers={"Cache-Control": "no-store"},
            )

    @router.post("/oauth/revoke")
    async def revoke_endpoint(request: Request) -> JSONResponse:
        body = await _parse_form_or_json(request)
        raw_token = str(body.get("token", "")).strip()
        if raw_token:
            oauth_service.revoke_token(raw_token=raw_token)
        return JSONResponse({"revoked": True}, headers={"Cache-Control": "no-store"})

    return router
