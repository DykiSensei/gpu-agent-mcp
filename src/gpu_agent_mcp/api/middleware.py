"""ASGI security middleware: Host/Origin checks, strict single-credential auth, rate limiting."""

from __future__ import annotations

import json
import secrets
from typing import Any

from starlette.types import ASGIApp, Receive, Scope, Send

from gpu_agent_mcp.api.context import current_auth_var
from gpu_agent_mcp.config import SecurityConfig
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.security.audit import AuditLogger
from gpu_agent_mcp.security.authz import IdentityService
from gpu_agent_mcp.security.oauth import OAuthService
from gpu_agent_mcp.security.ratelimit import RateLimiter

PUBLIC_PATHS = frozenset(
    {
        "/health",
        "/skill.md",
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-authorization-server",
    }
)
SELF_AUTHENTICATED_PREFIXES = ("/d/", "/u/", "/internal/drive-token", "/approve/", "/owner/", "/oauth/")


def _extract_raw_headers(scope: Scope) -> dict[str, list[str]]:
    headers: dict[str, list[str]] = {}
    for raw_name, raw_val in scope.get("headers", []):
        name = raw_name.decode("latin-1").lower()
        val = raw_val.decode("latin-1")
        headers.setdefault(name, []).append(val)
    return headers


def _extract_client_ip(scope: Scope, headers: dict[str, list[str]], trust_proxy: bool) -> str:
    if trust_proxy:
        xff = headers.get("x-forwarded-for")
        if xff:
            first = xff[0].split(",")[0].strip()
            if first:
                return first
        xri = headers.get("x-real-ip")
        if xri and xri[0].strip():
            return xri[0].strip()
    client = scope.get("client")
    return client[0] if client else "127.0.0.1"


def _route_group(path: str) -> str:
    if path.startswith("/mcp"):
        return "mcp"
    if path.startswith("/api/v1/files"):
        return "files"
    if path.startswith("/api/v1"):
        return "api"
    return "other"


async def _send_json_error(
    send: Send,
    status: int,
    payload: dict[str, Any],
    *,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    resp_headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"cache-control", b"no-store"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    if extra_headers:
        resp_headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status, "headers": resp_headers})
    await send({"type": "http.response.body", "body": body})


class SecurityAuthMiddleware:
    """Pure ASGI middleware enforcing Host/Origin, single-header auth, and rate limits."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        security_config: SecurityConfig,
        identity: IdentityService,
        rate_limiter: RateLimiter,
        audit: AuditLogger,
        oauth_service: OAuthService | None = None,
    ) -> None:
        self.app = app
        self.security = security_config
        self.identity = identity
        self.rate_limiter = rate_limiter
        self.audit = audit
        self.oauth_service = oauth_service
        self._allowed_hosts = {h.lower() for h in security_config.allowed_hosts}
        self._allowed_origins = {o.rstrip("/").lower() for o in security_config.allowed_origins}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        trace_id = f"tr_{secrets.token_hex(6)}"
        path: str = scope.get("path", "")
        headers = _extract_raw_headers(scope)
        client_ip = _extract_client_ip(scope, headers, self.security.trust_proxy_headers)

        # 1. Host header validation
        host_vals = headers.get("host", [])
        if len(host_vals) != 1:
            err = AppError(ErrorCode.FORBIDDEN, "Missing or ambiguous Host header", http_status=403)
            await _send_json_error(send, 403, err.to_payload(trace_id))
            return
        hostname = host_vals[0].split(":", 1)[0].strip().lower()
        if hostname not in self._allowed_hosts:
            err = AppError(ErrorCode.FORBIDDEN, "Host not allowed", http_status=403)
            await _send_json_error(send, 403, err.to_payload(trace_id))
            return

        # 2. Origin header validation (absent Origin is permitted for server-side clients)
        origin_vals = headers.get("origin", [])
        if len(origin_vals) > 1:
            err = AppError(ErrorCode.FORBIDDEN, "Ambiguous Origin header", http_status=403)
            await _send_json_error(send, 403, err.to_payload(trace_id))
            return
        if len(origin_vals) == 1:
            norm_origin = origin_vals[0].rstrip("/").lower()
            if norm_origin not in self._allowed_origins:
                err = AppError(ErrorCode.FORBIDDEN, "Origin not allowed", http_status=403)
                await _send_json_error(send, 403, err.to_payload(trace_id))
                return

        # 3. Anonymous public endpoints (/health) & self-authenticated ticket/bootstrap routes
        if path in PUBLIC_PATHS:
            await self.app(scope, receive, send)
            return
        if any(path.startswith(p) for p in SELF_AUTHENTICATED_PREFIXES):
            allowed, retry_after = self.rate_limiter.check(f"ip:{client_ip}:self_auth")
            if not allowed:
                err = AppError(ErrorCode.RATE_LIMITED, "Too many requests", http_status=429, retryable=True)
                await _send_json_error(
                    send,
                    429,
                    err.to_payload(trace_id),
                    extra_headers=[(b"retry-after", str(retry_after).encode("ascii"))],
                )
                return
            await self.app(scope, receive, send)
            return

        # 4. Strict single-credential check (A01)
        api_key_vals = headers.get("x-api-key", [])
        authz_vals = headers.get("authorization", [])

        if len(api_key_vals) > 1 or len(authz_vals) > 1 or (api_key_vals and authz_vals):
            self.audit.record(
                trace_id=trace_id,
                action="auth.reject",
                resource_type="http",
                outcome="ambiguous_headers",
                detail={"path": path, "client_ip": client_ip},
            )
            err = AppError(
                ErrorCode.AUTH_AMBIGUOUS,
                "Provide exactly one X-API-Key or one Authorization header",
                http_status=400,
            )
            await _send_json_error(send, 400, err.to_payload(trace_id))
            return

        www_auth_headers: list[tuple[bytes, bytes]] | None = (
            [(b"www-authenticate", self.oauth_service.www_authenticate_header().encode("ascii"))]
            if self.oauth_service is not None
            else None
        )

        if not api_key_vals and not authz_vals:
            err = AppError(ErrorCode.AUTH_REQUIRED, "Authentication required", http_status=401)
            await _send_json_error(send, 401, err.to_payload(trace_id), extra_headers=www_auth_headers)
            return

        if authz_vals:
            val = authz_vals[0].strip()
            parts = val.split()
            if len(parts) != 2 or parts[0].lower() != "bearer":
                err = AppError(
                    ErrorCode.AUTH_AMBIGUOUS,
                    "Malformed Authorization header",
                    http_status=400,
                )
                await _send_json_error(send, 400, err.to_payload(trace_id))
                return
            if self.oauth_service is None:
                err = AppError(
                    ErrorCode.AUTH_REQUIRED,
                    "Bearer OAuth tokens are not enabled",
                    http_status=401,
                )
                await _send_json_error(send, 401, err.to_payload(trace_id))
                return
            required_resource = (
                self.oauth_service.mcp_resource
                if path.startswith("/mcp")
                else self.oauth_service.files_resource
            )
            try:
                auth_ctx = self.oauth_service.authenticate_bearer_token(
                    parts[1],
                    required_resource=required_resource,
                    client_ip=client_ip,
                    trace_id=trace_id,
                )
            except AppError as exc:
                hdrs = (
                    [(b"www-authenticate", self.oauth_service.www_authenticate_header(error="invalid_token").encode("ascii"))]
                    if exc.http_status == 401
                    else None
                )
                await _send_json_error(send, exc.http_status, exc.to_payload(trace_id), extra_headers=hdrs)
                return
        else:
            raw_key = api_key_vals[0].strip()
            if not raw_key or "," in raw_key or " " in raw_key:
                err = AppError(
                    ErrorCode.AUTH_AMBIGUOUS,
                    "Malformed X-API-Key header",
                    http_status=400,
                )
                await _send_json_error(send, 400, err.to_payload(trace_id))
                return

            try:
                auth_ctx = self.identity.authenticate_api_key(
                    raw_key, client_ip=client_ip, trace_id=trace_id
                )
            except AppError as exc:
                hdrs = www_auth_headers if exc.http_status == 401 else None
                await _send_json_error(send, exc.http_status, exc.to_payload(trace_id), extra_headers=hdrs)
                return

        # 5. Per-identity and per-IP rate limiting
        grp = _route_group(path)
        for bucket in (f"ip:{client_ip}:{grp}", f"principal:{auth_ctx.principal_id}:{grp}"):
            allowed, retry_after = self.rate_limiter.check(bucket)
            if not allowed:
                self.audit.record(
                    trace_id=trace_id,
                    principal_id=auth_ctx.principal_id,
                    key_id=auth_ctx.key_id,
                    action="rate_limit",
                    resource_type="http",
                    outcome="denied_429",
                    detail={"route_group": grp, "client_ip": client_ip},
                )
                err = AppError(
                    ErrorCode.RATE_LIMITED,
                    "Too many requests",
                    http_status=429,
                    retryable=True,
                )
                await _send_json_error(
                    send,
                    429,
                    err.to_payload(trace_id),
                    extra_headers=[(b"retry-after", str(retry_after).encode("ascii"))],
                )
                return

        token = current_auth_var.set(auth_ctx)
        try:
            await self.app(scope, receive, send)
        finally:
            current_auth_var.reset(token)
