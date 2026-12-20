"""Request-scoped authentication context propagation."""

from __future__ import annotations

from contextvars import ContextVar

from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.security.authz import AuthContext

current_auth_var: ContextVar[AuthContext | None] = ContextVar("gpu_agent_current_auth", default=None)


def require_current_auth() -> AuthContext:
    auth = current_auth_var.get()
    if auth is None:
        raise AppError(ErrorCode.AUTH_REQUIRED, "Authentication required", http_status=401)
    return auth
