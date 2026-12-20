"""Stable domain error codes and structured MCP/HTTP error helpers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


class ErrorCode:
    INVALID_INPUT = "INVALID_INPUT"
    IDEMPOTENCY_CONFLICT = "IDEMPOTENCY_CONFLICT"
    AUTH_REQUIRED = "AUTH_REQUIRED"
    AUTH_AMBIGUOUS = "AUTH_AMBIGUOUS"
    FORBIDDEN = "FORBIDDEN"
    NOT_FOUND = "NOT_FOUND"
    GOOGLE_AUTH_REQUIRED = "GOOGLE_AUTH_REQUIRED"
    POLICY_DENIED = "POLICY_DENIED"
    BUDGET_LOW = "BUDGET_LOW"
    USAGE_UNAVAILABLE = "USAGE_UNAVAILABLE"
    QUEUE_FULL = "QUEUE_FULL"
    RATE_LIMITED = "RATE_LIMITED"
    RESOURCE_UNAVAILABLE = "RESOURCE_UNAVAILABLE"
    ALLOCATION_UNKNOWN = "ALLOCATION_UNKNOWN"
    RUNTIME_LOST = "RUNTIME_LOST"
    CLEANUP_FAILED = "CLEANUP_FAILED"
    OUTPUT_MISSING = "OUTPUT_MISSING"
    TRANSFER_FAILED = "TRANSFER_FAILED"
    STORAGE_FULL = "STORAGE_FULL"
    CLI_INCOMPATIBLE = "CLI_INCOMPATIBLE"
    EXECUTION_TIMEOUT = "EXECUTION_TIMEOUT"
    CONFLICT = "CONFLICT"


@dataclass
class AppError(Exception):
    code: str
    message: str
    http_status: int = 400
    retryable: bool = False
    job_id: str | None = None
    trace_id: str | None = None
    details: dict[str, Any] | None = None

    def to_payload(self, trace_id: str | None = None) -> dict[str, Any]:
        err: dict[str, Any] = {
            "code": self.code,
            "message": self.message,
            "retryable": self.retryable,
            "trace_id": trace_id or self.trace_id or "",
        }
        if self.job_id is not None:
            err["job_id"] = self.job_id
        if self.details:
            err["details"] = self.details
        return {"ok": False, "error": err}
