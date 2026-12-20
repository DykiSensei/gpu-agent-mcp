"""Colab provider protocol and CLI output parsers calibrated to google-colab-cli 0.8.1."""

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Protocol

from gpu_agent_mcp.errors import AppError, ErrorCode

_VERSION_RE = re.compile(r"^Version:\s*([0-9]+\.[0-9]+\.[0-9]+)\s*$", re.MULTILINE)
_SESSION_LINE_RE = re.compile(
    r"^\[(?P<name>[^\]]+)\]\s+(?P<endpoint>\S+)\s+\|\s+"
    r"Hardware:\s*(?P<hardware>[^|]+?)\s+\|\s+"
    r"Shape:\s*(?P<shape>[^|]+?)\s+\|\s+"
    r"Variant:\s*(?P<variant>[^|]+?)"
    r"(?:\s+\|\s+Status:\s*(?P<status>\S+))?\s*$"
)
_BALANCE_RE = re.compile(r"^Current balance:\s*([0-9]+(?:\.[0-9]+)?)\s+compute units\s*$", re.MULTILINE)
_RATE_RE = re.compile(r"^Usage rate:\s*([0-9]+(?:\.[0-9]+)?)/hr\s*$", re.MULTILINE)
_ACTIVE_RE = re.compile(r"^Active assignments:\s*([0-9]+)\s*$", re.MULTILINE)


@dataclass(frozen=True)
class UsageSnapshot:
    balance_cu: Decimal
    account_rate_cu_h: Decimal
    active_count: int
    observed_at: str


@dataclass(frozen=True)
class RemoteSessionInfo:
    name: str
    endpoint: str
    hardware: str
    shape: str
    variant: str
    status: str | None = None


@dataclass(frozen=True)
class ExecResult:
    exit_code: int
    stdout: str
    stderr: str


def parse_version_output(stdout: str) -> str:
    m = _VERSION_RE.search(stdout)
    if not m:
        raise AppError(
            ErrorCode.CLI_INCOMPATIBLE,
            "Unable to parse colab CLI version output",
            http_status=503,
        )
    return m.group(1)


def parse_usage_output(stdout: str, observed_at: str) -> UsageSnapshot:
    b = _BALANCE_RE.search(stdout)
    r = _RATE_RE.search(stdout)
    a = _ACTIVE_RE.search(stdout)
    if not (b and r and a):
        raise AppError(
            ErrorCode.USAGE_UNAVAILABLE,
            "Unable to parse colab usage output",
            http_status=503,
            retryable=True,
        )
    return UsageSnapshot(
        balance_cu=Decimal(b.group(1)),
        account_rate_cu_h=Decimal(r.group(1)),
        active_count=int(a.group(1)),
        observed_at=observed_at,
    )


def parse_sessions_output(stdout: str) -> list[RemoteSessionInfo]:
    if "No active sessions found on server." in stdout:
        return []
    sessions: list[RemoteSessionInfo] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m = _SESSION_LINE_RE.match(line)
        if not m:
            raise AppError(
                ErrorCode.CLI_INCOMPATIBLE,
                f"Unrecognized colab sessions line: {line[:80]}",
                http_status=503,
            )
        sessions.append(
            RemoteSessionInfo(
                name=m.group("name"),
                endpoint=m.group("endpoint"),
                hardware=m.group("hardware").strip(),
                shape=m.group("shape").strip(),
                variant=m.group("variant").strip(),
                status=m.group("status"),
            )
        )
    return sessions


class ColabProvider(Protocol):
    async def version(self) -> str: ...
    async def usage(self) -> UsageSnapshot: ...
    async def sessions(self) -> list[RemoteSessionInfo]: ...
    async def status(self, *, name: str, config_file: Path) -> RemoteSessionInfo: ...
    async def new_session(
        self,
        *,
        name: str,
        accelerator: str,
        config_file: Path,
        high_mem: bool = False,
    ) -> RemoteSessionInfo: ...
    async def stop_session(self, *, name_or_endpoint: str, config_file: Path) -> None: ...
    async def upload_file(
        self,
        *,
        name: str,
        local_path: Path,
        remote_path: str,
        config_file: Path,
    ) -> None: ...
    async def download_file(
        self,
        *,
        name: str,
        remote_path: str,
        local_path: Path,
        config_file: Path,
    ) -> None: ...
    async def install_packages(
        self,
        *,
        name: str,
        packages: list[str],
        config_file: Path,
    ) -> ExecResult: ...
    async def exec_file(
        self,
        *,
        name: str,
        script_path: Path,
        config_file: Path,
        silence_timeout_s: float = 0.0,
        wall_timeout_s: float | None = None,
    ) -> ExecResult: ...
