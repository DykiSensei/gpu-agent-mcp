"""P2.2 tests: SubprocessColabProvider allowlist, ANSI stripping, redaction, timeout, and fail-closed checks."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from gpu_agent_mcp.clock import FakeClock
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.providers.colab.cli import SubprocessColabProvider, strip_ansi


class _DummyProc:
    def __init__(self, rc: int, stdout: bytes, stderr: bytes = b"", hang: bool = False) -> None:
        self.returncode = rc
        self._stdout = stdout
        self._stderr = stderr
        self._hang = hang
        self.killed = False

    async def communicate(self):
        if self._hang:
            await asyncio.sleep(5)
        return self._stdout, self._stderr

    def kill(self) -> None:
        self.killed = True

    async def wait(self) -> int:
        return -9


def test_strip_ansi() -> None:
    assert strip_ansi("\x1b[32mVersion: 0.8.1\x1b[0m") == "Version: 0.8.1"


async def test_cli_adapter_allowlist_forbids_stop_all_and_dir_config(tmp_path: Path) -> None:
    prov = SubprocessColabProvider(worker_home=tmp_path / "worker", clock=FakeClock())

    with pytest.raises(AppError) as exc1:
        await prov._run("ssh", [])
    assert exc1.value.code == ErrorCode.FORBIDDEN

    with pytest.raises(AppError) as exc2:
        await prov._run("stop", ["--all"])
    assert exc2.value.code == ErrorCode.FORBIDDEN

    d = tmp_path / "a_dir"
    d.mkdir()
    with pytest.raises(AppError) as exc3:
        await prov._run("sessions", [], config_file=d)
    assert exc3.value.code == ErrorCode.INVALID_INPUT


async def test_cli_adapter_version_redaction_and_error_mapping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    prov = SubprocessColabProvider(worker_home=tmp_path / "worker", clock=FakeClock())
    captured_argv: list[tuple[str, ...]] = []

    async def fake_exec(*argv, **kwargs):
        captured_argv.append(argv)
        if "version" in argv:
            return _DummyProc(0, b"\x1b[1mVersion: 0.8.1\x1b[0m\n")
        if "usage" in argv:
            return _DummyProc(1, b"", b"oauth2: invalid_grant ya29.SECRET12345678901234567890")
        return _DummyProc(0, b"")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    assert await prov.version() == "0.8.1"

    with pytest.raises(AppError) as exc:
        await prov.usage()
    assert exc.value.code == ErrorCode.GOOGLE_AUTH_REQUIRED
    assert "ya29.SECRET" not in exc.value.message


async def test_cli_adapter_new_timeout_returns_allocation_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    prov = SubprocessColabProvider(
        worker_home=tmp_path / "worker", clock=FakeClock(), default_cmd_timeout_s=0.05
    )

    async def fake_exec(*argv, **kwargs):
        return _DummyProc(0, b"", hang=True)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    with pytest.raises(AppError) as exc:
        await prov._run("new", ["-s", "s1"], timeout_s=0.05, timeout_error_code=ErrorCode.ALLOCATION_UNKNOWN)
    assert exc.value.code == ErrorCode.ALLOCATION_UNKNOWN
