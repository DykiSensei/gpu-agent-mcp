"""Real google-colab-cli 0.8.x subprocess adapter with strict allowlist, ANSI stripping, and redaction."""

from __future__ import annotations

import asyncio
import json
import os
import re
from pathlib import Path

from gpu_agent_mcp.clock import Clock, SystemClock
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.providers.colab.protocol import (
    ExecResult,
    RemoteSessionInfo,
    UsageSnapshot,
    parse_sessions_output,
    parse_usage_output,
    parse_version_output,
)
from gpu_agent_mcp.security.audit import redact_text

_ALLOWED_SUBCOMMANDS = frozenset(
    {"version", "usage", "sessions", "status", "new", "stop", "exec", "install", "upload", "download"}
)
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_SUPPORTED_MAJOR_MINOR = ("0", "8")


def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _sanitize_output(text: str) -> str:
    return redact_text(strip_ansi(text))


class SubprocessColabProvider:
    """Executes the official `colab` CLI without shell expansion using fixed argument arrays."""

    def __init__(
        self,
        *,
        colab_bin: str = "colab",
        worker_home: Path,
        clock: Clock | None = None,
        extra_path: str = "/root/.local/bin:/usr/local/bin:/usr/bin:/bin",
        default_cmd_timeout_s: float = 120.0,
    ) -> None:
        self.colab_bin = colab_bin
        self.worker_home = Path(worker_home)
        self.clock: Clock = clock or SystemClock()
        self.extra_path = extra_path
        self.default_cmd_timeout_s = default_cmd_timeout_s

    def _build_env(self) -> dict[str, str]:
        return {
            "HOME": str(self.worker_home),
            "PATH": self.extra_path,
            "NO_COLOR": "1",
            "TERM": "dumb",
            "PYTHONUNBUFFERED": "1",
        }

    async def _run(
        self,
        subcommand: str,
        args: list[str],
        *,
        config_file: Path | None = None,
        timeout_s: float | None = None,
        timeout_error_code: str = ErrorCode.EXECUTION_TIMEOUT,
    ) -> ExecResult:
        if subcommand not in _ALLOWED_SUBCOMMANDS:
            raise AppError(
                ErrorCode.FORBIDDEN,
                f"Subcommand '{subcommand}' is not in the allowed Colab CLI whitelist",
                http_status=403,
            )
        if subcommand == "stop" and "--all" in args:
            raise AppError(ErrorCode.FORBIDDEN, "'colab stop --all' is strictly forbidden", http_status=403)

        argv: list[str] = [self.colab_bin]
        if config_file is not None:
            if config_file.exists() and config_file.is_dir():
                raise AppError(
                    ErrorCode.INVALID_INPUT,
                    "colab --config must be a state file path, not a directory",
                    http_status=400,
                )
            config_file.parent.mkdir(parents=True, exist_ok=True)
            argv.extend(["--config", str(config_file)])
        argv.append(subcommand)
        argv.extend(args)

        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=self._build_env(),
        )
        eff_timeout = self.default_cmd_timeout_s if timeout_s is None else timeout_s
        try:
            out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=eff_timeout)
        except asyncio.TimeoutError as exc:
            proc.kill()
            await proc.wait()
            raise AppError(
                timeout_error_code,
                f"Colab CLI '{subcommand}' timed out after {eff_timeout}s",
                http_status=504,
            ) from exc
        except asyncio.CancelledError:
            proc.kill()
            await proc.wait()
            raise

        stdout = _sanitize_output(out_b.decode("utf-8", errors="replace"))
        stderr = _sanitize_output(err_b.decode("utf-8", errors="replace"))
        combined_lower = (stdout + "\n" + stderr).lower()
        if proc.returncode != 0 and any(
            k in combined_lower for k in ("invalid_grant", "could not read the oauth token", "reauthenticate")
        ):
            raise AppError(
                ErrorCode.GOOGLE_AUTH_REQUIRED,
                "Google Colab authentication expired or unavailable on VPS",
                http_status=503,
            )
        return ExecResult(exit_code=int(proc.returncode or 0), stdout=stdout, stderr=stderr)

    async def version(self) -> str:
        res = await self._run("version", [], timeout_s=30.0)
        if res.exit_code != 0:
            raise AppError(ErrorCode.CLI_INCOMPATIBLE, f"colab version failed: {res.stderr[:200]}", http_status=503)
        ver = parse_version_output(res.stdout)
        parts = ver.split(".")
        if tuple(parts[:2]) != _SUPPORTED_MAJOR_MINOR:
            raise AppError(
                ErrorCode.CLI_INCOMPATIBLE,
                f"Unsupported google-colab-cli version {ver}; expected 0.8.x",
                http_status=503,
            )
        return ver

    async def usage(self) -> UsageSnapshot:
        res = await self._run("usage", [], timeout_s=30.0)
        if res.exit_code != 0:
            raise AppError(
                ErrorCode.USAGE_UNAVAILABLE,
                f"colab usage failed (rc={res.exit_code})",
                http_status=503,
                retryable=True,
            )
        return parse_usage_output(res.stdout, self.clock.now_iso())

    async def sessions(self) -> list[RemoteSessionInfo]:
        res = await self._run("sessions", [], timeout_s=30.0)
        if res.exit_code != 0:
            raise AppError(
                ErrorCode.RESOURCE_UNAVAILABLE,
                f"colab sessions failed (rc={res.exit_code})",
                http_status=503,
                retryable=True,
            )
        return parse_sessions_output(res.stdout)

    async def status(self, *, name: str, config_file: Path) -> RemoteSessionInfo:
        res = await self._run("status", ["-s", name], config_file=config_file, timeout_s=30.0)
        if res.exit_code != 0:
            raise AppError(ErrorCode.NOT_FOUND, f"Session '{name}' not found", http_status=404)
        parsed = parse_sessions_output(res.stdout)
        if not parsed:
            raise AppError(ErrorCode.CLI_INCOMPATIBLE, "Empty colab status output", http_status=503)
        return parsed[0]

    async def new_session(
        self,
        *,
        name: str,
        accelerator: str,
        config_file: Path,
        high_mem: bool = False,
    ) -> RemoteSessionInfo:
        acc = accelerator.upper()
        args = ["-s", name]
        if acc in ("T4", "L4", "G4", "A100", "H100"):
            args.extend(["--gpu", acc])
        elif acc in ("V5E1", "V6E1"):
            args.extend(["--tpu", acc])
        elif acc != "CPU":
            raise AppError(ErrorCode.INVALID_INPUT, f"Unsupported accelerator: {accelerator}", http_status=400)
        if high_mem:
            args.append("--high-mem")

        res = await self._run(
            "new",
            args,
            config_file=config_file,
            timeout_s=150.0,
            timeout_error_code=ErrorCode.ALLOCATION_UNKNOWN,
        )
        if res.exit_code != 0:
            raise AppError(
                ErrorCode.RESOURCE_UNAVAILABLE,
                f"colab new failed (rc={res.exit_code}): {(res.stdout + res.stderr)[:200]}",
                http_status=503,
                retryable=True,
            )
        # Verify endpoint from isolated state file or status command (fail closed if missing!)
        endpoint = ""
        if config_file.is_file():
            try:
                state_obj = json.loads(config_file.read_text(encoding="utf-8"))
                entry = state_obj.get(name) or {}
                endpoint = str(entry.get("endpoint") or "")
            except Exception:
                endpoint = ""
        info = await self.status(name=name, config_file=config_file)
        if not info.endpoint or (endpoint and info.endpoint != endpoint):
            raise AppError(
                ErrorCode.ALLOCATION_UNKNOWN,
                "Unable to verify created session endpoint from CLI state",
                http_status=503,
            )
        return info

    async def stop_session(self, *, name_or_endpoint: str, config_file: Path) -> None:
        if not name_or_endpoint or name_or_endpoint.startswith("-"):
            raise AppError(ErrorCode.INVALID_INPUT, "Invalid session identifier", http_status=400)
        res = await self._run("stop", ["-s", name_or_endpoint], config_file=config_file, timeout_s=60.0)
        if res.exit_code != 0 and "not found" not in (res.stdout + res.stderr).lower():
            raise AppError(
                ErrorCode.CLEANUP_FAILED,
                f"colab stop failed (rc={res.exit_code}): {(res.stdout + res.stderr)[:200]}",
                http_status=500,
            )

    async def upload_file(
        self,
        *,
        name: str,
        local_path: Path,
        remote_path: str,
        config_file: Path,
    ) -> None:
        res = await self._run(
            "upload",
            ["-s", name, str(local_path), remote_path],
            config_file=config_file,
            timeout_s=90.0,
            timeout_error_code=ErrorCode.TRANSFER_FAILED,
        )
        if res.exit_code != 0:
            raise AppError(
                ErrorCode.TRANSFER_FAILED,
                f"colab upload failed (rc={res.exit_code}): {(res.stdout + res.stderr)[:200]}",
                http_status=502,
            )

    async def download_file(
        self,
        *,
        name: str,
        remote_path: str,
        local_path: Path,
        config_file: Path,
    ) -> None:
        local_path.parent.mkdir(parents=True, exist_ok=True)
        res = await self._run(
            "download",
            ["-s", name, remote_path, str(local_path)],
            config_file=config_file,
            timeout_s=90.0,
            timeout_error_code=ErrorCode.TRANSFER_FAILED,
        )
        if res.exit_code != 0:
            combined = (res.stdout + res.stderr).lower()
            code = ErrorCode.OUTPUT_MISSING if "not found" in combined else ErrorCode.TRANSFER_FAILED
            raise AppError(
                code,
                f"colab download failed (rc={res.exit_code}): {(res.stdout + res.stderr)[:200]}",
                http_status=404 if code == ErrorCode.OUTPUT_MISSING else 502,
            )
        if not local_path.is_file() or os.path.getsize(local_path) < 0:
            raise AppError(ErrorCode.OUTPUT_MISSING, f"Downloaded file missing at {local_path}", http_status=500)

    async def install_packages(
        self,
        *,
        name: str,
        packages: list[str],
        config_file: Path,
    ) -> ExecResult:
        if not packages:
            return ExecResult(exit_code=0, stdout="", stderr="")
        res = await self._run(
            "install",
            ["-s", name, *packages],
            config_file=config_file,
            timeout_s=300.0,
        )
        return res

    async def exec_file(
        self,
        *,
        name: str,
        script_path: Path,
        config_file: Path,
        silence_timeout_s: float = 0.0,
        wall_timeout_s: float | None = None,
    ) -> ExecResult:
        res = await self._run(
            "exec",
            ["-s", name, "--timeout", str(silence_timeout_s), "-f", str(script_path)],
            config_file=config_file,
            timeout_s=wall_timeout_s or 43200.0,
            timeout_error_code=ErrorCode.EXECUTION_TIMEOUT,
        )
        return res
