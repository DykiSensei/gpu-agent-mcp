"""Deterministic mock Colab CLI provider calibrated from P0 VPS measurements."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Callable

from gpu_agent_mcp.clock import Clock, SystemClock
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.providers.colab.protocol import ExecResult, RemoteSessionInfo, UsageSnapshot

# P0 calibrated baseline rates (CU/hr)
DEFAULT_RATES_CU_H: dict[str, Decimal] = {
    "CPU": Decimal("0.08"),
    "T4": Decimal("1.32"),
    "L4": Decimal("4.80"),
    "G4": Decimal("6.00"),
    "A100": Decimal("11.77"),
    "H100": Decimal("18.00"),
    "V5E1": Decimal("5.00"),
    "V6E1": Decimal("8.00"),
}


@dataclass
class FakeColabProvider:
    clock: Clock = field(default_factory=SystemClock)
    cli_version: str = "0.8.1"
    balance_cu: Decimal = Decimal("400.00")
    fail_usage: bool = False
    fail_new: str | None = None
    fail_stop: bool = False
    fail_download: bool = False
    fail_exec_code: int | None = None
    drop_runtime_on_exec: bool = False
    skip_output_generation: bool = False
    stop_leaves_remote_alive: bool = False
    exec_hook: Callable[[str, Path, dict[str, bytes]], ExecResult] | None = None
    new_call_count: int = 0
    stop_call_count: int = 0
    _counter: int = 0
    _sessions: dict[str, RemoteSessionInfo] = field(default_factory=dict)
    _remote_fs: dict[str, dict[str, bytes]] = field(default_factory=dict)

    def add_external_session(self, name: str, endpoint: str, hardware: str = "T4") -> None:
        """Simulate a manual/external Colab notebook not owned by this service (A05)."""
        variant = "DEFAULT" if hardware.upper() == "CPU" else "GPU"
        self._sessions[name] = RemoteSessionInfo(
            name=name,
            endpoint=endpoint,
            hardware=hardware.upper(),
            shape="Standard",
            variant=variant,
            status="IDLE",
        )

    async def version(self) -> str:
        return self.cli_version

    async def usage(self) -> UsageSnapshot:
        if self.fail_usage:
            raise AppError(
                ErrorCode.USAGE_UNAVAILABLE,
                "Simulated colab usage outage",
                http_status=503,
                retryable=True,
            )
        rate = sum(
            (DEFAULT_RATES_CU_H.get(s.hardware.upper(), Decimal("1.00")) for s in self._sessions.values()),
            Decimal("0.00"),
        )
        return UsageSnapshot(
            balance_cu=self.balance_cu,
            account_rate_cu_h=rate,
            active_count=len(self._sessions),
            observed_at=self.clock.now_iso(),
        )

    async def sessions(self) -> list[RemoteSessionInfo]:
        return list(self._sessions.values())

    async def status(self, *, name: str, config_file: Path) -> RemoteSessionInfo:
        if name not in self._sessions:
            raise AppError(ErrorCode.NOT_FOUND, f"Session '{name}' not found", http_status=404)
        return self._sessions[name]

    async def new_session(
        self,
        *,
        name: str,
        accelerator: str,
        config_file: Path,
        high_mem: bool = False,
    ) -> RemoteSessionInfo:
        self.new_call_count += 1
        if self.fail_new == "UNKNOWN_CREATED":
            # Simulates `new` succeeding remotely while local CLI timed out / crashed!
            self._counter += 1
            acc = accelerator.upper()
            variant = "DEFAULT" if acc == "CPU" else ("TPU" if acc in ("V5E1", "V6E1") else "GPU")
            prefix = "m-s" if acc == "CPU" else f"gpu-{acc.lower()}-s"
            info = RemoteSessionInfo(
                name=name,
                endpoint=f"{prefix}-mock-{self._counter:06d}",
                hardware=acc,
                shape="HighRAM" if high_mem else "Standard",
                variant=variant,
                status="IDLE",
            )
            self._sessions[name] = info
            self._remote_fs[name] = {}
            raise AppError(
                ErrorCode.ALLOCATION_UNKNOWN,
                "Allocation timed out; remote state unknown",
                http_status=504,
            )
        if self.fail_new == "UNKNOWN":
            raise AppError(
                ErrorCode.ALLOCATION_UNKNOWN,
                "Simulated ambiguous allocation timeout",
                http_status=504,
            )
        if self.fail_new == "UNAVAILABLE":
            raise AppError(
                ErrorCode.RESOURCE_UNAVAILABLE,
                "Simulated accelerator unavailable",
                http_status=503,
                retryable=True,
            )
        self._counter += 1
        acc = accelerator.upper()
        variant = "DEFAULT" if acc == "CPU" else ("TPU" if acc in ("V5E1", "V6E1") else "GPU")
        prefix = "m-s" if acc == "CPU" else f"gpu-{acc.lower()}-s"
        endpoint = f"{prefix}-mock-{self._counter:06d}"
        info = RemoteSessionInfo(
            name=name,
            endpoint=endpoint,
            hardware=acc,
            shape="HighRAM" if high_mem else "Standard",
            variant=variant,
            status="IDLE",
        )
        self._sessions[name] = info
        self._remote_fs[name] = {}
        return info

    async def stop_session(self, *, name_or_endpoint: str, config_file: Path) -> None:
        self.stop_call_count += 1
        if self.fail_stop:
            raise AppError(
                ErrorCode.CLEANUP_FAILED,
                "Simulated colab stop failure",
                http_status=500,
            )
        for key, info in list(self._sessions.items()):
            if key == name_or_endpoint or info.endpoint == name_or_endpoint:
                if not self.stop_leaves_remote_alive:
                    del self._sessions[key]
                    self._remote_fs.pop(key, None)
                return
        raise AppError(
            ErrorCode.NOT_FOUND,
            f"Session '{name_or_endpoint}' not found",
            http_status=404,
        )

    async def upload_file(
        self,
        *,
        name: str,
        local_path: Path,
        remote_path: str,
        config_file: Path,
    ) -> None:
        if name not in self._sessions:
            raise AppError(ErrorCode.RUNTIME_LOST, f"Session '{name}' not found", http_status=503)
        self._remote_fs.setdefault(name, {})[remote_path] = local_path.read_bytes()

    async def download_file(
        self,
        *,
        name: str,
        remote_path: str,
        local_path: Path,
        config_file: Path,
    ) -> None:
        if self.fail_download:
            raise AppError(ErrorCode.TRANSFER_FAILED, "Simulated download failure", http_status=502)
        if name not in self._sessions:
            raise AppError(ErrorCode.RUNTIME_LOST, f"Session '{name}' not found", http_status=503)
        fs = self._remote_fs.get(name, {})
        if remote_path not in fs:
            raise AppError(ErrorCode.OUTPUT_MISSING, f"Remote file not found: {remote_path}", http_status=404)
        local_path.parent.mkdir(parents=True, exist_ok=True)
        local_path.write_bytes(fs[remote_path])

    async def install_packages(
        self,
        *,
        name: str,
        packages: list[str],
        config_file: Path,
    ) -> ExecResult:
        if name not in self._sessions:
            raise AppError(ErrorCode.RUNTIME_LOST, f"Session '{name}' not found", http_status=503)
        return ExecResult(exit_code=0, stdout=f"Installed {len(packages)} packages\n", stderr="")

    async def exec_file(
        self,
        *,
        name: str,
        script_path: Path,
        config_file: Path,
        silence_timeout_s: float = 0.0,
        wall_timeout_s: float | None = None,
    ) -> ExecResult:
        if name not in self._sessions:
            raise AppError(ErrorCode.RUNTIME_LOST, f"Session '{name}' not found", http_status=503)
        if self.drop_runtime_on_exec:
            del self._sessions[name]
            self._remote_fs.pop(name, None)
            raise AppError(ErrorCode.RUNTIME_LOST, "Simulated VM preemption during exec", http_status=503)
        fs = self._remote_fs.setdefault(name, {})
        if self.exec_hook is not None:
            return self.exec_hook(name, script_path, fs)
        if script_path.name == "_mkdir.py":
            return ExecResult(exit_code=0, stdout="GPU_AGENT_MKDIR_OK\n", stderr="")

        # Default deterministic simulation: read job launcher metadata if present and synthesize outputs
        rc = 0 if self.fail_exec_code is None else self.fail_exec_code
        manifest_entries: list[dict] = []
        for rpath, raw in list(fs.items()):
            if rpath.endswith("/_gpu_agent_spec.json"):
                spec = json.loads(raw.decode("utf-8"))
                job_dir = spec["job_dir"]
                if rc == 0 and not self.skip_output_generation:
                    for out_rel in spec.get("outputs", []):
                        out_bytes = f"mock-output:{spec['job_id']}:{out_rel}\n".encode("utf-8")
                        fs[f"{job_dir}/{out_rel}"] = out_bytes
                        manifest_entries.append(
                            {
                                "path": out_rel,
                                "size": len(out_bytes),
                                "sha256": hashlib.sha256(out_bytes).hexdigest(),
                            }
                        )
                fs[f"{job_dir}/_gpu_agent_manifest.json"] = json.dumps(
                    {"exit_code": rc, "outputs": manifest_entries}
                ).encode("utf-8")
                break
        return ExecResult(exit_code=rc, stdout="done\n" if rc == 0 else "error\n", stderr="")
