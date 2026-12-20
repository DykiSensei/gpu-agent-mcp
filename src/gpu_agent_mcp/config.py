"""Strict configuration loader and startup validator."""

from __future__ import annotations

import math
import os
import tomllib
from decimal import Decimal
from pathlib import Path
from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SUPPORTED_ACCELERATORS = frozenset({"CPU", "T4", "L4", "G4", "A100", "H100", "V5E1", "V6E1"})


class ConfigError(ValueError):
    """Raised when configuration is invalid or unsafe for startup."""


class BudgetConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    daily_cu_limit: float = 6.0
    timezone: str = "UTC"
    reserve_cu: float = 10.0
    sample_interval_s: int = 60
    rolling_slice_s: int = 1800

    @field_validator("daily_cu_limit", "reserve_cu")
    @classmethod
    def _validate_non_negative_finite(cls, v: float) -> float:
        if not math.isfinite(v) or v < 0:
            raise ValueError("CU threshold must be finite and non-negative")
        return v

    @field_validator("timezone")
    @classmethod
    def _validate_tz(cls, v: str) -> str:
        try:
            ZoneInfo(v)
        except ZoneInfoNotFoundError as exc:
            raise ValueError(f"Unknown IANA timezone: {v}") from exc
        return v

    @field_validator("sample_interval_s")
    @classmethod
    def _validate_interval(cls, v: int) -> int:
        if v < 5 or v > 3600:
            raise ValueError("sample_interval_s must be between 5 and 3600")
        return v

    @field_validator("rolling_slice_s")
    @classmethod
    def _validate_rolling_slice(cls, v: int) -> int:
        if v < 60 or v > 7200:
            raise ValueError("rolling_slice_s must be between 60 and 7200")
        return v

    @property
    def daily_cu_limit_decimal(self) -> Decimal:
        return Decimal(str(self.daily_cu_limit))

    @property
    def reserve_cu_decimal(self) -> Decimal:
        return Decimal(str(self.reserve_cu))


class AllocationConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # 0 = unlimited locally (delegate concurrency cap to Google Colab); >= 1 enforces a hard local cap.
    max_gpu_sessions: int = 0
    max_cpu_sessions: int = 0
    max_in_flight_jobs: int = 16
    auto_approve: list[str] = Field(default_factory=lambda: ["T4", "L4"])
    max_task_minutes: int = 720
    max_session_minutes: int = 120

    @field_validator("max_gpu_sessions", "max_cpu_sessions")
    @classmethod
    def _validate_max_sessions(cls, v: int) -> int:
        if v < 0 or v > 64:
            raise ValueError("max_gpu_sessions / max_cpu_sessions must be between 0 (unlimited) and 64")
        return v

    @field_validator("max_in_flight_jobs")
    @classmethod
    def _validate_max_in_flight(cls, v: int) -> int:
        if v < 1 or v > 64:
            raise ValueError("max_in_flight_jobs must be between 1 and 64")
        return v

    @field_validator("auto_approve")
    @classmethod
    def _validate_auto_approve(cls, v: list[str]) -> list[str]:
        unknown = [acc for acc in v if acc not in SUPPORTED_ACCELERATORS]
        if unknown:
            raise ValueError(f"Unknown accelerators in auto_approve: {unknown}")
        return v

    @field_validator("max_task_minutes")
    @classmethod
    def _validate_max_minutes(cls, v: int) -> int:
        if v < 1 or v > 720:
            raise ValueError("max_task_minutes must be between 1 and 720 (12 hours)")
        return v

    @field_validator("max_session_minutes")
    @classmethod
    def _validate_max_session_minutes(cls, v: int) -> int:
        if v < 1 or v > 240:
            raise ValueError("max_session_minutes must be between 1 and 240 (4 hours)")
        return v


class IdleMinutesConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    CPU: int = 15
    T4: int = 5
    L4: int = 3
    G4: int = 2
    A100: int = 1
    H100: int = 1
    TPU: int = 3

    @model_validator(mode="after")
    def _validate_positive(self) -> "IdleMinutesConfig":
        for field_name in ("CPU", "T4", "L4", "G4", "A100", "H100", "TPU"):
            val = getattr(self, field_name)
            if val < 1 or val > 120:
                raise ValueError(f"idle_minutes.{field_name} must be between 1 and 120")
        return self

    def seconds_for(self, accelerator: str) -> int:
        acc = accelerator.upper()
        if acc in ("V5E1", "V6E1", "TPU"):
            return self.TPU * 60
        if hasattr(self, acc):
            return int(getattr(self, acc)) * 60
        raise ValueError(f"Unsupported accelerator for idle timeout: {accelerator}")


class CollectionConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    grace_s: int = 180
    max_s: int = 600

    @model_validator(mode="after")
    def _validate_bounds(self) -> "CollectionConfig":
        if self.grace_s < 10 or self.max_s < 30:
            raise ValueError("collection grace_s >= 10 and max_s >= 30 required")
        if self.grace_s > self.max_s:
            raise ValueError("collection.grace_s cannot exceed collection.max_s")
        return self


class WatchdogConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    interval_s: int = 30
    worker_stale_s: int = 90
    release_check_delay_s: int = 5
    release_retry_delays_s: list[int] = Field(default_factory=lambda: [5, 15, 30, 60])

    @model_validator(mode="after")
    def _validate_watchdog(self) -> "WatchdogConfig":
        if self.interval_s < 5:
            raise ValueError("watchdog.interval_s must be >= 5")
        if self.worker_stale_s <= self.interval_s:
            raise ValueError("watchdog.worker_stale_s must exceed interval_s")
        if self.release_check_delay_s < 1:
            raise ValueError("watchdog.release_check_delay_s must be >= 1")
        if not self.release_retry_delays_s or any(d < 1 for d in self.release_retry_delays_s):
            raise ValueError("watchdog.release_retry_delays_s must contain positive integers")
        return self


class DriveConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    refresh_margin_s: int = 300
    root_folder_id: str = ""

    @model_validator(mode="after")
    def _validate_drive(self) -> "DriveConfig":
        if self.refresh_margin_s < 30 or self.refresh_margin_s > 1800:
            raise ValueError("drive.refresh_margin_s must be between 30 and 1800")
        if self.enabled and not self.root_folder_id.strip():
            raise ValueError("drive.root_folder_id is required when drive.enabled is true")
        return self


class CheckpointConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    interval_minutes: int = 10
    keep_verified: int = 3

    @model_validator(mode="after")
    def _validate_checkpoint(self) -> "CheckpointConfig":
        if self.interval_minutes < 1 or self.interval_minutes > 60:
            raise ValueError("checkpoint.interval_minutes must be between 1 and 60")
        if self.keep_verified < 1 or self.keep_verified > 10:
            raise ValueError("checkpoint.keep_verified must be between 1 and 10")
        return self


class PolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    budget: BudgetConfig = Field(default_factory=BudgetConfig)
    allocation: AllocationConfig = Field(default_factory=AllocationConfig)
    idle_minutes: IdleMinutesConfig = Field(default_factory=IdleMinutesConfig)
    collection: CollectionConfig = Field(default_factory=CollectionConfig)
    watchdog: WatchdogConfig = Field(default_factory=WatchdogConfig)
    drive: DriveConfig = Field(default_factory=DriveConfig)
    checkpoint: CheckpointConfig = Field(default_factory=CheckpointConfig)


class PathsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    state_dir: Path
    files_dir: Path
    worker_home: Path

    @model_validator(mode="after")
    def _validate_non_overlapping(self) -> "PathsConfig":
        resolved = {
            "state_dir": self.state_dir.resolve(),
            "files_dir": self.files_dir.resolve(),
            "worker_home": self.worker_home.resolve(),
        }
        names = list(resolved.keys())
        for i in range(len(names)):
            for j in range(i + 1, len(names)):
                p1, p2 = resolved[names[i]], resolved[names[j]]
                if p1 == p2 or p1 in p2.parents or p2 in p1.parents:
                    raise ValueError(
                        f"Configured paths must not overlap: {names[i]}={p1} vs {names[j]}={p2}"
                    )
        return self

    @property
    def db_path(self) -> Path:
        return self.state_dir / "gpu_agent.db"


class SecurityConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key_hmac_secret: str
    allowed_hosts: list[str] = Field(
        default_factory=lambda: ["gpu.example.com", "127.0.0.1", "localhost", "testserver"]
    )
    allowed_origins: list[str] = Field(default_factory=lambda: ["https://gpu.example.com"])
    trust_proxy_headers: bool = False
    rate_limit_requests: int = 120
    rate_limit_window_s: int = 60

    @field_validator("key_hmac_secret")
    @classmethod
    def _validate_secret(cls, v: str) -> str:
        if not v or len(v.strip()) < 32:
            raise ValueError("key_hmac_secret must be set and at least 32 characters long")
        return v

    @field_validator("rate_limit_requests", "rate_limit_window_s")
    @classmethod
    def _validate_positive(cls, v: int) -> int:
        if v < 1:
            raise ValueError("rate limit parameters must be positive")
        return v


class LimitsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Updated per P0.4 real VPS measurements (default 12 MiB, max 16 MiB)
    max_local_file_bytes: int = 12 * 1024 * 1024
    hard_max_local_file_bytes: int = 16 * 1024 * 1024
    max_text_bytes: int = 64 * 1024
    default_log_bytes: int = 16 * 1024
    max_log_bytes: int = 64 * 1024
    default_page_size: int = 20
    max_page_size: int = 100

    @model_validator(mode="after")
    def _validate_limits(self) -> "LimitsConfig":
        if self.max_local_file_bytes > self.hard_max_local_file_bytes:
            raise ValueError("max_local_file_bytes cannot exceed hard_max_local_file_bytes")
        if self.default_log_bytes > self.max_log_bytes:
            raise ValueError("default_log_bytes cannot exceed max_log_bytes")
        if self.default_page_size > self.max_page_size:
            raise ValueError("default_page_size cannot exceed max_page_size")
        return self


class ServerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str = "127.0.0.1"
    port: int = 18090
    provider: Literal["mock", "colab"] = "mock"


class AppConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy: PolicyConfig = Field(default_factory=PolicyConfig)
    paths: PathsConfig
    security: SecurityConfig
    limits: LimitsConfig = Field(default_factory=LimitsConfig)
    server: ServerConfig = Field(default_factory=ServerConfig)

    @classmethod
    def load(
        cls,
        policy_toml_path: Path | str | None = None,
        *,
        env: dict[str, str] | None = None,
    ) -> "AppConfig":
        environ = os.environ if env is None else env
        policy_data: dict = {}
        if policy_toml_path is not None:
            p = Path(policy_toml_path)
            if not p.exists():
                raise ConfigError(f"Policy config file not found: {p}")
            policy_data = tomllib.loads(p.read_text(encoding="utf-8"))

        state_dir = environ.get("GPU_AGENT_STATE_DIR", "").strip()
        files_dir = environ.get("GPU_AGENT_FILES_DIR", "").strip()
        worker_home = environ.get("GPU_AGENT_WORKER_HOME", "").strip()
        key_hmac_secret = environ.get("GPU_AGENT_KEY_HMAC_SECRET", "").strip()

        if not state_dir or not files_dir or not worker_home:
            raise ConfigError(
                "GPU_AGENT_STATE_DIR, GPU_AGENT_FILES_DIR, and GPU_AGENT_WORKER_HOME are required"
            )
        if not key_hmac_secret:
            raise ConfigError("GPU_AGENT_KEY_HMAC_SECRET is required")

        allowed_hosts_raw = environ.get("GPU_AGENT_ALLOWED_HOSTS", "").strip()
        allowed_origins_raw = environ.get("GPU_AGENT_ALLOWED_ORIGINS", "").strip()
        trust_proxy = environ.get("GPU_AGENT_TRUST_PROXY", "false").lower() == "true"

        sec_kwargs: dict = {
            "key_hmac_secret": key_hmac_secret,
            "trust_proxy_headers": trust_proxy,
        }
        if allowed_hosts_raw:
            sec_kwargs["allowed_hosts"] = [
                h.strip() for h in allowed_hosts_raw.split(",") if h.strip()
            ]
        if allowed_origins_raw:
            sec_kwargs["allowed_origins"] = [
                o.strip() for o in allowed_origins_raw.split(",") if o.strip()
            ]
        if rl_req := environ.get("GPU_AGENT_RATE_LIMIT_REQUESTS"):
            sec_kwargs["rate_limit_requests"] = int(rl_req)
        if rl_win := environ.get("GPU_AGENT_RATE_LIMIT_WINDOW_S"):
            sec_kwargs["rate_limit_window_s"] = int(rl_win)

        try:
            return cls(
                policy=PolicyConfig.model_validate(policy_data),
                paths=PathsConfig(
                    state_dir=Path(state_dir),
                    files_dir=Path(files_dir),
                    worker_home=Path(worker_home),
                ),
                security=SecurityConfig(**sec_kwargs),
                server=ServerConfig(
                    host=environ.get("GPU_AGENT_HOST", "127.0.0.1"),
                    port=int(environ.get("GPU_AGENT_PORT", "18090")),
                    provider=environ.get("GPU_AGENT_PROVIDER", "mock"),
                ),
            )
        except Exception as exc:
            raise ConfigError(str(exc)) from exc
