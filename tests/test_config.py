"""P1.1 configuration loading and startup safety validation tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from gpu_agent_mcp.config import AppConfig, ConfigError

REPO_ROOT = Path(__file__).resolve().parent.parent


def _base_env(tmp_path: Path) -> dict[str, str]:
    return {
        "GPU_AGENT_STATE_DIR": str(tmp_path / "state"),
        "GPU_AGENT_FILES_DIR": str(tmp_path / "files"),
        "GPU_AGENT_WORKER_HOME": str(tmp_path / "worker_home"),
        "GPU_AGENT_KEY_HMAC_SECRET": "a" * 40,
    }


def test_load_example_toml_succeeds(tmp_path: Path) -> None:
    cfg = AppConfig.load(REPO_ROOT / "config.example.toml", env=_base_env(tmp_path))
    assert cfg.policy.budget.daily_cu_limit == 6.0
    assert cfg.policy.budget.reserve_cu == 10.0
    assert cfg.policy.budget.timezone == "UTC"
    assert cfg.policy.idle_minutes.seconds_for("T4") == 300
    assert cfg.policy.idle_minutes.seconds_for("A100") == 60
    assert cfg.policy.idle_minutes.seconds_for("V5E1") == 180
    assert cfg.policy.drive.enabled is False
    assert cfg.limits.max_local_file_bytes == 12 * 1024 * 1024


def test_rejects_missing_or_short_secret(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    del env["GPU_AGENT_KEY_HMAC_SECRET"]
    with pytest.raises(ConfigError):
        AppConfig.load(env=env)

    env["GPU_AGENT_KEY_HMAC_SECRET"] = "too-short"
    with pytest.raises(ConfigError):
        AppConfig.load(env=env)


def test_rejects_overlapping_paths(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    env["GPU_AGENT_FILES_DIR"] = str(tmp_path / "state" / "nested")
    with pytest.raises(ConfigError, match="overlap"):
        AppConfig.load(env=env)

    env2 = _base_env(tmp_path)
    env2["GPU_AGENT_WORKER_HOME"] = env2["GPU_AGENT_STATE_DIR"]
    with pytest.raises(ConfigError, match="overlap"):
        AppConfig.load(env=env2)


def test_rejects_invalid_policy_values(tmp_path: Path) -> None:
    bad_tz = tmp_path / "bad_tz.toml"
    bad_tz.write_text('[budget]\ntimezone = "Mars/Olympus"\n', encoding="utf-8")
    with pytest.raises(ConfigError):
        AppConfig.load(bad_tz, env=_base_env(tmp_path))

    neg_budget = tmp_path / "neg_budget.toml"
    neg_budget.write_text("[budget]\ndaily_cu_limit = -1.0\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        AppConfig.load(neg_budget, env=_base_env(tmp_path))

    bad_collection = tmp_path / "bad_col.toml"
    bad_collection.write_text("[collection]\ngrace_s = 700\nmax_s = 600\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        AppConfig.load(bad_collection, env=_base_env(tmp_path))

    bad_drive = tmp_path / "bad_drive.toml"
    bad_drive.write_text('[drive]\nenabled = true\nroot_folder_id = ""\n', encoding="utf-8")
    with pytest.raises(ConfigError):
        AppConfig.load(bad_drive, env=_base_env(tmp_path))
