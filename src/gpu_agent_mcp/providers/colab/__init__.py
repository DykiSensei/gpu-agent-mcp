"""Colab provider interfaces, output parsers, and deterministic mock adapter."""

from gpu_agent_mcp.providers.colab.mock import FakeColabProvider
from gpu_agent_mcp.providers.colab.protocol import (
    ColabProvider,
    ExecResult,
    RemoteSessionInfo,
    UsageSnapshot,
    parse_sessions_output,
    parse_usage_output,
    parse_version_output,
)

__all__ = [
    "ColabProvider",
    "ExecResult",
    "FakeColabProvider",
    "RemoteSessionInfo",
    "UsageSnapshot",
    "parse_sessions_output",
    "parse_usage_output",
    "parse_version_output",
]
