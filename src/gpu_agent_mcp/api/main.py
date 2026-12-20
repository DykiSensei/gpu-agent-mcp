"""Uvicorn entrypoint for running the GPU Agent MCP API locally."""

from __future__ import annotations

import os

import uvicorn

from gpu_agent_mcp.api.app import create_app
from gpu_agent_mcp.config import AppConfig


def run() -> None:
    if os.name != "nt":
        os.umask(0o007)
    policy_path = os.environ.get("GPU_AGENT_POLICY_TOML")
    cfg = AppConfig.load(policy_path)
    app = create_app(cfg)
    uvicorn.run(app, host=cfg.server.host, port=cfg.server.port, access_log=False)


if __name__ == "__main__":
    run()
