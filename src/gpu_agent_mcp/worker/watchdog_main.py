"""Independent Watchdog daemon (`gpu-agent-watchdog`): reconcile & release only, never provisions."""

from __future__ import annotations

import asyncio
import logging
import os
import signal
from pathlib import Path

from gpu_agent_mcp.config import AppConfig
from gpu_agent_mcp.providers.colab.cli import SubprocessColabProvider
from gpu_agent_mcp.providers.colab.mock import FakeColabProvider
from gpu_agent_mcp.storage.db import Database
from gpu_agent_mcp.worker.watchdog import WatchdogService

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("gpu_agent_mcp.watchdog")


async def run_watchdog_loop(cfg: AppConfig) -> None:
    db = Database(cfg.paths.db_path)
    db.migrate()
    provider = (
        SubprocessColabProvider(worker_home=cfg.paths.worker_home)
        if cfg.server.provider == "colab"
        else FakeColabProvider()
    )
    watchdog = WatchdogService(config=cfg, db=db, provider=provider)
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    interval = float(cfg.policy.watchdog.interval_s)
    logger.info("Watchdog started with interval_s=%s", interval)
    while not stop_event.is_set():
        try:
            summary = await watchdog.run_once()
            if any(summary.values()):
                logger.info("Watchdog sweep: %s", summary)
        except Exception as exc:
            logger.warning("Watchdog sweep error: %s", exc)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval)
        except asyncio.TimeoutError:
            pass


def main() -> None:
    if os.name != "nt":
        os.umask(0o007)
    policy = os.environ.get("GPU_AGENT_POLICY_TOML")
    cfg = AppConfig.load(Path(policy) if policy else None)
    asyncio.run(run_watchdog_loop(cfg))


if __name__ == "__main__":
    main()
