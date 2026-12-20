"""Shared pytest fixtures for P1 test suite."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

import httpx
import pytest

from gpu_agent_mcp.api.app import create_app
from gpu_agent_mcp.clock import FakeClock
from gpu_agent_mcp.config import AppConfig, PathsConfig, PolicyConfig, SecurityConfig
from gpu_agent_mcp.providers.colab.mock import FakeColabProvider
from gpu_agent_mcp.storage.db import Database

TEST_HMAC_SECRET = "p1-test-hmac-secret-at-least-32-chars-0123456789"


@pytest.fixture
def fake_clock() -> FakeClock:
    return FakeClock("2026-12-20T00:00:00Z")


@pytest.fixture
def test_config(tmp_path: Path) -> AppConfig:
    return AppConfig(
        policy=PolicyConfig(),
        paths=PathsConfig(
            state_dir=tmp_path / "state",
            files_dir=tmp_path / "files",
            worker_home=tmp_path / "worker_home",
        ),
        security=SecurityConfig(
            key_hmac_secret=TEST_HMAC_SECRET,
            allowed_hosts=["gpu.example.com", "127.0.0.1", "localhost", "testserver"],
            allowed_origins=["https://gpu.example.com"],
            rate_limit_requests=60,
            rate_limit_window_s=60,
        ),
    )


@pytest.fixture
def db(test_config: AppConfig, fake_clock: FakeClock) -> Database:
    database = Database(test_config.paths.db_path, clock=fake_clock)
    database.migrate()
    return database


@pytest.fixture
def provider(fake_clock: FakeClock) -> FakeColabProvider:
    return FakeColabProvider(clock=fake_clock)


@pytest.fixture
def app(test_config: AppConfig, db: Database, provider: FakeColabProvider, fake_clock: FakeClock):
    return create_app(test_config, db=db, provider=provider, clock=fake_clock)


@asynccontextmanager
async def open_test_client(app) -> AsyncIterator[httpx.AsyncClient]:
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            yield client


async def mcp_rpc(
    client: httpx.AsyncClient,
    *,
    api_key: str,
    method: str,
    params: dict[str, Any] | None = None,
    req_id: int = 1,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    req_headers = {
        "Host": "gpu.example.com",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "X-API-Key": api_key,
    }
    if headers:
        req_headers.update(headers)
    payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        payload["params"] = params
    return await client.post("/mcp", headers=req_headers, json=payload)
