"""FastAPI application factory assembling HTTP health, file API, owner Passkey approval, Drive broker, and 16 MCP tools."""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from typing import AsyncIterator
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from gpu_agent_mcp.api.http_routes import build_http_router
from gpu_agent_mcp.api.mcp_server import build_mcp_server
from gpu_agent_mcp.api.middleware import SecurityAuthMiddleware
from gpu_agent_mcp.api.oauth_routes import build_oauth_router
from gpu_agent_mcp.api.owner_routes import build_owner_router
from gpu_agent_mcp.api.query_service import QueryService
from gpu_agent_mcp.api.skill import render_skill_md
from gpu_agent_mcp.budget.service import BudgetService
from gpu_agent_mcp.checkpoints.service import CheckpointService
from gpu_agent_mcp.clock import Clock, SystemClock
from gpu_agent_mcp.config import AppConfig
from gpu_agent_mcp.errors import AppError
from gpu_agent_mcp.files.service import FileService
from gpu_agent_mcp.jobs.service import JobService
from gpu_agent_mcp.providers.colab.cli import SubprocessColabProvider
from gpu_agent_mcp.providers.colab.mock import FakeColabProvider
from gpu_agent_mcp.providers.colab.protocol import ColabProvider
from gpu_agent_mcp.providers.drive.client import DriveVerifier, FakeDriveVerifier
from gpu_agent_mcp.providers.drive.credentials import DriveCredentialService
from gpu_agent_mcp.security.audit import AuditLogger
from gpu_agent_mcp.security.authz import Authorizer, IdentityService
from gpu_agent_mcp.security.oauth import OAuthService
from gpu_agent_mcp.security.passkey import OwnerApprovalService
from gpu_agent_mcp.security.ratelimit import RateLimiter
from gpu_agent_mcp.sessions.service import SessionService
from gpu_agent_mcp.storage.db import Database
from gpu_agent_mcp.worker.scheduler import JobWorker
from gpu_agent_mcp.worker.watchdog import WatchdogService


def create_app(
    config: AppConfig,
    *,
    db: Database | None = None,
    provider: ColabProvider | None = None,
    drive_creds: DriveCredentialService | None = None,
    drive_verifier: DriveVerifier | None = None,
    clock: Clock | None = None,
    host_free_floor_bytes: int = 5 * 1024 * 1024 * 1024,
) -> FastAPI:
    clk = clock or SystemClock()
    database = db or Database(config.paths.db_path, clock=clk)
    database.migrate()

    audit = AuditLogger(database)
    identity = IdentityService(database, hmac_secret=config.security.key_hmac_secret, audit=audit)
    authorizer = Authorizer(database)
    rate_limiter = RateLimiter(
        max_requests=config.security.rate_limit_requests,
        window_s=config.security.rate_limit_window_s,
        clock=clk,
    )
    if provider is not None:
        colab_provider = provider
    elif config.server.provider == "colab":
        colab_provider = SubprocessColabProvider(worker_home=config.paths.worker_home, clock=clk)
    else:
        colab_provider = FakeColabProvider(clock=clk)

    public_origin = (
        config.security.allowed_origins[0].rstrip("/")
        if config.security.allowed_origins
        else "https://gpu.example.com"
    )
    rp_id = urlparse(public_origin).hostname or "gpu.example.com"
    budget_service = BudgetService(config=config, db=database, audit=audit)
    approval_service = OwnerApprovalService(
        config=config,
        db=database,
        budget_service=budget_service,
        audit=audit,
        rp_id=rp_id,
        origin=public_origin,
    )
    oauth_service = OAuthService(
        config=config,
        db=database,
        audit=audit,
        issuer=public_origin,
        mcp_resource=f"{public_origin}/mcp",
        files_resource=f"{public_origin}/api/v1",
        rp_id=rp_id,
        origin=public_origin,
    )
    file_service = FileService(
        config=config,
        db=database,
        authorizer=authorizer,
        audit=audit,
        host_free_floor_bytes=host_free_floor_bytes,
    )
    job_service = JobService(
        config=config,
        db=database,
        authorizer=authorizer,
        file_service=file_service,
        budget_service=budget_service,
        approval_service=approval_service,
        audit=audit,
    )
    worker_internal_url: str | None = None
    if os.environ.get("GPU_AGENT_USAGE_FROM_DB", "").lower() == "true":
        explicit_url = os.environ.get("GPU_AGENT_WORKER_INTERNAL_URL", "").strip()
        if explicit_url:
            worker_internal_url = explicit_url.rstrip("/")
        else:
            broker_up = os.environ.get("GPU_AGENT_DRIVE_BROKER_UPSTREAM", "").strip()
            if broker_up:
                parsed_b = urlparse(broker_up)
                if parsed_b.scheme and parsed_b.netloc:
                    worker_internal_url = f"{parsed_b.scheme}://{parsed_b.netloc}"

    session_service = SessionService(
        config=config,
        db=database,
        authorizer=authorizer,
        provider=colab_provider,
        file_service=file_service,
        budget_service=budget_service,
        approval_service=approval_service,
        audit=audit,
        worker_internal_url=worker_internal_url,
    )
    query_service = QueryService(
        config=config,
        db=database,
        authorizer=authorizer,
        provider=colab_provider,
        file_service=file_service,
    )
    d_creds = drive_creds or DriveCredentialService(
        db=database,
        clock=clk,
        refresh_margin_s=config.policy.drive.refresh_margin_s,
        audit=audit,
    )
    d_verifier = drive_verifier or FakeDriveVerifier()
    worker = JobWorker(
        config=config,
        db=database,
        provider=colab_provider,
        file_service=file_service,
        drive_creds=d_creds,
        drive_verifier=d_verifier,
        budget_service=budget_service,
        audit=audit,
    )
    watchdog = WatchdogService(config=config, db=database, provider=colab_provider)
    checkpoint_service = CheckpointService(config=config, db=database, drive_verifier=d_verifier)

    mcp = build_mcp_server(
        query_service,
        file_service=file_service,
        job_service=job_service,
        session_service=session_service,
    )
    mcp_asgi = mcp.streamable_http_app()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async with mcp.session_manager.run():
            yield

    app = FastAPI(
        title="GPU Agent MCP",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    @app.get("/health")
    async def health() -> JSONResponse:
        return JSONResponse({"status": "ok"}, headers={"Cache-Control": "no-store"})

    @app.get("/skill.md")
    async def skill_md() -> PlainTextResponse:
        return PlainTextResponse(
            render_skill_md(public_origin),
            media_type="text/markdown; charset=utf-8",
            headers={
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
            },
        )

    @app.post("/internal/drive-token")
    async def exchange_drive_token(
        request: Request,
        x_bootstrap_token: str = Header("", alias="X-Bootstrap-Token"),
    ) -> JSONResponse:
        upstream = os.environ.get("GPU_AGENT_DRIVE_BROKER_UPSTREAM", "").strip()
        if upstream:
            try:
                body = await request.json()
                async with httpx.AsyncClient(timeout=20.0) as client:
                    resp = await client.post(
                        upstream,
                        headers={"X-Bootstrap-Token": x_bootstrap_token, "Content-Type": "application/json"},
                        json=body,
                    )
                return JSONResponse(
                    resp.json(),
                    status_code=resp.status_code,
                    headers={"Cache-Control": "no-store"},
                )
            except Exception:
                return JSONResponse(
                    {"ok": False, "error": {"code": "PROVIDER_ERROR", "message": "Internal Drive broker unavailable"}},
                    status_code=503,
                    headers={"Cache-Control": "no-store"},
                )
        try:
            body = await request.json()
            res = await d_creds.exchange_bootstrap(
                raw_bootstrap=x_bootstrap_token,
                job_id=str(body.get("job_id", "")),
                endpoint_id=str(body.get("endpoint", "")),
                attempt_no=int(body.get("attempt", 0)),
            )
            return JSONResponse(res, headers={"Cache-Control": "no-store"})
        except AppError as exc:
            return JSONResponse(exc.to_payload("drive-broker"), status_code=exc.http_status)

    app.include_router(build_http_router(file_service, query_service))
    app.include_router(build_owner_router(approval_service))
    app.include_router(build_oauth_router(oauth_service))

    app.state.config = config
    app.state.db = database
    app.state.audit = audit
    app.state.identity = identity
    app.state.authorizer = authorizer
    app.state.provider = colab_provider
    app.state.budget_service = budget_service
    app.state.approval_service = approval_service
    app.state.oauth_service = oauth_service
    app.state.file_service = file_service
    app.state.job_service = job_service
    app.state.session_service = session_service
    app.state.query_service = query_service
    app.state.drive_creds = d_creds
    app.state.drive_verifier = d_verifier
    app.state.worker = worker
    app.state.watchdog = watchdog
    app.state.checkpoint_service = checkpoint_service
    app.state.mcp = mcp

    app.mount("/", mcp_asgi)

    app.add_middleware(
        SecurityAuthMiddleware,
        security_config=config.security,
        identity=identity,
        rate_limiter=rate_limiter,
        audit=audit,
        oauth_service=oauth_service,
    )
    return app
