"""Long-running single-worker scheduler daemon (`gpu-agent-worker`) with internal Drive token broker."""

from __future__ import annotations

import asyncio
import logging
import os
import signal
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

from gpu_agent_mcp.budget.service import BudgetService
from gpu_agent_mcp.config import AppConfig
from gpu_agent_mcp.errors import AppError
from gpu_agent_mcp.files.service import FileService
from gpu_agent_mcp.providers.colab.cli import SubprocessColabProvider
from gpu_agent_mcp.providers.colab.mock import FakeColabProvider
from gpu_agent_mcp.providers.drive.client import RestDriveVerifier
from gpu_agent_mcp.providers.drive.credentials import DriveCredentialService
from gpu_agent_mcp.security.audit import AuditLogger
from gpu_agent_mcp.security.authz import Authorizer
from gpu_agent_mcp.sessions.service import SessionService, compute_internal_worker_token
from gpu_agent_mcp.storage.db import Database
from gpu_agent_mcp.worker.scheduler import JobWorker

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("gpu_agent_mcp.worker")


def _build_internal_broker_app(
    drive_creds: DriveCredentialService,
    session_service: SessionService | None = None,
    internal_secret: str = "",
) -> FastAPI:
    """Private internal-network-only Drive token broker & interactive session RPC (never exposed to host or internet)."""
    broker = FastAPI(title="GPU Agent Internal Worker RPC", docs_url=None, redoc_url=None, openapi_url=None)
    expected_token = compute_internal_worker_token(internal_secret) if internal_secret else ""

    def _check_internal(x_internal_secret: str) -> None:
        if expected_token and x_internal_secret != expected_token:
            raise AppError("FORBIDDEN", "Invalid internal worker RPC secret", http_status=403)

    @broker.post("/internal/drive-token")
    async def exchange_drive_token(
        request: Request,
        x_bootstrap_token: str = Header("", alias="X-Bootstrap-Token"),
    ) -> JSONResponse:
        try:
            body = await request.json()
            res = await drive_creds.exchange_bootstrap(
                raw_bootstrap=x_bootstrap_token,
                job_id=str(body.get("job_id", "")),
                endpoint_id=str(body.get("endpoint", "")),
                attempt_no=int(body.get("attempt", 0)),
            )
            return JSONResponse(res, headers={"Cache-Control": "no-store"})
        except AppError as exc:
            return JSONResponse(exc.to_payload("drive-broker"), status_code=exc.http_status)

    @broker.post("/internal/sessions/{session_id}/execute")
    async def internal_session_execute(
        session_id: str,
        request: Request,
        x_internal_secret: str = Header("", alias="X-Internal-Secret"),
    ) -> JSONResponse:
        try:
            _check_internal(x_internal_secret)
            if session_service is None:
                raise AppError("RESOURCE_UNAVAILABLE", "Session service unavailable", http_status=503)
            body = await request.json()
            res = await session_service.run_session_exec(
                session_id=session_id,
                job_id=str(body["job_id"]),
                code=str(body["code"]),
                outputs=list(body.get("outputs") or []),
                timeout_s=int(body.get("timeout_s") or 300),
            )
            return JSONResponse(res, headers={"Cache-Control": "no-store"})
        except AppError as exc:
            return JSONResponse(exc.to_payload("worker-session"), status_code=exc.http_status)

    @broker.post("/internal/sessions/{session_id}/install")
    async def internal_session_install(
        session_id: str,
        request: Request,
        x_internal_secret: str = Header("", alias="X-Internal-Secret"),
    ) -> JSONResponse:
        try:
            _check_internal(x_internal_secret)
            if session_service is None:
                raise AppError("RESOURCE_UNAVAILABLE", "Session service unavailable", http_status=503)
            body = await request.json()
            res = await session_service.run_session_install(
                session_id=session_id,
                job_id=str(body["job_id"]),
                packages=list(body.get("packages") or []),
            )
            return JSONResponse(res, headers={"Cache-Control": "no-store"})
        except AppError as exc:
            return JSONResponse(exc.to_payload("worker-session"), status_code=exc.http_status)

    @broker.post("/internal/sessions/{session_id}/stop")
    async def internal_session_stop(
        session_id: str,
        x_internal_secret: str = Header("", alias="X-Internal-Secret"),
    ) -> JSONResponse:
        try:
            _check_internal(x_internal_secret)
            if session_service is None:
                raise AppError("RESOURCE_UNAVAILABLE", "Session service unavailable", http_status=503)
            res = await session_service.run_session_stop(session_id=session_id)
            return JSONResponse(res, headers={"Cache-Control": "no-store"})
        except AppError as exc:
            return JSONResponse(exc.to_payload("worker-session"), status_code=exc.http_status)

    return broker


async def run_worker_loop(cfg: AppConfig) -> None:
    db = Database(cfg.paths.db_path)
    db.migrate()
    audit = AuditLogger(db)
    authorizer = Authorizer(db)
    budget_service = BudgetService(config=cfg, db=db, audit=audit)
    file_service = FileService(config=cfg, db=db, authorizer=authorizer, audit=audit)
    provider = (
        SubprocessColabProvider(worker_home=cfg.paths.worker_home)
        if cfg.server.provider == "colab"
        else FakeColabProvider()
    )
    token_file = cfg.paths.worker_home / ".config" / "gwscli" / "token.json"
    drive_creds = DriveCredentialService(
        db=db,
        refresh_margin_s=cfg.policy.drive.refresh_margin_s,
        token_file=token_file,
        gws_home=cfg.paths.worker_home,
        audit=audit,
    )
    drive_verifier = RestDriveVerifier(drive_creds)
    session_service = SessionService(
        config=cfg,
        db=db,
        authorizer=authorizer,
        provider=provider,
        file_service=file_service,
        budget_service=budget_service,
        approval_service=None,
        audit=audit,
    )
    worker = JobWorker(
        config=cfg,
        db=db,
        provider=provider,
        file_service=file_service,
        drive_creds=drive_creds,
        drive_verifier=drive_verifier,
        budget_service=budget_service,
        audit=audit,
    )

    async def _sample_usage() -> None:
        try:
            snap = await provider.usage()
            with db.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO usage_samples(balance_cu, account_rate_cu_h, active_count, observed_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        str(snap.balance_cu),
                        str(snap.account_rate_cu_h),
                        snap.active_count,
                        snap.observed_at,
                    ),
                )
        except Exception as exc:
            logger.warning("Usage sampling failed: %s", exc)

    # Start internal Drive token broker server on private Docker network (if port configured)
    broker_port = int(os.environ.get("GPU_AGENT_DRIVE_BROKER_BIND_PORT", "18091"))
    broker_server: uvicorn.Server | None = None
    broker_task: asyncio.Task[None] | None = None
    if broker_port > 0:
        broker_cfg = uvicorn.Config(
            _build_internal_broker_app(
                drive_creds,
                session_service=session_service,
                internal_secret=cfg.security.key_hmac_secret,
            ),
            host="0.0.0.0",
            port=broker_port,
            access_log=False,
            log_level="warning",
        )
        broker_server = uvicorn.Server(broker_cfg)
        broker_task = asyncio.create_task(broker_server.serve())
        logger.info("Internal Drive token broker & session RPC listening on 0.0.0.0:%s", broker_port)

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    poll_s = float(os.environ.get("GPU_AGENT_WORKER_POLL_S", "2.0"))
    sample_interval_s = float(cfg.policy.budget.sample_interval_s)
    lease_renew_s = max(5.0, float(cfg.policy.watchdog.worker_stale_s) / 3.0)
    reconciled = False
    last_sample_mono = 0.0

    async def _lease_keepalive_loop() -> None:
        while not stop_event.is_set():
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=lease_renew_s)
                break
            except asyncio.TimeoutError:
                pass
            if worker.lease_generation is not None:
                try:
                    ok = db.renew_lease(
                        "worker:scheduler",
                        worker.worker_id,
                        worker.lease_generation,
                        ttl_s=cfg.policy.watchdog.worker_stale_s,
                    )
                    if not ok:
                        new_gen = db.acquire_lease(
                            "worker:scheduler",
                            worker.worker_id,
                            ttl_s=cfg.policy.watchdog.worker_stale_s,
                        )
                        if new_gen is not None:
                            worker.lease_generation = new_gen
                except Exception as exc:
                    logger.warning("Background lease renewal failed: %s", exc)

    keepalive_task = asyncio.create_task(_lease_keepalive_loop())
    max_in_flight = int(cfg.policy.allocation.max_in_flight_jobs)
    active_tasks: dict[str, asyncio.Task[str]] = {}
    session_tasks: dict[str, asyncio.Task[Any]] = {}
    session_retry_after: dict[str, float] = {}

    async def _provision_interactive_session(sid: str) -> None:
        try:
            res = await session_service.provision_session(sid)
            logger.info("Provisioned interactive session %s -> %s (%s)", sid, res["state"], res.get("actual_accelerator"))
            session_retry_after.pop(sid, None)
        except AppError as exc:
            if exc.retryable:
                session_retry_after[sid] = loop.time() + 15.0
                logger.info("Interactive session %s provisioning deferred (%s): %s", sid, exc.code, exc.message)
            else:
                logger.warning("Interactive session %s provisioning failed (%s): %s", sid, exc.code, exc.message)
                now_iso = db.clock.now_iso()
                with db.transaction() as conn:
                    conn.execute(
                        "UPDATE sessions SET state = 'FAILED', cleanup_state = 'NOT_ALLOCATED', slot_active = 0, released_at = ?, updated_at = ? WHERE session_id = ? AND state = 'REQUESTED'",
                        (now_iso, now_iso, sid),
                    )
                session_retry_after.pop(sid, None)
        except Exception as exc:
            session_retry_after[sid] = loop.time() + 15.0
            logger.warning("Interactive session %s unexpected provisioning error: %s", sid, exc)

    try:
        while not stop_event.is_set():
            if not reconciled:
                try:
                    rec = await worker.reconcile_on_startup()
                    logger.info("Worker startup reconciliation complete: %s", rec)
                    reconciled = True
                    await _sample_usage()
                    last_sample_mono = loop.time()
                except Exception as exc:
                    logger.warning("Worker startup reconciliation deferred (waiting for provider/auth): %s", exc)
                    try:
                        await asyncio.wait_for(stop_event.wait(), timeout=max(5.0, poll_s))
                    except asyncio.TimeoutError:
                        pass
                    continue

            # Reap completed concurrent job tasks and interactive session provisioning tasks
            finished_any = False
            for jid, task in list(active_tasks.items()):
                if task.done():
                    del active_tasks[jid]
                    finished_any = True
                    try:
                        task.result()
                    except Exception as exc:
                        logger.exception("Concurrent job task %s raised unexpected error: %s", jid, exc)
            for sid, stask in list(session_tasks.items()):
                if stask.done():
                    del session_tasks[sid]
                    finished_any = True
                    try:
                        stask.result()
                    except Exception as exc:
                        logger.exception("Interactive session task %s raised unexpected error: %s", sid, exc)
            if finished_any:
                await _sample_usage()
                last_sample_mono = loop.time()

            if worker.lease_generation is not None:
                db.renew_lease(
                    "worker:scheduler",
                    worker.worker_id,
                    worker.lease_generation,
                    ttl_s=cfg.policy.watchdog.worker_stale_s,
                )
            if (loop.time() - last_sample_mono) >= sample_interval_s:
                await _sample_usage()
                last_sample_mono = loop.time()

            # Dispatch REQUESTED interactive sessions concurrently!
            dispatched = 0
            now_mono = loop.time()
            with db.read_conn() as conn:
                req_sessions = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT session_id, requested_accelerator FROM sessions WHERE state = 'REQUESTED' ORDER BY created_at ASC"
                    ).fetchall()
                ]
            for rs in req_sessions:
                sid = rs["session_id"]
                if sid in session_tasks:
                    continue
                if session_retry_after.get(sid, 0.0) > now_mono:
                    continue
                if len(active_tasks) + len(session_tasks) >= max_in_flight:
                    break
                session_tasks[sid] = asyncio.create_task(_provision_interactive_session(sid))
                dispatched += 1
                logger.info(
                    "Dispatched interactive session %s (%s, in_flight=%d/%d)",
                    sid,
                    rs["requested_accelerator"],
                    len(active_tasks) + len(session_tasks),
                    max_in_flight,
                )

            # Dispatch all runnable queued standalone jobs concurrently (CPU & GPU decoupled; Google enforces upstream caps)
            while len(active_tasks) + len(session_tasks) < max_in_flight:
                claimed = worker.claim_next_queued_job()
                if claimed is None:
                    break
                cjid = claimed["job_id"]
                active_tasks[cjid] = asyncio.create_task(worker.run_claimed_job(claimed))
                dispatched += 1
                logger.info(
                    "Dispatched job %s (%s, in_flight=%d/%d)",
                    cjid,
                    claimed["requested_accelerator"],
                    len(active_tasks) + len(session_tasks),
                    max_in_flight,
                )

            if dispatched > 0:
                continue

            if active_tasks or session_tasks:
                stop_waiter = asyncio.create_task(stop_event.wait())
                wait_set: set[asyncio.Task[object]] = {*active_tasks.values(), *session_tasks.values(), stop_waiter}
                try:
                    await asyncio.wait(wait_set, timeout=poll_s, return_when=asyncio.FIRST_COMPLETED)
                finally:
                    if not stop_waiter.done():
                        stop_waiter.cancel()
                        try:
                            await stop_waiter
                        except asyncio.CancelledError:
                            pass
            else:
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=poll_s)
                except asyncio.TimeoutError:
                    pass
    finally:
        for task in (*active_tasks.values(), *session_tasks.values()):
            task.cancel()
        if active_tasks or session_tasks:
            await asyncio.gather(*active_tasks.values(), *session_tasks.values(), return_exceptions=True)
        keepalive_task.cancel()
        try:
            await keepalive_task
        except asyncio.CancelledError:
            pass
        if broker_server is not None:
            broker_server.should_exit = True
        if broker_task is not None:
            try:
                await asyncio.wait_for(broker_task, timeout=5.0)
            except Exception:
                broker_task.cancel()


def main() -> None:
    if os.name != "nt":
        os.umask(0o007)
    policy = os.environ.get("GPU_AGENT_POLICY_TOML")
    cfg = AppConfig.load(Path(policy) if policy else None)
    asyncio.run(run_worker_loop(cfg))


if __name__ == "__main__":
    main()
