"""Independent Watchdog: 30s sweep, 90s Worker takeover, per-accelerator idle eviction, and verified release."""

from __future__ import annotations

import asyncio
import secrets
from decimal import Decimal
from pathlib import Path
from typing import Any

from gpu_agent_mcp.clock import parse_rfc3339
from gpu_agent_mcp.config import AppConfig
from gpu_agent_mcp.errors import AppError
from gpu_agent_mcp.providers.colab.protocol import ColabProvider
from gpu_agent_mcp.storage.db import Database


class WatchdogService:
    """Strictly read/reconcile/release only — intentionally holds NO provisioning capability."""

    def __init__(
        self,
        *,
        config: AppConfig,
        db: Database,
        provider: ColabProvider,
        watchdog_id: str = "watchdog-1",
        release_check_delay_s: float | None = None,
        retry_delays_s: list[float] | None = None,
    ) -> None:
        self.config = config
        self.db = db
        self.provider = provider
        self.watchdog_id = watchdog_id
        self.release_check_delay_s = (
            float(config.policy.watchdog.release_check_delay_s)
            if release_check_delay_s is None
            else release_check_delay_s
        )
        self.retry_delays_s = (
            [float(d) for d in config.policy.watchdog.release_retry_delays_s]
            if retry_delays_s is None
            else retry_delays_s
        )

    def _session_config_file(self, session_id: str) -> Path:
        return self.config.paths.worker_home / "sessions" / f"{session_id}.json"

    async def _stop_with_verification(self, session_row: dict[str, Any]) -> bool:
        """A20: Stop managed session, wait release_check_delay_s, verify endpoint absent, retry with backoff."""
        session_id = session_row["session_id"]
        colab_name = session_row["colab_name"]
        endpoint_id = session_row["endpoint_id"]
        target = colab_name or endpoint_id
        if not target:
            return False

        # Re-check collection protection atomically BEFORE transitioning to RELEASING (A16)
        with self.db.transaction() as conn:
            fresh = conn.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
            if fresh is None or fresh["released_at"] is not None:
                return True
            if int(fresh["collection_protected"]) == 1:
                return False
            conn.execute(
                "UPDATE sessions SET state = 'RELEASING', cleanup_state = 'PENDING', updated_at = ? WHERE session_id = ?",
                (self.db.clock.now_iso(), session_id),
            )

        delays = [0.0, *self.retry_delays_s]
        for attempt_no, wait_s in enumerate(delays, start=1):
            if wait_s > 0:
                await asyncio.sleep(wait_s)
            # Re-verify remote endpoint still exists before re-sending stop
            try:
                remote_pre = await self.provider.sessions()
            except AppError as exc:
                self._record_attempt(session_id, endpoint_id, attempt_no, "list_failed", exc.message)
                continue

            still_present = any(
                (endpoint_id and rs.endpoint == endpoint_id) or (colab_name and rs.name == colab_name)
                for rs in remote_pre
            )
            if not still_present:
                self._mark_released(session_id, endpoint_id, attempt_no)
                return True

            try:
                await self.provider.stop_session(
                    name_or_endpoint=target, config_file=self._session_config_file(session_id)
                )
            except AppError as exc:
                self._record_attempt(session_id, endpoint_id, attempt_no, "stop_error", exc.message)
                continue

            if self.release_check_delay_s > 0:
                await asyncio.sleep(self.release_check_delay_s)

            try:
                remote_post = await self.provider.sessions()
            except AppError as exc:
                self._record_attempt(session_id, endpoint_id, attempt_no, "verify_failed", exc.message)
                continue

            still_alive = any(
                (endpoint_id and rs.endpoint == endpoint_id) or (colab_name and rs.name == colab_name)
                for rs in remote_post
            )
            if not still_alive:
                self._mark_released(session_id, endpoint_id, attempt_no)
                return True
            self._record_attempt(session_id, endpoint_id, attempt_no, "still_alive", "Endpoint persisted after stop")

        # Retries exhausted -> keep slot active and mark CLEANUP_FAILED
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE sessions SET cleanup_state = 'CLEANUP_FAILED', updated_at = ? WHERE session_id = ?",
                (self.db.clock.now_iso(), session_id),
            )
        return False

    def _record_attempt(self, session_id: str, endpoint_id: str | None, attempt_no: int, outcome: str, detail: str) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO release_attempts(release_id, session_id, endpoint_id, attempt_no, outcome, detail, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (f"rel_{secrets.token_hex(6)}", session_id, endpoint_id, attempt_no, outcome, detail, self.db.clock.now_iso()),
            )

    def _release_reservation_in_conn(self, conn: Any, target_id: str, now_iso: str) -> bool:
        """Settle any lingering ACTIVE budget reservation to 0 CU when a session/job is verified released."""
        bres = conn.execute(
            "SELECT reservation_id, budget_date, amount_cu FROM budget_reservations WHERE target_id = ? AND status = 'ACTIVE'",
            (target_id,),
        ).fetchone()
        if bres is None:
            return False
        bday = conn.execute(
            "SELECT reserved_cu FROM budget_days WHERE budget_date = ?", (bres["budget_date"],)
        ).fetchone()
        if bday is not None:
            new_res = max(Decimal("0"), Decimal(bday["reserved_cu"]) - Decimal(bres["amount_cu"]))
            conn.execute(
                "UPDATE budget_days SET reserved_cu = ?, updated_at = ? WHERE budget_date = ?",
                (str(new_res), now_iso, bres["budget_date"]),
            )
        conn.execute(
            "UPDATE budget_reservations SET status = 'SETTLED', updated_at = ? WHERE reservation_id = ?",
            (now_iso, bres["reservation_id"]),
        )
        return True

    def _finalize_orphaned_jobs_in_conn(self, conn: Any, session_id: str, now_iso: str) -> list[str]:
        """Cascade verified session release to any non-terminal linked jobs and settle lingering reservations."""
        healed: list[str] = []
        rows = conn.execute(
            """
            SELECT job_id, state, execution_state, artifact_state
            FROM jobs
            WHERE session_id = ? AND state IN ('UNKNOWN', 'CANCEL_REQUESTED', 'CLEANING', 'PROVISIONING', 'PREPARING', 'RUNNING')
            """,
            (session_id,),
        ).fetchall()
        for j in rows:
            jid = j["job_id"]
            st = j["state"]
            exec_st = j["execution_state"]
            art_st = j["artifact_state"]
            if st == "CANCEL_REQUESTED":
                final_state = "CANCELLED"
                final_exec = "CANCELLED"
            elif st == "CLEANING":
                final_state = (
                    "SUCCEEDED"
                    if exec_st == "SUCCEEDED" and art_st in ("NONE", "VERIFIED")
                    else "FAILED"
                )
                final_exec = exec_st
            else:
                final_state = "FAILED"
                final_exec = "FAILED" if exec_st in ("PENDING", "UNKNOWN") else exec_st
            conn.execute(
                """
                UPDATE jobs
                SET state = ?, stage = ?, execution_state = ?, cleanup_state = 'RELEASED',
                    waiting_reason = NULL, finished_at = COALESCE(finished_at, ?), updated_at = ?
                WHERE job_id = ?
                """,
                (final_state, final_state, final_exec, now_iso, now_iso, jid),
            )
            self._release_reservation_in_conn(conn, jid, now_iso)
            healed.append(jid)
        return healed

    def _mark_released(self, session_id: str, endpoint_id: str | None, attempt_no: int) -> None:
        now_iso = self.db.clock.now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE sessions
                SET state = 'RELEASED', cleanup_state = 'RELEASED', slot_active = 0,
                    collection_protected = 0, released_at = ?, updated_at = ?
                WHERE session_id = ?
                """,
                (now_iso, now_iso, session_id),
            )
            conn.execute(
                """
                INSERT INTO release_attempts(release_id, session_id, endpoint_id, attempt_no, outcome, detail, created_at)
                VALUES (?, ?, ?, ?, 'released', 'Verified absent from backend sessions', ?)
                """,
                (f"rel_{secrets.token_hex(6)}", session_id, endpoint_id, attempt_no, now_iso),
            )
            self._release_reservation_in_conn(conn, session_id, now_iso)
            self._finalize_orphaned_jobs_in_conn(conn, session_id, now_iso)

    async def run_once(self) -> dict[str, Any]:
        """Execute one deterministic Watchdog sweep (idle timeouts, hard deadlines, stale Worker takeover)."""
        now = self.db.clock.now()
        took_over_worker = False
        reaped_idle: list[str] = []
        reaped_hard: list[str] = []
        reaped_cleanup: list[str] = []
        skipped_protected: list[str] = []

        # 1. Check Worker lease staleness (A19: > worker_stale_s = 90s)
        with self.db.read_conn() as conn:
            w_lease = conn.execute("SELECT * FROM leases WHERE lease_key = 'worker:scheduler'").fetchone()
        if w_lease is not None and parse_rfc3339(w_lease["expires_at"]) <= now:
            gen = self.db.acquire_lease(
                "worker:scheduler", self.watchdog_id, ttl_s=self.config.policy.watchdog.worker_stale_s
            )
            if gen is not None:
                took_over_worker = True

        # 2. Enforce expired pending approvals (never allocate!)
        with self.db.transaction() as conn:
            exp_aps = conn.execute(
                "SELECT approval_id, kind, target_id, expires_at FROM approvals WHERE state = 'PENDING'"
            ).fetchall()
            for ap in exp_aps:
                if parse_rfc3339(ap["expires_at"]) <= now:
                    conn.execute(
                        "UPDATE approvals SET state = 'EXPIRED', decided_at = ? WHERE approval_id = ?",
                        (self.db.clock.now_iso(), ap["approval_id"]),
                    )
                    if ap["kind"] == "job":
                        conn.execute(
                            "UPDATE jobs SET state = 'EXPIRED', stage = 'EXPIRED', updated_at = ? WHERE job_id = ? AND state = 'AWAITING_APPROVAL'",
                            (self.db.clock.now_iso(), ap["target_id"]),
                        )
                    elif ap["kind"] == "session":
                        conn.execute(
                            "UPDATE sessions SET state = 'EXPIRED', updated_at = ? WHERE session_id = ? AND state = 'AWAITING_APPROVAL'",
                            (self.db.clock.now_iso(), ap["target_id"]),
                        )

        # 3. Inspect active managed sessions
        with self.db.read_conn() as conn:
            active_sessions = [
                dict(r)
                for r in conn.execute("SELECT * FROM sessions WHERE released_at IS NULL").fetchall()
            ]

        for s in active_sessions:
            sid = s["session_id"]
            st = s["state"]
            # Check hard deadline on active collections first (10-minute absolute cap)
            if int(s["collection_protected"]) == 1:
                with self.db.read_conn() as conn:
                    col = conn.execute(
                        "SELECT * FROM collections WHERE session_id = ? AND status = 'ACTIVE'", (sid,)
                    ).fetchone()
                if col is not None and parse_rfc3339(col["hard_deadline"]) > now:
                    skipped_protected.append(sid)
                    continue
                # Hard collection cap reached -> lift protection and force release!
                with self.db.transaction() as conn:
                    conn.execute(
                        "UPDATE sessions SET collection_protected = 0, updated_at = ? WHERE session_id = ?",
                        (self.db.clock.now_iso(), sid),
                    )
                    if col is not None:
                        conn.execute(
                            "UPDATE collections SET status = 'PARTIAL', stop_reason = 'COLLECTION_TIMEOUT', updated_at = ? WHERE job_id = ?",
                            (self.db.clock.now_iso(), col["job_id"]),
                        )
                if await self._stop_with_verification(s):
                    reaped_hard.append(sid)
                continue

            # Reconcile UNKNOWN sessions (e.g. timed-out allocation): stop if present, or release if proven absent
            if st == "UNKNOWN":
                try:
                    remote_now = await self.provider.sessions()
                except AppError:
                    continue
                colab_name = s["colab_name"]
                ep_id = s["endpoint_id"]
                matched = any(
                    (ep_id and rs.endpoint == ep_id) or (colab_name and rs.name == colab_name)
                    for rs in remote_now
                )
                if matched:
                    if await self._stop_with_verification(s):
                        reaped_cleanup.append(sid)
                    continue
                is_gpu = int(s["is_gpu_slot"]) == 1
                known_eps = {x["endpoint_id"] for x in active_sessions if x["endpoint_id"]}
                known_names = {x["colab_name"] for x in active_sessions if x["colab_name"] and x["session_id"] != sid}
                unattributed_same_class = [
                    rs
                    for rs in remote_now
                    if rs.endpoint not in known_eps
                    and rs.name not in known_names
                    and ((rs.variant.upper() == "GPU" or rs.hardware.upper() != "CPU") == is_gpu)
                ]
                if not unattributed_same_class:
                    self._mark_released(sid, ep_id, attempt_no=1)
                    reaped_cleanup.append(sid)
                continue

            # Retry failed cleanups / releasing sessions (A20)
            if st in ("RELEASING",) or s["cleanup_state"] == "CLEANUP_FAILED":
                if await self._stop_with_verification(s):
                    reaped_cleanup.append(sid)
                continue

            # Hard deadline (e.g. 120m max task/session duration)
            if s["hard_deadline"] and st in ("READY", "BUSY") and parse_rfc3339(s["hard_deadline"]) <= now:
                if await self._stop_with_verification(s):
                    reaped_hard.append(sid)
                continue

            # Per-accelerator idle eviction ONLY on READY sessions (A15)
            if st == "READY" and s["idle_deadline"] and parse_rfc3339(s["idle_deadline"]) <= now:
                if await self._stop_with_verification(s):
                    reaped_idle.append(sid)

        # 4. Heal orphaned UNKNOWN / CANCEL_REQUESTED / CLEANING jobs whose session was already released
        healed_jobs: list[str] = []
        now_iso = self.db.clock.now_iso()
        with self.db.transaction() as conn:
            orphans = conn.execute(
                """
                SELECT DISTINCT j.session_id
                FROM jobs j
                JOIN sessions s ON s.session_id = j.session_id
                WHERE s.released_at IS NOT NULL
                  AND j.state IN ('UNKNOWN', 'CANCEL_REQUESTED', 'CLEANING')
                """
            ).fetchall()
            for o in orphans:
                healed_jobs.extend(self._finalize_orphaned_jobs_in_conn(conn, o["session_id"], now_iso))

        return {
            "took_over_worker": took_over_worker,
            "reaped_idle": reaped_idle,
            "reaped_hard": reaped_hard,
            "reaped_cleanup": reaped_cleanup,
            "skipped_protected": skipped_protected,
            "healed_jobs": healed_jobs,
        }
