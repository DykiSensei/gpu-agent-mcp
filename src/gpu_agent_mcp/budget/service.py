"""Fixed-point Decimal daily CU budget accounting, atomic reservations, rollover, and approved grants."""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any
from zoneinfo import ZoneInfo

from gpu_agent_mcp.clock import format_rfc3339
from gpu_agent_mcp.config import AppConfig
from gpu_agent_mcp.errors import AppError, ErrorCode
from gpu_agent_mcp.providers.colab.mock import DEFAULT_RATES_CU_H
from gpu_agent_mcp.security.audit import AuditLogger
from gpu_agent_mcp.storage.db import Database


class BudgetService:
    def __init__(
        self,
        *,
        config: AppConfig,
        db: Database,
        audit: AuditLogger | None = None,
    ) -> None:
        self.config = config
        self.db = db
        self.audit = audit or AuditLogger(db)

    def current_budget_date(self) -> tuple[str, str]:
        tz_name = self.config.policy.budget.timezone
        tz = ZoneInfo(tz_name)
        now_local = self.db.clock.now().astimezone(tz)
        b_date = now_local.date().isoformat()
        next_day = datetime(now_local.year, now_local.month, now_local.day, tzinfo=tz) + timedelta(days=1)
        resets_at = format_rfc3339(next_day.astimezone(timezone.utc))
        return b_date, resets_at

    def _ensure_day_row(self, conn, budget_date: str) -> dict[str, Any]:
        tz_name = self.config.policy.budget.timezone
        base_str = str(self.config.policy.budget.daily_cu_limit_decimal)
        now_iso = self.db.clock.now_iso()
        row = conn.execute("SELECT * FROM budget_days WHERE budget_date = ?", (budget_date,)).fetchone()
        if row is None:
            conn.execute(
                """
                INSERT INTO budget_days(
                    budget_date, timezone, base_limit_cu, approved_extra_cu,
                    estimated_used_cu, reserved_cu, updated_at
                ) VALUES (?, ?, ?, '0', '0', '0', ?)
                """,
                (budget_date, tz_name, base_str, now_iso),
            )
            row = conn.execute("SELECT * FROM budget_days WHERE budget_date = ?", (budget_date,)).fetchone()
        else:
            # Config reload updates base_limit_cu without wiping same-day consumption! (A21)
            if row["base_limit_cu"] != base_str:
                conn.execute(
                    "UPDATE budget_days SET base_limit_cu = ?, updated_at = ? WHERE budget_date = ?",
                    (base_str, now_iso, budget_date),
                )
                row = conn.execute("SELECT * FROM budget_days WHERE budget_date = ?", (budget_date,)).fetchone()
        return dict(row)

    def get_snapshot(self) -> dict[str, Any]:
        b_date, resets_at = self.current_budget_date()
        base_limit = self.config.policy.budget.daily_cu_limit_decimal
        approved_extra = Decimal("0")
        estimated_used = Decimal("0")
        reserved = Decimal("0")
        with self.db.read_conn() as conn:
            row = conn.execute("SELECT * FROM budget_days WHERE budget_date = ?", (b_date,)).fetchone()
            if row is not None:
                approved_extra = Decimal(row["approved_extra_cu"])
                estimated_used = Decimal(row["estimated_used_cu"])
                reserved = Decimal(row["reserved_cu"])
        remaining = max(Decimal("0"), base_limit + approved_extra - estimated_used - reserved)
        return {
            "budget_date": b_date,
            "timezone": self.config.policy.budget.timezone,
            "base_limit_cu": float(base_limit),
            "approved_extra_cu": float(approved_extra),
            "estimated_used_cu": float(estimated_used),
            "reserved_cu": float(reserved),
            "remaining_cu": float(remaining),
            "reserve_floor_cu": float(self.config.policy.budget.reserve_cu_decimal),
            "resets_at": resets_at,
        }

    def estimate_cu(self, accelerator: str, duration_s: int, rate_cu_h: Decimal | None = None) -> Decimal:
        acc_key = accelerator.upper()
        if acc_key not in DEFAULT_RATES_CU_H:
            for k in ("H100", "A100", "V6E1", "V5E1", "L4", "G4", "T4", "CPU"):
                if k in acc_key:
                    acc_key = k
                    break
        rate = rate_cu_h if rate_cu_h is not None else DEFAULT_RATES_CU_H.get(acc_key, Decimal("2.00"))
        hours = Decimal(duration_s) / Decimal("3600")
        return (rate * hours).quantize(Decimal("0.0001"))

    def reserve_for_allocation(
        self,
        *,
        target_id: str,
        accelerator: str,
        duration_s: int,
        account_balance_cu: Decimal,
        rate_cu_h: Decimal | None = None,
    ) -> Decimal:
        """Atomically lock daily budget reservation; prevents double-spend under concurrency (A21)."""
        need_cu = self.estimate_cu(accelerator, duration_s, rate_cu_h=rate_cu_h)
        b_date, _ = self.current_budget_date()
        reserve_floor = self.config.policy.budget.reserve_cu_decimal
        now_iso = self.db.clock.now_iso()

        with self.db.transaction() as conn:
            day = self._ensure_day_row(conn, b_date)
            base_limit = Decimal(day["base_limit_cu"])
            approved_extra = Decimal(day["approved_extra_cu"])
            used = Decimal(day["estimated_used_cu"])
            reserved = Decimal(day["reserved_cu"])

            daily_remaining = base_limit + approved_extra - used - reserved
            account_available = account_balance_cu - reserve_floor - reserved
            admissible = min(daily_remaining, account_available)

            if admissible < need_cu or daily_remaining <= Decimal("0") or account_available <= Decimal("0"):
                unreserved_daily = base_limit + approved_extra - used
                unreserved_account = account_balance_cu - reserve_floor
                temporarily_held = (
                    reserved > Decimal("0")
                    and unreserved_daily >= need_cu
                    and unreserved_account >= need_cu
                )
                raise AppError(
                    ErrorCode.BUDGET_LOW,
                    (
                        f"CU budget temporarily held by in-flight reservations "
                        f"(need={need_cu}, available_now={admissible}, reserved={reserved})"
                        if temporarily_held
                        else f"Insufficient CU budget (need={need_cu}, daily_remaining={daily_remaining}, "
                        f"account_available={account_available})"
                    ),
                    http_status=409,
                    retryable=temporarily_held,
                )

            res_id = f"bres_{secrets.token_hex(6)}"
            cur = conn.execute(
                """
                INSERT INTO budget_reservations(reservation_id, budget_date, target_id, amount_cu, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, 'ACTIVE', ?, ?)
                ON CONFLICT(target_id) DO UPDATE SET
                    reservation_id = excluded.reservation_id,
                    budget_date = excluded.budget_date,
                    amount_cu = excluded.amount_cu,
                    status = 'ACTIVE',
                    updated_at = excluded.updated_at
                WHERE budget_reservations.status != 'ACTIVE'
                """,
                (res_id, b_date, target_id, str(need_cu), now_iso, now_iso),
            )
            if cur.rowcount != 1:
                raise AppError(
                    ErrorCode.CONFLICT,
                    f"Budget reservation already active for target {target_id}",
                    http_status=409,
                )
            new_reserved = reserved + need_cu
            conn.execute(
                "UPDATE budget_days SET reserved_cu = ?, updated_at = ? WHERE budget_date = ?",
                (str(new_reserved), now_iso, b_date),
            )
        return need_cu

    def settle_reservation(
        self,
        *,
        target_id: str,
        actual_used_cu: Decimal,
        balance_drop_cu: Decimal = Decimal("0"),
    ) -> Decimal:
        """Settle reservation against max(estimated_interval, balance_drop) without double counting."""
        charged = max(actual_used_cu, balance_drop_cu, Decimal("0"))
        now_iso = self.db.clock.now_iso()
        with self.db.transaction() as conn:
            r = conn.execute(
                "SELECT * FROM budget_reservations WHERE target_id = ? AND status = 'ACTIVE'",
                (target_id,),
            ).fetchone()
            if r is None:
                return charged
            b_date = r["budget_date"]
            res_amt = Decimal(r["amount_cu"])
            day = self._ensure_day_row(conn, b_date)
            new_reserved = max(Decimal("0"), Decimal(day["reserved_cu"]) - res_amt)
            new_used = Decimal(day["estimated_used_cu"]) + charged
            conn.execute(
                "UPDATE budget_days SET reserved_cu = ?, estimated_used_cu = ?, updated_at = ? WHERE budget_date = ?",
                (str(new_reserved), str(new_used), now_iso, b_date),
            )
            conn.execute(
                "UPDATE budget_reservations SET status = 'SETTLED', updated_at = ? WHERE reservation_id = ?",
                (now_iso, r["reservation_id"]),
            )
        return charged

    def roll_reservation(
        self,
        *,
        target_id: str,
        accelerator: str,
        elapsed_since_last_s: int,
        next_slice_s: int,
        account_balance_cu: Decimal,
        balance_drop_delta_cu: Decimal = Decimal("0"),
    ) -> tuple[Decimal, Decimal]:
        """Settle elapsed slice into estimated_used_cu and lock the next rolling slice; raises BUDGET_LOW if exhausted."""
        charged_delta = max(
            self.estimate_cu(accelerator, max(0, elapsed_since_last_s)),
            balance_drop_delta_cu,
            Decimal("0"),
        )
        next_need = (
            self.estimate_cu(accelerator, next_slice_s) if next_slice_s > 0 else Decimal("0")
        )
        cur_date, _ = self.current_budget_date()
        reserve_floor = self.config.policy.budget.reserve_cu_decimal
        now_iso = self.db.clock.now_iso()
        exhausted_err: AppError | None = None
        next_lock = Decimal("0")

        with self.db.transaction() as conn:
            r = conn.execute(
                "SELECT * FROM budget_reservations WHERE target_id = ? AND status = 'ACTIVE'",
                (target_id,),
            ).fetchone()
            if r is None:
                return charged_delta, Decimal("0")

            old_date = r["budget_date"]
            old_amt = Decimal(r["amount_cu"])
            old_day = self._ensure_day_row(conn, old_date)
            old_new_reserved = max(Decimal("0"), Decimal(old_day["reserved_cu"]) - old_amt)
            old_new_used = Decimal(old_day["estimated_used_cu"]) + charged_delta
            conn.execute(
                "UPDATE budget_days SET reserved_cu = ?, estimated_used_cu = ?, updated_at = ? WHERE budget_date = ?",
                (str(old_new_reserved), str(old_new_used), now_iso, old_date),
            )

            cur_day = self._ensure_day_row(conn, cur_date)
            base_limit = Decimal(cur_day["base_limit_cu"])
            approved_extra = Decimal(cur_day["approved_extra_cu"])
            cur_used = Decimal(cur_day["estimated_used_cu"])
            cur_reserved = Decimal(cur_day["reserved_cu"])

            daily_remaining = base_limit + approved_extra - cur_used - cur_reserved
            account_available = account_balance_cu - reserve_floor - cur_reserved
            admissible = min(daily_remaining, account_available)

            if account_balance_cu <= reserve_floor or daily_remaining <= Decimal("0") or admissible <= Decimal("0"):
                conn.execute(
                    "UPDATE budget_reservations SET status = 'SETTLED', updated_at = ? WHERE reservation_id = ?",
                    (now_iso, r["reservation_id"]),
                )
                exhausted_err = AppError(
                    ErrorCode.BUDGET_LOW,
                    f"CU budget exhausted during execution (daily_remaining={daily_remaining}, "
                    f"account_balance={account_balance_cu}, reserve_floor={reserve_floor})",
                    http_status=409,
                    retryable=False,
                )
            else:
                next_lock = min(next_need, admissible)
                conn.execute(
                    "UPDATE budget_days SET reserved_cu = ?, updated_at = ? WHERE budget_date = ?",
                    (str(cur_reserved + next_lock), now_iso, cur_date),
                )
                conn.execute(
                    """
                    UPDATE budget_reservations
                    SET budget_date = ?, amount_cu = ?, updated_at = ?
                    WHERE reservation_id = ?
                    """,
                    (cur_date, str(next_lock), now_iso, r["reservation_id"]),
                )

        if exhausted_err is not None:
            raise exhausted_err
        return charged_delta, next_lock

    def apply_approved_grant(
        self,
        *,
        approval_id: str,
        budget_date: str,
        extra_cu: Decimal,
        reason: str,
        conn=None,
    ) -> None:
        """Apply a one-time Passkey-approved top-up strictly for the current budget_date (A21)."""
        cur_date, _ = self.current_budget_date()
        if budget_date != cur_date:
            raise AppError(
                ErrorCode.POLICY_DENIED,
                f"Budget grant for {budget_date} expired after day rollover (current: {cur_date})",
                http_status=409,
            )
        if extra_cu <= Decimal("0"):
            raise AppError(ErrorCode.INVALID_INPUT, "extra_cu must be positive", http_status=400)

        now_iso = self.db.clock.now_iso()

        def _apply(tx) -> None:
            existing = tx.execute(
                "SELECT 1 FROM budget_grants WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            if existing is not None:
                raise AppError(ErrorCode.CONFLICT, "Budget grant already applied", http_status=409)
            day = self._ensure_day_row(tx, budget_date)
            new_extra = Decimal(day["approved_extra_cu"]) + extra_cu
            tx.execute(
                "INSERT INTO budget_grants(approval_id, budget_date, extra_cu, reason, applied_at) VALUES (?, ?, ?, ?, ?)",
                (approval_id, budget_date, str(extra_cu), reason, now_iso),
            )
            tx.execute(
                "UPDATE budget_days SET approved_extra_cu = ?, updated_at = ? WHERE budget_date = ?",
                (str(new_extra), now_iso, budget_date),
            )

        if conn is not None:
            _apply(conn)
        else:
            with self.db.transaction() as tx:
                _apply(tx)
