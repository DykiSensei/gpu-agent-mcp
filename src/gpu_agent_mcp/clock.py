"""Time abstraction for deterministic scheduling, budget, and expiry tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Protocol


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def format_rfc3339(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_rfc3339(value: str) -> datetime:
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class Clock(Protocol):
    def now(self) -> datetime:
        """Return current UTC datetime."""
        ...

    def now_iso(self) -> str:
        """Return current UTC RFC 3339 timestamp."""
        ...


class SystemClock:
    def now(self) -> datetime:
        return utc_now()

    def now_iso(self) -> str:
        return format_rfc3339(self.now())


class FakeClock:
    def __init__(self, initial: datetime | str | None = None) -> None:
        if initial is None:
            self._now = datetime(2026, 12, 20, 0, 0, 0, tzinfo=timezone.utc)
        elif isinstance(initial, str):
            self._now = parse_rfc3339(initial)
        else:
            self._now = initial.astimezone(timezone.utc)

    def now(self) -> datetime:
        return self._now

    def now_iso(self) -> str:
        return format_rfc3339(self._now)

    def advance(self, *, seconds: float = 0, minutes: float = 0, hours: float = 0) -> datetime:
        self._now = self._now + timedelta(seconds=seconds, minutes=minutes, hours=hours)
        return self._now

    def set(self, dt: datetime | str) -> None:
        self._now = parse_rfc3339(dt) if isinstance(dt, str) else dt.astimezone(timezone.utc)
