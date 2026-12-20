"""Sliding-window rate limiter keyed by principal, client IP, and route group."""

from __future__ import annotations

import math
from collections import deque
from threading import Lock

from gpu_agent_mcp.clock import Clock, SystemClock


class RateLimiter:
    def __init__(
        self,
        *,
        max_requests: int = 120,
        window_s: int = 60,
        clock: Clock | None = None,
    ) -> None:
        self.max_requests = max_requests
        self.window_s = window_s
        self.clock: Clock = clock or SystemClock()
        self._lock = Lock()
        self._buckets: dict[str, deque[float]] = {}

    def check(self, bucket_key: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_s)."""
        now_ts = self.clock.now().timestamp()
        cutoff = now_ts - self.window_s
        with self._lock:
            q = self._buckets.setdefault(bucket_key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                retry_after = max(1, math.ceil(q[0] + self.window_s - now_ts))
                return False, retry_after
            q.append(now_ts)
            return True, 0
