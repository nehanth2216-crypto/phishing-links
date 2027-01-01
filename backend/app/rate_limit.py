"""Thread-safe sliding-window rate limiter returning Retry-After seconds."""

from __future__ import annotations

from collections import deque
import math
import threading
import time


class SlidingWindowRateLimiter:
    """In-memory per-bucket sliding-window rate limiter."""

    def __init__(self, window_seconds: float = 60.0) -> None:
        self._window = float(window_seconds)
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def check(self, bucket_key: str, limit: int) -> tuple[bool, int]:
        """Record one attempt if within ``limit``.

        Returns ``(allowed, retry_after_seconds)``.
        """
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            dq = self._buckets.get(bucket_key)
            if dq is None:
                dq = deque()
                self._buckets[bucket_key] = dq
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                retry_after = max(1, int(math.ceil(self._window - (now - dq[0]))))
                return False, retry_after
            dq.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()
