"""Unit tests for sliding-window rate limiter."""

from __future__ import annotations

from app.rate_limit import SlidingWindowRateLimiter


def test_rate_limiter_blocks_and_returns_retry_after() -> None:
    limiter = SlidingWindowRateLimiter(window_seconds=60.0)
    ok1, r1 = limiter.check("key:1", 2)
    ok2, r2 = limiter.check("key:1", 2)
    ok3, r3 = limiter.check("key:1", 2)
    assert (ok1, r1) == (True, 0)
    assert (ok2, r2) == (True, 0)
    assert ok3 is False
    assert 1 <= r3 <= 60

    # Separate bucket unaffected.
    other_ok, other_retry = limiter.check("key:2", 2)
    assert (other_ok, other_retry) == (True, 0)
