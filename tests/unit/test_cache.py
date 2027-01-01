"""Unit tests for InMemoryTTLCache invalidation, LRU eviction, and flush."""

from __future__ import annotations

import time

from app.cache import InMemoryTTLCache


def test_targeted_invalidations_and_flush() -> None:
    cache = InMemoryTTLCache(ttl_seconds=60, max_entries=100)
    cache.set("v1", "h1", "example.com", "example.com", {"verdict": "allow"})
    cache.set("v1", "h2", "sub.example.com", "example.com", {"verdict": "allow"})
    cache.set("v1", "h3", "a.b.example.com", "example.com", {"verdict": "allow"})
    cache.set("v1", "h4", "other.org", "other.org", {"verdict": "allow"})

    # Wildcard invalidates sub.example.com and a.b.example.com, NOT bare example.com or other.org.
    removed = cache.invalidate_wildcard_subdomain("example.com")
    assert removed == 2
    assert cache.get("v1", "h1") is not None
    assert cache.get("v1", "h2") is None
    assert cache.get("v1", "h3") is None
    assert cache.get("v1", "h4") is not None

    assert cache.invalidate_domain("example.com") == 1
    assert cache.get("v1", "h1") is None
    assert cache.get("v1", "h4") is not None

    cache.set("v1", "h5", "keep.net", "keep.net", {"verdict": "warn"})
    assert cache.invalidate_exact_url("h4") == 1
    assert cache.flush_all() == 1
    assert cache.get("v1", "h5") is None


def test_ttl_expiration_and_lru_bound() -> None:
    cache = InMemoryTTLCache(ttl_seconds=1, max_entries=2)
    cache.set("v1", "a", "a.com", "a.com", {"v": 1}, ttl_seconds=60)
    cache.set("v1", "b", "b.com", "b.com", {"v": 2}, ttl_seconds=60)
    cache.get("v1", "a")  # touch 'a' so 'b' is least recently used
    cache.set("v1", "c", "c.com", "c.com", {"v": 3}, ttl_seconds=60)
    assert cache.get("v1", "b") is None
    assert cache.get("v1", "a") is not None
    assert cache.get("v1", "c") is not None

    short_cache = InMemoryTTLCache(ttl_seconds=1, max_entries=10)
    short_cache.set("v1", "exp", "e.com", "e.com", {"v": 9}, ttl_seconds=1)
    assert short_cache.get("v1", "exp") is not None
    time.sleep(1.05)
    assert short_cache.get("v1", "exp") is None
