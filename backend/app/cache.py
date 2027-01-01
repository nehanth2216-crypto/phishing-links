"""Verdict cache protocol with InMemoryTTLCache default and optional RedisCache.

Supports targeted invalidation by exact URL, exact host, wildcard subdomain
(``*.example.com``), and full flush on model activation or rollback.
"""

from __future__ import annotations

from collections import OrderedDict
import json
import threading
import time
from typing import Any, Protocol


class VerdictCache(Protocol):
    backend_name: str

    def get(self, model_version: str, url_sha256: str) -> dict[str, Any] | None: ...

    def set(
        self,
        model_version: str,
        url_sha256: str,
        host: str,
        registrable_domain: str,
        payload: dict[str, Any],
        ttl_seconds: int | None = None,
    ) -> None: ...

    def invalidate_exact_url(self, url_sha256: str) -> int: ...

    def invalidate_domain(self, host: str) -> int: ...

    def invalidate_wildcard_subdomain(self, base_domain: str) -> int: ...

    def flush_all(self) -> int: ...

    def stats(self) -> dict[str, Any]: ...


def _make_key(model_version: str, url_sha256: str) -> str:
    return f"plc:verdict:{model_version}:{url_sha256}"


class InMemoryTTLCache:
    """Thread-safe LRU + monotonic TTL cache with secondary invalidation indexes."""

    backend_name = "memory"

    def __init__(self, ttl_seconds: int = 300, max_entries: int = 10000) -> None:
        self._ttl = int(ttl_seconds)
        self._max_entries = int(max_entries)
        self._lock = threading.RLock()
        # key -> (expires_at, url_sha256, host, reg_domain, payload)
        self._store: OrderedDict[str, tuple[float, str, str, str, dict[str, Any]]] = OrderedDict()
        self._by_url_hash: dict[str, set[str]] = {}
        self._by_host: dict[str, set[str]] = {}
        self._by_suffix: dict[str, set[str]] = {}

    def _remove_key_locked(self, key: str) -> bool:
        entry = self._store.pop(key, None)
        if entry is None:
            return False
        _, url_sha, host, reg_domain, _ = entry
        for idx_map, idx_key in (
            (self._by_url_hash, url_sha),
            (self._by_host, host),
            (self._by_suffix, reg_domain),
        ):
            keys = idx_map.get(idx_key)
            if keys is not None:
                keys.discard(key)
                if not keys:
                    del idx_map[idx_key]
        return True

    def _evict_expired_locked(self, now: float) -> None:
        expired = [k for k, v in self._store.items() if v[0] <= now]
        for k in expired:
            self._remove_key_locked(k)

    def get(self, model_version: str, url_sha256: str) -> dict[str, Any] | None:
        key = _make_key(model_version, url_sha256)
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return None
            if entry[0] <= now:
                self._remove_key_locked(key)
                return None
            self._store.move_to_end(key)
            return dict(entry[4])

    def set(
        self,
        model_version: str,
        url_sha256: str,
        host: str,
        registrable_domain: str,
        payload: dict[str, Any],
        ttl_seconds: int | None = None,
    ) -> None:
        key = _make_key(model_version, url_sha256)
        ttl = self._ttl if ttl_seconds is None else int(ttl_seconds)
        expires_at = time.monotonic() + max(1, ttl)
        host_l = host.lower()
        reg_l = registrable_domain.lower()

        with self._lock:
            if key in self._store:
                self._remove_key_locked(key)
            self._store[key] = (expires_at, url_sha256, host_l, reg_l, dict(payload))
            self._by_url_hash.setdefault(url_sha256, set()).add(key)
            self._by_host.setdefault(host_l, set()).add(key)
            self._by_suffix.setdefault(reg_l, set()).add(key)
            while len(self._store) > self._max_entries:
                oldest_key = next(iter(self._store))
                self._remove_key_locked(oldest_key)

    def invalidate_exact_url(self, url_sha256: str) -> int:
        with self._lock:
            keys = list(self._by_url_hash.get(url_sha256, ()))
            return sum(1 for k in keys if self._remove_key_locked(k))

    def invalidate_domain(self, host: str) -> int:
        host_l = host.lower()
        with self._lock:
            keys = list(self._by_host.get(host_l, ()))
            return sum(1 for k in keys if self._remove_key_locked(k))

    def invalidate_wildcard_subdomain(self, base_domain: str) -> int:
        suffix = f".{base_domain.lower().lstrip('*.')}"
        with self._lock:
            matching_hosts = [h for h in self._by_host if h.endswith(suffix)]
            removed = 0
            for host in matching_hosts:
                for key in list(self._by_host.get(host, ())):
                    if self._remove_key_locked(key):
                        removed += 1
            return removed

    def flush_all(self) -> int:
        with self._lock:
            count = len(self._store)
            self._store.clear()
            self._by_url_hash.clear()
            self._by_host.clear()
            self._by_suffix.clear()
            return count

    def stats(self) -> dict[str, Any]:
        with self._lock:
            self._evict_expired_locked(time.monotonic())
            return {"backend": self.backend_name, "entries": len(self._store), "ttl_seconds": self._ttl}


class RedisCache:
    """Optional Redis-backed verdict cache selected via ``REDIS_URL``."""

    backend_name = "redis"

    def __init__(self, redis_url: str, ttl_seconds: int = 300) -> None:
        import redis  # lazy optional dependency

        self._client = redis.Redis.from_url(redis_url, decode_responses=True, socket_timeout=2.0)
        self._ttl = int(ttl_seconds)

    def get(self, model_version: str, url_sha256: str) -> dict[str, Any] | None:
        raw = self._client.get(_make_key(model_version, url_sha256))
        if not raw:
            return None
        return json.loads(raw)

    def set(
        self,
        model_version: str,
        url_sha256: str,
        host: str,
        registrable_domain: str,
        payload: dict[str, Any],
        ttl_seconds: int | None = None,
    ) -> None:
        key = _make_key(model_version, url_sha256)
        ttl = self._ttl if ttl_seconds is None else int(ttl_seconds)
        host_l = host.lower()
        idx_url = f"plc:idx:url:{url_sha256}"
        idx_host = f"plc:idx:host:{host_l}"
        pipe = self._client.pipeline()
        pipe.setex(key, max(1, ttl), json.dumps(payload))
        pipe.sadd(idx_url, key)
        pipe.expire(idx_url, max(60, ttl))
        pipe.sadd(idx_host, key)
        pipe.expire(idx_host, max(60, ttl))
        pipe.execute()

    def _delete_from_index(self, idx_key: str) -> int:
        keys = list(self._client.smembers(idx_key))
        pipe = self._client.pipeline()
        if keys:
            pipe.delete(*keys)
        pipe.delete(idx_key)
        pipe.execute()
        return len(keys)

    def invalidate_exact_url(self, url_sha256: str) -> int:
        return self._delete_from_index(f"plc:idx:url:{url_sha256}")

    def invalidate_domain(self, host: str) -> int:
        return self._delete_from_index(f"plc:idx:host:{host.lower()}")

    def invalidate_wildcard_subdomain(self, base_domain: str) -> int:
        suffix = f".{base_domain.lower().lstrip('*.')}"
        removed = 0
        for idx_key in self._client.scan_iter(match=f"plc:idx:host:*{suffix}"):
            removed += self._delete_from_index(idx_key)
        return removed

    def flush_all(self) -> int:
        removed = 0
        for key in self._client.scan_iter(match="plc:*"):
            self._client.delete(key)
            removed += 1
        return removed

    def stats(self) -> dict[str, Any]:
        return {"backend": self.backend_name, "ttl_seconds": self._ttl}


def build_cache(redis_url: str, ttl_seconds: int, max_entries: int) -> VerdictCache:
    if redis_url.strip():
        return RedisCache(redis_url.strip(), ttl_seconds=ttl_seconds)
    return InMemoryTTLCache(ttl_seconds=ttl_seconds, max_entries=max_entries)
