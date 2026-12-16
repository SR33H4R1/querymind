"""Redis query-result caching with automatic in-memory LRU fallback.

When ``REDIS_URL`` is configured and reachable, responses are cached in Redis
with configurable TTL. If ``REDIS_URL`` is unset or Redis encounters a runtime
error, ``QueryCache`` seamlessly falls back to a thread-safe in-memory LRU
cache so local development and CI tests never fail on missing Redis.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from collections import OrderedDict
from functools import lru_cache
from typing import Any

import redis
from redis.exceptions import RedisError

from app.config import get_settings

logger = logging.getLogger(__name__)


class QueryCache:
    """Two-tier query cache: Redis primary with thread-safe in-memory LRU fallback."""

    def __init__(
        self,
        *,
        redis_url: str | None = None,
        ttl_seconds: int = 300,
        max_entries: int = 512,
        redis_client: Any | None = None,
    ) -> None:
        self.redis_url = redis_url
        self.ttl_seconds = max(1, int(ttl_seconds))
        self.max_entries = max(1, int(max_entries))

        self._lock = threading.Lock()
        self._memory: OrderedDict[str, tuple[float, str]] = OrderedDict()
        self._hits = 0
        self._misses = 0
        self._redis_errors = 0

        self._redis: Any | None = redis_client
        self._backend: str = "redis" if redis_client is not None else "memory"

        if self._redis is None and redis_url:
            self._connect_redis(redis_url)

    def _connect_redis(self, redis_url: str) -> None:
        try:
            client = redis.Redis.from_url(
                redis_url,
                decode_responses=True,
                socket_connect_timeout=1.0,
                socket_timeout=1.0,
            )
            client.ping()
            self._redis = client
            self._backend = "redis"
            logger.info("Connected to Redis query cache")
        except RedisError as exc:
            self._redis = None
            self._backend = "memory"
            self._redis_errors += 1
            logger.warning("Redis unavailable (%s); falling back to in-memory LRU cache", exc)

    @property
    def backend(self) -> str:
        return self._backend

    @staticmethod
    def make_key(namespace: str, value: str) -> str:
        normalized = " ".join(value.strip().lower().split())
        digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        return f"querymind:v1:{namespace}:{digest}"

    def _memory_get(self, key: str) -> dict[str, Any] | None:
        now = time.monotonic()
        with self._lock:
            entry = self._memory.get(key)
            if entry is None:
                return None
            expires_at, raw = entry
            if now >= expires_at:
                del self._memory[key]
                return None
            self._memory.move_to_end(key)
            return json.loads(raw)

    def _memory_set(self, key: str, raw: str, ttl: int) -> None:
        expires_at = time.monotonic() + ttl
        with self._lock:
            self._memory[key] = (expires_at, raw)
            self._memory.move_to_end(key)
            while len(self._memory) > self.max_entries:
                self._memory.popitem(last=False)

    def get(self, key: str) -> dict[str, Any] | None:
        if self._redis is not None:
            try:
                raw = self._redis.get(key)
                if raw is not None:
                    self._hits += 1
                    return json.loads(raw)
                self._misses += 1
                return None
            except RedisError as exc:
                self._redis_errors += 1
                self._backend = "memory"
                logger.warning("Redis GET failed (%s); falling back to memory cache", exc)

        value = self._memory_get(key)
        if value is not None:
            self._hits += 1
            return value
        self._misses += 1
        return None

    def set(self, key: str, value: dict[str, Any], ttl_seconds: int | None = None) -> None:
        ttl = max(1, int(ttl_seconds if ttl_seconds is not None else self.ttl_seconds))
        raw = json.dumps(value, default=str)

        if self._redis is not None:
            try:
                self._redis.setex(key, ttl, raw)
                self._backend = "redis"
                return
            except RedisError as exc:
                self._redis_errors += 1
                self._backend = "memory"
                logger.warning("Redis SETEX failed (%s); writing to memory fallback cache", exc)

        self._memory_set(key, raw, ttl)

    def invalidate(self, key: str) -> None:
        if self._redis is not None:
            try:
                self._redis.delete(key)
            except RedisError as exc:
                self._redis_errors += 1
                logger.warning("Redis DELETE failed (%s)", exc)
        with self._lock:
            self._memory.pop(key, None)

    def clear(self) -> None:
        if self._redis is not None:
            try:
                for key in self._redis.scan_iter(match="querymind:v1:*"):
                    self._redis.delete(key)
            except RedisError as exc:
                self._redis_errors += 1
                logger.warning("Redis clear failed (%s)", exc)
        with self._lock:
            self._memory.clear()
            self._hits = 0
            self._misses = 0

    def stats(self) -> dict[str, Any]:
        total = self._hits + self._misses
        hit_rate = round(self._hits / total, 4) if total > 0 else 0.0
        with self._lock:
            memory_entries = len(self._memory)
        return {
            "backend": self._backend,
            "hits": self._hits,
            "misses": self._misses,
            "hit_rate": hit_rate,
            "ttl_seconds": self.ttl_seconds,
            "memory_entries": memory_entries,
            "redis_errors": self._redis_errors,
        }


@lru_cache
def get_query_cache() -> QueryCache:
    settings = get_settings()
    return QueryCache(
        redis_url=settings.redis_url,
        ttl_seconds=settings.cache_ttl_seconds,
        max_entries=settings.cache_max_entries,
    )
