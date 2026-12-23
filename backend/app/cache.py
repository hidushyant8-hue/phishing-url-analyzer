"""Redis-compatible cache interface with automatic in-memory TTL fallback."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any, Literal

logger = logging.getLogger(__name__)


class CacheService:
    """Async cache supporting Redis with seamless fallback to in-memory TTL dict."""

    def __init__(self, redis_url: str | None = None, default_ttl: int = 900) -> None:
        self._redis_url = redis_url
        self._default_ttl = max(1, int(default_ttl))
        self._redis_client: Any = None
        self._backend: Literal["redis", "memory"] = "memory"
        self._memory_store: dict[str, tuple[float, str]] = {}
        self._lock = asyncio.Lock()

    @property
    def backend(self) -> Literal["redis", "memory"]:
        return self._backend

    @property
    def ttl_seconds(self) -> int:
        return self._default_ttl

    async def connect(self) -> None:
        if not self._redis_url:
            self._backend = "memory"
            logger.info("Cache initialized using in-memory TTL fallback (TTL=%ds)", self._default_ttl)
            return

        try:
            import redis.asyncio as aioredis

            client = aioredis.from_url(
                self._redis_url,
                encoding="utf-8",
                decode_responses=True,
                socket_connect_timeout=2,
                socket_timeout=2,
            )
            await client.ping()
            self._redis_client = client
            self._backend = "redis"
            logger.info("Cache connected to Redis at %s (TTL=%ds)", self._redis_url, self._default_ttl)
        except Exception as exc:
            self._redis_client = None
            self._backend = "memory"
            logger.warning(
                "Redis unavailable (%s). Falling back to in-memory TTL cache (TTL=%ds).",
                exc,
                self._default_ttl,
            )

    async def close(self) -> None:
        if self._redis_client is not None:
            try:
                await self._redis_client.close()
            except Exception:
                pass
            self._redis_client = None

    async def get_json(self, key: str) -> dict[str, Any] | None:
        if self._backend == "redis" and self._redis_client is not None:
            try:
                raw = await self._redis_client.get(key)
                if raw:
                    return json.loads(raw)
                return None
            except Exception as exc:
                logger.warning("Redis GET failed (%s); switching to memory fallback", exc)
                self._backend = "memory"

        async with self._lock:
            entry = self._memory_store.get(key)
            if not entry:
                return None
            expires_at, payload = entry
            if time.monotonic() >= expires_at:
                del self._memory_store[key]
                return None
            return json.loads(payload)

    async def set_json(self, key: str, value: dict[str, Any], ttl: int | None = None) -> None:
        ttl_val = self._default_ttl if ttl is None else max(1, int(ttl))
        payload = json.dumps(value)

        if self._backend == "redis" and self._redis_client is not None:
            try:
                await self._redis_client.set(key, payload, ex=ttl_val)
                return
            except Exception as exc:
                logger.warning("Redis SET failed (%s); switching to memory fallback", exc)
                self._backend = "memory"

        async with self._lock:
            now = time.monotonic()
            # Opportunistic cleanup to keep memory bounded
            if len(self._memory_store) > 512:
                expired_keys = [k for k, (exp, _) in self._memory_store.items() if now >= exp]
                for k in expired_keys:
                    self._memory_store.pop(k, None)
            self._memory_store[key] = (now + ttl_val, payload)
