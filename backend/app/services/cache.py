"""A short-lived cache for computed API responses.

Redis when REDIS_URL is set, otherwise (or while Redis is unreachable) an in-process
dictionary. Nothing stored here is needed for correctness, only to avoid recomputing.
"""
import json
import logging
import time
from typing import Any

import redis.asyncio as aioredis
from redis.exceptions import RedisError

from app.core.config import settings

logger = logging.getLogger(__name__)
_redis: aioredis.Redis | None = None
_memory: dict[str, tuple[float, str]] = {}
_MEMORY_LIMIT = 1000
# After a Redis error, use memory for a while instead of waiting on a dead server every request.
_RETRY_SECONDS = 60
_down_until = 0.0


def _failed(exc: Exception) -> None:
    global _down_until
    _down_until = time.monotonic() + _RETRY_SECONDS
    logger.warning("Redis unavailable, using the in-process cache for %ds: %s", _RETRY_SECONDS, exc)


def get_redis() -> aioredis.Redis | None:
    global _redis
    if time.monotonic() < _down_until:
        return None
    if _redis is None and settings.redis_url:
        _redis = aioredis.from_url(settings.redis_url, decode_responses=True,
                                   socket_connect_timeout=2, socket_timeout=2)
    return _redis


async def cache_get(key: str) -> Any | None:
    r = get_redis()
    if r is not None:
        try:
            val = await r.get(key)
            return json.loads(val) if val else None
        except (RedisError, OSError) as exc:
            _failed(exc)
    expires, val = _memory.get(key, (0.0, ""))
    if expires < time.monotonic():
        _memory.pop(key, None)
        return None
    return json.loads(val)


async def cache_set(key: str, value: Any, ttl: int = 300) -> None:
    val = json.dumps(value, default=str)
    r = get_redis()
    if r is not None:
        try:
            await r.set(key, val, ex=ttl)
            return
        except (RedisError, OSError) as exc:
            _failed(exc)
    if len(_memory) >= _MEMORY_LIMIT:
        now = time.monotonic()
        for stale in [k for k, (expires, _) in _memory.items() if expires < now] or list(_memory)[:100]:
            _memory.pop(stale, None)
    _memory[key] = (time.monotonic() + ttl, val)


async def cache_delete(key: str) -> None:
    _memory.pop(key, None)
    r = get_redis()
    if r is not None:
        try:
            await r.delete(key)
        except (RedisError, OSError) as exc:
            _failed(exc)
