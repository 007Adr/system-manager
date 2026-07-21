"""Simple TTL cache with decorator support."""
import time
import functools
from typing import Any, Callable


class SimpleCache:
    def __init__(self, ttl: int = 60):
        self.ttl = ttl
        self._store: dict[str, tuple[Any, float]] = {}

    def get(self, key: str):
        entry = self._store.get(key)
        if not entry:
            return None
        value, ts = entry
        if time.time() - ts > self.ttl:
            try:
                del self._store[key]
            except KeyError:
                pass
            return None
        return value

    def set(self, key: str, value: Any):
        self._store[key] = (value, time.time())

    def delete(self, key: str):
        try:
            del self._store[key]
        except KeyError:
            pass

    def clear(self):
        self._store.clear()


# Module-level default cache
default_cache = SimpleCache()


def cached(ttl: int | None = None):
    """Decorator to cache function results with a per-function SimpleCache.

    Usage:
        @cached(ttl=30)
        def expensive(...):
            ...
    """
    def decorator(func: Callable):
        cache = SimpleCache(ttl if ttl is not None else 60)

        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            # Create a simple key based on args (repr) - suited for deterministic inputs
            key = f"{func.__module__}.{func.__name__}:{repr(args)}:{repr(kwargs)}"
            val = cache.get(key)
            if val is not None:
                return val
            res = func(*args, **kwargs)
            cache.set(key, res)
            return res

        # expose cache for manual invalidation
        wrapper._cache = cache
        return wrapper

    return decorator
