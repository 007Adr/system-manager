"""RPC method registry and dispatch."""
from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import asdict, is_dataclass
from typing import Any, Callable, Deque, Dict, Optional, Tuple

from core.logging_config import get_logger
from daemon.protocol import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    METHOD_NOT_FOUND,
    RATE_LIMITED,
    TIMEOUT,
    RpcError,
)

logger = get_logger(__name__)

Handler = Callable[[Dict[str, Any]], Any]


def _to_jsonable(value: Any) -> Any:
    if is_dataclass(value) and not isinstance(value, type):
        return asdict(value)
    if isinstance(value, dict):
        return {str(k): _to_jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_to_jsonable(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if hasattr(value, '__dict__'):
        return {k: _to_jsonable(v) for k, v in vars(value).items() if not k.startswith('_')}
    return str(value)


class RateLimiter:
    """Simple per-method sliding-window rate limiter (phase 4)."""

    def __init__(self, default_limit: int = 60, window_seconds: float = 60.0):
        self.default_limit = default_limit
        self.window_seconds = window_seconds
        self._limits: Dict[str, int] = {}
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)

    def set_limit(self, method: str, limit: int) -> None:
        self._limits[method] = max(1, int(limit))

    def check(self, method: str) -> None:
        limit = self._limits.get(method, self.default_limit)
        now = time.monotonic()
        bucket = self._hits[method]
        cutoff = now - self.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= limit:
            raise RpcError(
                RATE_LIMITED,
                f'Rate limit exceeded for {method} ({limit}/{int(self.window_seconds)}s)',
            )
        bucket.append(now)


class Dispatcher:
    def __init__(
        self,
        rate_limiter: Optional[RateLimiter] = None,
        default_timeout: float = 120.0,
    ):
        self._handlers: Dict[str, Handler] = {}
        self._timeouts: Dict[str, float] = {}
        self.rate_limiter = rate_limiter or RateLimiter()
        self.default_timeout = default_timeout

    def register(
        self,
        method: str,
        handler: Handler,
        *,
        rate_limit: Optional[int] = None,
        timeout: Optional[float] = None,
    ) -> None:
        self._handlers[method] = handler
        if rate_limit is not None:
            self.rate_limiter.set_limit(method, rate_limit)
        if timeout is not None:
            self._timeouts[method] = float(timeout)

    def has(self, method: str) -> bool:
        return method in self._handlers

    def methods(self) -> Tuple[str, ...]:
        return tuple(sorted(self._handlers))

    def dispatch(self, method: str, params: Dict[str, Any], actor: Optional[str] = None) -> Any:
        handler = self._handlers.get(method)
        if handler is None:
            raise RpcError(METHOD_NOT_FOUND, f'Method not found: {method}')
        self.rate_limiter.check(method)
        # actor is available for future RBAC; attach for audit-aware handlers
        if actor and 'actor' not in params:
            params = dict(params)
            params['__actor'] = actor
        timeout = self._timeouts.get(method, self.default_timeout)
        start = time.monotonic()
        try:
            result = handler(params)
        except RpcError:
            raise
        except TypeError as exc:
            raise RpcError(INVALID_PARAMS, str(exc)) from exc
        except Exception as exc:
            logger.exception('Handler %s failed', method)
            raise RpcError(INTERNAL_ERROR, f'Internal error: {exc}') from exc
        elapsed = time.monotonic() - start
        if elapsed > timeout:
            # Soft timeout: handler already finished; surface for audit.
            logger.warning('Handler %s exceeded timeout (%.1fs > %.1fs)', method, elapsed, timeout)
            raise RpcError(TIMEOUT, f'Handler exceeded timeout ({timeout:.0f}s)')
        return _to_jsonable(result)
