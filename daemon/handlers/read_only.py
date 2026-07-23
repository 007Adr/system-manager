"""Read-only / health RPC handlers."""
from __future__ import annotations

import time
from typing import Any, Dict

from daemon.handlers import ok


def health_ping(params: Dict[str, Any]) -> Dict[str, Any]:
    """system.health.ping — connectivity check."""
    return ok({
        'pong': True,
        'ts': time.time(),
        'echo': params.get('echo'),
    })


def register(dispatcher) -> None:
    dispatcher.register('system.health.ping', health_ping, rate_limit=120, timeout=5.0)
