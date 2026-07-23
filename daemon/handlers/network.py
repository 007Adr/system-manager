"""Network topology RPC handlers."""
from __future__ import annotations

import threading
import time
from typing import Any, Dict, Optional

from daemon.handlers import ok, pop_actor

_CACHE_TTL_S = 20.0
_cache_lock = threading.Lock()
_cache_snapshot: Optional[Dict[str, Any]] = None
_cache_monotonic: float = 0.0


def topology_snapshot(params: Dict[str, Any]) -> Dict[str, Any]:
    """network.topology.snapshot — live LAN/VPN/Proxmox graph (short cache)."""
    global _cache_snapshot, _cache_monotonic

    pop_actor(params)
    max_lan_hosts = int(params.get('max_lan_hosts', 48))
    timeout = float(params.get('timeout', 12.0))
    ping_sweep = bool(params.get('ping_sweep', False))
    force = bool(params.get('force', False))

    now = time.monotonic()
    with _cache_lock:
        if (
            not force
            and _cache_snapshot is not None
            and (now - _cache_monotonic) < _CACHE_TTL_S
        ):
            return ok(_cache_snapshot)

    from modules.network.topology_snapshot import collect_topology_snapshot

    snapshot = collect_topology_snapshot(
        max_lan_hosts=max_lan_hosts,
        timeout=timeout,
        ping_sweep=ping_sweep,
        source='daemon',
    )

    with _cache_lock:
        _cache_snapshot = snapshot
        _cache_monotonic = time.monotonic()

    return ok(snapshot)


def register(dispatcher) -> None:
    dispatcher.register(
        'network.topology.snapshot',
        topology_snapshot,
        rate_limit=10,
        timeout=25.0,
    )
