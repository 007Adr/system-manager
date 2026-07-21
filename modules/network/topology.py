"""Best-effort LAN/WAN topology tree: "this machine -> default gateway ->
LAN neighbors (from the ARP/neighbor cache)", plus the outbound WAN hop
chain beyond the gateway (from a bounded traceroute).

This intentionally does *not* attempt real L2/L3 topology discovery (no
switch-port mapping, no SNMP/LLDP/CDP, no active subnet-wide sweep) — it
is a pragmatic, always-available "what can I see from here" view built
purely from information the OS already has (routing table, ARP cache)
plus one short traceroute, mirroring the ARP-reading and MAC-OUI vendor
heuristics already used by ``modules/system/hypervisor.py`` rather than
re-implementing that parsing from scratch.

Qt-free: safe to call from anywhere, but ``scan_topology()`` does
blocking I/O (subprocess calls, DNS, a traceroute) and should only ever
be invoked from a background worker (``QThreadPool``), never the UI
thread.
"""
from __future__ import annotations

import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, List, Optional

from core.logging_config import get_logger
from modules.network.routing import list_routes
from modules.network.traceroute import traceroute
from modules.system.hypervisor import _read_arp_table, _vendor_for_mac

logger = get_logger(__name__)

# Public, well-known resolver used purely as a traceroute destination to
# reveal the WAN hop chain beyond the local gateway (no data is sent
# besides ordinary ICMP/UDP traceroute probes — same idea as the UDP
# stability analyzer's use of a public resolver as a generic endpoint).
_WAN_PROBE_TARGET = '1.1.1.1'
_WAN_MAX_HOPS = 3
_WAN_HOP_TIMEOUT = 0.5

_ROLE_LOCAL = 'local'
_ROLE_GATEWAY = 'gateway'
_ROLE_LAN_DEVICE = 'lan_device'
_ROLE_WAN_HOP = 'wan_hop'


def _run_with_deadline(fn: Callable[[], Any], timeout: float, default: Any = None) -> Any:
    """Run ``fn`` on a daemon thread and wait up to ``timeout`` seconds for
    it to finish, returning ``default`` on timeout (or on any exception).

    Used instead of ``concurrent.futures.ThreadPoolExecutor`` / raw socket
    timeouts because neither reliably bounds blocking calls on Windows —
    e.g. ``socket.gethostbyaddr()`` has been observed to ignore
    ``socket.setdefaulttimeout()`` entirely, and ``ThreadPoolExecutor``
    registers an ``atexit`` hook that joins its worker threads even after
    ``shutdown(wait=False)``, which would otherwise hang process/app exit
    on a still-running probe. A plain daemon thread has neither problem:
    if it's still running past the deadline we simply stop waiting and
    let it finish (or get reaped at process exit) in the background.
    """
    box: dict = {}

    def _target() -> None:
        try:
            box['value'] = fn()
        except Exception as exc:  # pragma: no cover - defensive
            box['error'] = exc

    thread = threading.Thread(target=_target, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        return default
    if 'error' in box:
        logger.debug('Background probe raised: %s', box['error'])
        return default
    return box.get('value', default)


@dataclass
class TopologyNode:
    ip: Optional[str]
    hostname: Optional[str]
    mac: Optional[str]
    vendor: Optional[str]
    role: str  # 'local' | 'gateway' | 'lan_device' | 'wan_hop'
    children: List['TopologyNode'] = field(default_factory=list)

    def count(self) -> int:
        """Total node count of this subtree (including self)."""
        return 1 + sum(child.count() for child in self.children)


def _local_ip_hint(gateway_ip: Optional[str]) -> Optional[str]:
    """Best-effort local IPv4 address for the interface that would be used
    to reach ``gateway_ip`` (or the internet). Uses the standard "connect
    a UDP socket, read back the chosen source address" trick — no packets
    are actually sent for a UDP connect()."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.5)
            sock.connect((gateway_ip or '8.8.8.8', 80))
            return sock.getsockname()[0]
    except OSError:
        logger.debug('Failed to derive local IP hint via UDP connect trick', exc_info=True)
        return None


def _resolve_hostname_once(ip: str, timeout: float = 0.6) -> Optional[str]:
    """Bounded reverse-DNS lookup for a single IP (gateway only — LAN
    neighbor hostnames are intentionally left unresolved to keep the scan
    fast, see ``scan_topology`` docstring)."""
    if not ip:
        return None

    def _lookup() -> Optional[str]:
        try:
            name, _, _ = socket.gethostbyaddr(ip)
            return name
        except (socket.herror, socket.gaierror, socket.timeout, OSError):
            return None

    return _run_with_deadline(_lookup, timeout, default=None)


def _is_noise_entry(ip: str, mac: Optional[str]) -> bool:
    """Filter out broadcast/multicast ARP entries (e.g. 255.255.255.255,
    the subnet broadcast, mDNS/SSDP multicast groups) — these are
    protocol artifacts, not actual LAN devices, and would otherwise
    clutter the tree with entries that don't correspond to any host."""
    if mac and mac.upper() in ('FF:FF:FF:FF:FF:FF',):
        return True
    if mac and mac.upper().startswith('01:00:5E'):  # IPv4 multicast OUI
        return True
    octets = ip.split('.')
    if len(octets) == 4:
        try:
            first = int(octets[0])
        except ValueError:
            first = -1
        if 224 <= first <= 239:  # multicast range
            return True
        if octets[-1] == '255':  # broadcast (subnet or limited)
            return True
    return False


def _default_gateway() -> Optional[str]:
    try:
        for route in list_routes():
            if route.destination in ('0.0.0.0', 'default') and route.gateway:
                return route.gateway
    except Exception:
        logger.debug('Failed to read routes for default gateway lookup', exc_info=True)
    return None


def _build_minimal_tree(local_ip: Optional[str], gateway_ip: Optional[str]) -> TopologyNode:
    """Fallback shape used whenever the richer scan can't complete in
    time or the ARP table is unreadable: just this machine and, if known,
    its default gateway."""
    root = TopologyNode(
        ip=local_ip, hostname=socket.gethostname(), mac=None, vendor=None,
        role=_ROLE_LOCAL, children=[],
    )
    if gateway_ip:
        root.children.append(TopologyNode(
            ip=gateway_ip, hostname=None, mac=None, vendor=None,
            role=_ROLE_GATEWAY, children=[],
        ))
    return root


def _scan_topology_impl(max_devices: int) -> TopologyNode:
    gateway_ip = _default_gateway()
    local_ip = _local_ip_hint(gateway_ip)

    root = TopologyNode(
        ip=local_ip, hostname=socket.gethostname(), mac=None, vendor=None,
        role=_ROLE_LOCAL, children=[],
    )

    try:
        arp_pairs = _read_arp_table()
    except Exception:
        logger.debug('ARP table read failed during topology scan', exc_info=True)
        arp_pairs = []

    arp_by_ip = {ip: mac for ip, mac in arp_pairs}

    if not gateway_ip:
        logger.info('No default gateway found; topology scan returning local node only')
        return root

    gateway_mac = arp_by_ip.get(gateway_ip)
    gateway_node = TopologyNode(
        ip=gateway_ip,
        hostname=_resolve_hostname_once(gateway_ip),
        mac=gateway_mac,
        vendor=_vendor_for_mac(gateway_mac) if gateway_mac else None,
        role=_ROLE_GATEWAY,
        children=[],
    )
    root.children.append(gateway_node)

    # LAN neighbors: everything else the OS's ARP/neighbor cache already
    # knows about (no active probing), excluding the gateway and this
    # machine itself. Capped to keep the tree/tab readable.
    lan_count = 0
    for ip, mac in arp_pairs:
        if lan_count >= max_devices:
            break
        if ip in (gateway_ip, local_ip):
            continue
        if _is_noise_entry(ip, mac):
            continue
        vendor = _vendor_for_mac(mac)
        gateway_node.children.append(TopologyNode(
            ip=ip, hostname=None, mac=mac, vendor=vendor,
            role=_ROLE_LAN_DEVICE, children=[],
        ))
        lan_count += 1

    # WAN hop chain beyond the gateway, from a short bounded traceroute —
    # this is the "+ traceroute" half of the device tree: it shows what's
    # upstream of the LAN, chained hop-by-hop under the gateway node.
    try:
        parent = gateway_node
        for hop in traceroute(
            _WAN_PROBE_TARGET, max_hops=_WAN_MAX_HOPS,
            timeout_per_hop=_WAN_HOP_TIMEOUT, resolve_dns=False,
        ):
            if hop.timed_out or not hop.ip or hop.ip == gateway_ip:
                continue
            hop_node = TopologyNode(
                ip=hop.ip, hostname=hop.hostname, mac=None, vendor=None,
                role=_ROLE_WAN_HOP, children=[],
            )
            parent.children.append(hop_node)
            parent = hop_node
    except Exception:
        logger.debug('WAN traceroute failed during topology scan; keeping LAN-only tree', exc_info=True)

    return root


def scan_topology(max_devices: int = 64, timeout: float = 12.0) -> TopologyNode:
    """Build a best-effort device tree: this machine -> default gateway ->
    LAN neighbors (from the ARP cache) plus the WAN hop chain beyond the
    gateway (from a short traceroute).

    Runs a few seconds' worth of blocking I/O (ARP read, reverse DNS,
    traceroute) — call from a background worker, never the GUI thread.
    Bounded by ``timeout`` seconds overall; if the scan can't finish in
    time, degrades gracefully to a minimal local+gateway tree rather than
    blocking the caller indefinitely.
    """
    start = time.monotonic()
    gateway_ip_hint = _default_gateway()
    local_ip_hint = _local_ip_hint(gateway_ip_hint)

    _sentinel = object()
    result = _run_with_deadline(lambda: _scan_topology_impl(max_devices), timeout, default=_sentinel)
    if result is _sentinel:
        logger.warning(
            'Topology scan exceeded %.1fs timeout; returning minimal tree',
            timeout,
        )
        return _build_minimal_tree(local_ip_hint, gateway_ip_hint)
    logger.debug('Topology scan finished in %.2fs', time.monotonic() - start)
    return result
