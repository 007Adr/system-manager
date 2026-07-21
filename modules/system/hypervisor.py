"""Local infrastructure detection: critical services + LAN hypervisor scan.

Two independent capabilities, both best-effort and safe to call from a
background worker:

1. ``detect_local_services()`` — cross-references listening ports with
   process names/known port numbers to flag critical local services
   (web servers, databases, remote-access daemons, hypervisor management
   agents, container runtimes).
2. ``scan_lan_for_hypervisors()`` — enumerates the local ARP/neighbor
   table and matches MAC OUID prefixes against known virtualization
   vendors (VMware, VirtualBox, Xen, QEMU/KVM, Hyper-V, Proxmox), then
   probes common hypervisor management ports (bounded, short-timeout
   connect scan) to flag likely management endpoints.
"""
from __future__ import annotations

import concurrent.futures
import re
import socket
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import psutil

from core.logging_config import get_logger
from modules.network.routing import list_routes
from modules.security.classification import PROCESS_SIGNATURES, PORT_SIGNATURES, classify
from modules.security.ports import list_listening_ports

logger = get_logger(__name__)


@dataclass
class LocalService:
    category: str          # 'web', 'database', 'remote_access', 'hypervisor', 'container'
    name: str               # human-friendly label
    process_name: str
    pid: Optional[int]
    port: Optional[int]
    protocol: str


@dataclass
class LanHost:
    ip: str
    mac: Optional[str]
    vendor_hint: Optional[str] = None
    is_hypervisor_hint: bool = False
    open_mgmt_ports: List[int] = field(default_factory=list)


# --- known signatures ---------------------------------------------------
# Process-name and port-number heuristics now live in
# modules/security/classification.py (shared with the Security view's
# category filters). Local aliases kept for readability in this module.
_PROCESS_SIGNATURES = PROCESS_SIGNATURES
_PORT_SIGNATURES = PORT_SIGNATURES

# MAC OUI prefixes (first 3 octets, upper-case, colon separated) for known
# hypervisor / virtualization vendors. Not exhaustive, but covers the
# overwhelming majority of home-lab and small-business setups.
_HYPERVISOR_OUI: Dict[str, str] = {
    '00:05:69': 'VMware',
    '00:0C:29': 'VMware',
    '00:1C:14': 'VMware',
    '00:50:56': 'VMware',
    '08:00:27': 'VirtualBox',
    '0A:00:27': 'VirtualBox',
    '00:16:3E': 'Xen',
    '52:54:00': 'QEMU/KVM (souvent Proxmox VE)',
    '00:15:5D': 'Microsoft Hyper-V',
    '00:1D:D8': 'Microsoft Hyper-V',
}

_HYPERVISOR_MGMT_PORTS = (8006, 443, 902, 5900, 22)


def detect_local_services() -> List[LocalService]:
    """Cross-reference listening ports with running processes to flag
    critical local services (web/db/remote-access/hypervisor/container)."""
    services: List[LocalService] = []
    try:
        ports = list_listening_ports()
    except Exception:
        logger.exception('Failed to enumerate listening ports for service detection')
        ports = []

    seen: set = set()
    for p in ports:
        proc_name = (p.process_name or '').lower()
        match: Optional[Tuple[str, str]] = None
        for sig, info in _PROCESS_SIGNATURES.items():
            if sig in proc_name:
                match = info
                break
        if match is None and p.local_port in _PORT_SIGNATURES:
            match = _PORT_SIGNATURES[p.local_port]
        if match is None:
            continue
        category, label = match
        key = (category, label, p.local_port, p.pid)
        if key in seen:
            continue
        seen.add(key)
        services.append(LocalService(
            category=category,
            name=label,
            process_name=p.process_name or 'Inconnu',
            pid=p.pid,
            port=p.local_port,
            protocol=p.protocol,
        ))

    # Some hypervisor/container daemons run without necessarily binding a
    # TCP port we scanned (e.g. Hyper-V's vmms.exe uses RPC), so also check
    # the running process list directly to avoid missing them.
    try:
        for proc in psutil.process_iter(['pid', 'name']):
            name = (proc.info.get('name') or '').lower()
            for sig, info in _PROCESS_SIGNATURES.items():
                if sig in name and info[0] in ('hypervisor', 'container'):
                    category, label = info
                    key = (category, label, None, proc.info.get('pid'))
                    if key in seen:
                        continue
                    seen.add(key)
                    services.append(LocalService(
                        category=category,
                        name=label,
                        process_name=proc.info.get('name') or 'Inconnu',
                        pid=proc.info.get('pid'),
                        port=None,
                        protocol='N/A',
                    ))
    except (psutil.Error, OSError):
        logger.debug('Process-based hypervisor/container detection failed', exc_info=True)

    return services


# --- LAN scan ----------------------------------------------------------------

_ARP_LINE_WIN_RE = re.compile(r'^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+\w+', re.MULTILINE)
_ARP_LINE_UNIX_RE = re.compile(r'\(([\d.]+)\)\s+at\s+([0-9a-fA-F:]{17})', re.MULTILINE)
_IP_NEIGH_RE = re.compile(r'^(\d+\.\d+\.\d+\.\d+)\s+.*?lladdr\s+([0-9a-fA-F:]{17})', re.MULTILINE)


def _read_arp_table() -> List[Tuple[str, str]]:
    """Return [(ip, mac)] from the OS ARP/neighbor cache (no active probing,
    so this only reflects hosts already contacted recently)."""
    pairs: List[Tuple[str, str]] = []
    try:
        if sys.platform.startswith('win'):
            proc = subprocess.run(['arp', '-a'], capture_output=True, text=True,
                                   encoding='utf-8', errors='ignore', timeout=4)
            for ip, mac in _ARP_LINE_WIN_RE.findall(proc.stdout or ''):
                pairs.append((ip, mac.replace('-', ':').upper()))
        else:
            proc = subprocess.run(['ip', 'neigh'], capture_output=True, text=True,
                                   encoding='utf-8', errors='ignore', timeout=4)
            out = proc.stdout or ''
            for ip, mac in _IP_NEIGH_RE.findall(out):
                pairs.append((ip, mac.upper()))
            if not pairs:
                proc = subprocess.run(['arp', '-n'], capture_output=True, text=True,
                                       encoding='utf-8', errors='ignore', timeout=4)
                for ip, mac in _ARP_LINE_UNIX_RE.findall(proc.stdout or ''):
                    pairs.append((ip, mac.upper()))
    except (OSError, subprocess.SubprocessError):
        logger.debug('Failed to read ARP/neighbor table', exc_info=True)
    return pairs


def _vendor_for_mac(mac: str) -> Optional[str]:
    if not mac or len(mac) < 8:
        return None
    prefix = mac[:8].upper()
    return _HYPERVISOR_OUI.get(prefix)


def _probe_mgmt_ports(ip: str, ports: Tuple[int, ...] = _HYPERVISOR_MGMT_PORTS, timeout: float = 0.4) -> List[int]:
    open_ports: List[int] = []
    for port in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                if sock.connect_ex((ip, port)) == 0:
                    open_ports.append(port)
        except OSError:
            continue
    return open_ports


def _local_subnet_hint() -> Optional[str]:
    """Best-effort /24 subnet base derived from the default route's gateway
    (e.g. '192.168.1'), used only to bound an eventual active ping sweep."""
    try:
        for route in list_routes():
            if route.destination in ('0.0.0.0', 'default') and route.gateway:
                parts = route.gateway.split('.')
                if len(parts) == 4:
                    return '.'.join(parts[:3])
    except Exception:
        logger.debug('Failed to derive local subnet hint from routes', exc_info=True)
    return None


def scan_lan_for_hypervisors(probe_mgmt_ports: bool = True, max_workers: int = 32) -> List[LanHost]:
    """Enumerate ARP-known LAN hosts and flag likely hypervisor/virtual
    nodes via MAC OUI vendor matching, optionally confirming with a quick
    bounded connect-scan of common hypervisor management ports.

    This intentionally does *not* perform an active subnet-wide ping
    sweep by default (that would be a much noisier, slower operation);
    it enriches whatever the OS's ARP/neighbor cache already knows about,
    which is populated by ordinary LAN traffic.
    """
    hosts: List[LanHost] = []
    arp_pairs = _read_arp_table()
    if not arp_pairs:
        logger.info('ARP/neighbor table empty or unavailable; no LAN hosts to analyze')
        return hosts

    candidates: List[LanHost] = []
    for ip, mac in arp_pairs:
        vendor = _vendor_for_mac(mac)
        candidates.append(LanHost(ip=ip, mac=mac, vendor_hint=vendor, is_hypervisor_hint=vendor is not None))

    if probe_mgmt_ports and candidates:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            future_to_host = {pool.submit(_probe_mgmt_ports, host.ip): host for host in candidates}
            for future in concurrent.futures.as_completed(future_to_host):
                host = future_to_host[future]
                try:
                    host.open_mgmt_ports = future.result()
                except Exception:
                    host.open_mgmt_ports = []
                if host.open_mgmt_ports:
                    host.is_hypervisor_hint = True

    # Surface likely hypervisor/virtual hosts first, ordinary hosts after.
    candidates.sort(key=lambda h: not h.is_hypervisor_hint)
    return candidates
