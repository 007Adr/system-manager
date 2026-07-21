"""Network interfaces enumeration using psutil plus deeper system probes.

Provides list_interfaces() returning dataclasses with name, is_up, mac, ipv4, ipv6, speed_mbps, mtu,
plus flags: is_virtual, is_bridge, is_vpn, type_hint, real-time bandwidth, and VPN tunnel diagnostics
(endpoint / last handshake / routed IP ranges).

Deep probes:
 - Linux: /sys/class/net, 'wg' presence, bridge directories
 - Windows: PowerShell Get-NetAdapter enrichment

All probes are best-effort and fail silently (with debug-level logging) falling back to psutil data.
"""
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
import psutil
import socket
import sys
import os
import subprocess
import json
import threading
import time

from core.logging_config import get_logger

logger = get_logger(__name__)


@dataclass
class NetInterface:
    name: str
    is_up: bool
    mac: Optional[str]
    ipv4: List[str]
    ipv6: List[str]
    speed_mbps: Optional[int]
    mtu: Optional[int]
    is_virtual: bool
    is_bridge: bool = False
    is_vpn: bool = False
    type_hint: Optional[str] = None
    upload_bps: Optional[float] = None
    download_bps: Optional[float] = None
    vpn_endpoint: Optional[str] = None
    vpn_last_handshake_secs: Optional[float] = None
    vpn_routed_ips: List[str] = field(default_factory=list)


def _is_virtual_by_name(name: str) -> bool:
    lowered = name.lower()
    virtual_prefixes = ('veth', 'docker', 'br-', 'virbr', 'vmnet', 'vboxnet', 'tap', 'tun', 'wg', 'lo', 'loopback', 'hyperv', 'virtual', 'vethernet')
    for p in virtual_prefixes:
        if lowered.startswith(p) or p in lowered:
            return True
    return False


# Generic, OS-agnostic name patterns for VPN / ZTNA / tunnel interfaces.
# Applied on top of the platform-specific probes below so tunnels are still
# flagged even if `wg`/PowerShell probes are unavailable (e.g. missing
# binaries, restricted permissions, or a platform we don't deep-probe).
_VPN_NAME_TOKENS = ('wg', 'tun', 'tap', 'wireguard', 'openvpn', 'ipsec', 'tailscale', 'zerotier', 'twingate', 'ztna', 'nordvpn', 'protonvpn', 'expressvpn')
_HYPERV_NAME_TOKENS = ('vethernet', 'hyper-v', 'hyperv')


def _tunnel_hint_from_name(name: str) -> Optional[str]:
    """Best-effort VPN/tunnel/hypervisor hint purely from the interface name,
    used as a fallback/complement to the platform-specific deep probes."""
    lowered = name.lower()
    for token in _VPN_NAME_TOKENS:
        if token in lowered:
            return token
    for token in _HYPERV_NAME_TOKENS:
        if token in lowered:
            return 'hyper-v'
    return None


# --- bandwidth tracking ---

class BandwidthTracker:
    """Stateful per-interface upload/download rate calculator.

    Keeps the previous ``psutil.net_io_counters(pernic=True)`` snapshot and
    derives bytes/sec deltas on each call to :meth:`sample`. Thread-safe so
    it can be polled from a background worker on a timer without races.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last_counters: Dict[str, Tuple[int, int]] = {}
        self._last_time: Optional[float] = None

    def sample(self) -> Dict[str, Tuple[Optional[float], Optional[float]]]:
        """Return ``{iface_name: (upload_bps, download_bps)}`` for this call.

        Rates are ``None`` on the very first sample (no prior snapshot yet).
        """
        now = time.time()
        try:
            counters = psutil.net_io_counters(pernic=True)
        except (OSError, ValueError):
            logger.debug('net_io_counters(pernic=True) failed', exc_info=True)
            return {}

        rates: Dict[str, Tuple[Optional[float], Optional[float]]] = {}
        with self._lock:
            dt = (now - self._last_time) if self._last_time is not None else None
            for name, counter in counters.items():
                sent, recv = counter.bytes_sent, counter.bytes_recv
                prev = self._last_counters.get(name)
                if prev is not None and dt and dt > 0:
                    prev_sent, prev_recv = prev
                    upload_bps = max(0.0, (sent - prev_sent) / dt)
                    download_bps = max(0.0, (recv - prev_recv) / dt)
                    rates[name] = (upload_bps, download_bps)
                else:
                    rates[name] = (None, None)
                self._last_counters[name] = (sent, recv)
            self._last_time = now
        return rates


_bandwidth_tracker = BandwidthTracker()


def get_bandwidth_tracker() -> BandwidthTracker:
    """Return the process-wide singleton bandwidth tracker."""
    return _bandwidth_tracker


# --- platform-specific probes ---

def _probe_linux_sysfs(iface: str) -> dict:
    info = {}
    try:
        base = f"/sys/class/net/{iface}"
        # bridge detection
        info['is_bridge'] = os.path.exists(os.path.join(base, 'bridge'))
        # check if wireless
        info['is_wireless'] = os.path.exists(os.path.join(base, 'wireless'))
        # check if wireguard
        if os.path.exists('/sys/class/net'):
            # wg interfaces often have 'wireguard' directory or name starting with wg
            info['is_wireguard'] = os.path.exists(os.path.join(base, 'wireguard')) or iface.startswith('wg')
        else:
            info['is_wireguard'] = False
        # check if device is virtual by type file
        try:
            with open(os.path.join(base, 'type'), 'r') as f:
                # 1 = Ethernet, 772 = loopback? 512?? treat non-1 as maybe virtual
                t = f.read().strip()
                info['link_type'] = t
        except Exception:
            info['link_type'] = None
    except Exception:
        pass
    return info


def _probe_linux_wireguard() -> List[str]:
    # try 'wg show interfaces'
    try:
        proc = subprocess.run(['wg', 'show', 'interfaces'], capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=2)
        out = proc.stdout.strip()
        if out:
            return [s for s in out.split() if s]
    except (OSError, subprocess.SubprocessError):
        logger.debug("'wg show interfaces' unavailable", exc_info=True)
    return []


@dataclass
class WireguardTunnelInfo:
    endpoint: Optional[str] = None
    latest_handshake_secs: Optional[float] = None
    allowed_ips: List[str] = field(default_factory=list)


def _probe_wireguard_dump() -> Dict[str, WireguardTunnelInfo]:
    """Best-effort parse of `wg show all dump` for tunnel diagnostics
    (remote endpoint, last handshake age, routed/allowed IP ranges).
    Returns {} if the `wg` binary is unavailable or unauthorized (common
    on Windows without WireGuard's CLI companion installed)."""
    mapping: Dict[str, WireguardTunnelInfo] = {}
    try:
        proc = subprocess.run(['wg', 'show', 'all', 'dump'], capture_output=True, text=True,
                               encoding='utf-8', errors='ignore', timeout=2)
        out = proc.stdout.strip()
        if not out:
            return mapping
        now = time.time()
        for line in out.splitlines():
            fields = line.split('\t')
            if len(fields) < 5:
                continue
            iface = fields[0]
            info = mapping.setdefault(iface, WireguardTunnelInfo())
            if len(fields) >= 9:
                # peer row: iface pubkey psk endpoint allowed_ips latest_handshake rx tx keepalive
                endpoint = fields[3]
                allowed_ips = fields[4]
                latest_handshake = fields[5]
                if endpoint and endpoint != '(none)':
                    info.endpoint = endpoint
                if allowed_ips and allowed_ips != '(none)':
                    info.allowed_ips.extend([a for a in allowed_ips.split(',') if a])
                try:
                    hs_epoch = float(latest_handshake)
                    if hs_epoch > 0:
                        info.latest_handshake_secs = max(0.0, now - hs_epoch)
                except (TypeError, ValueError):
                    pass
    except (OSError, subprocess.SubprocessError):
        logger.debug("'wg show all dump' unavailable", exc_info=True)
    return mapping


def _probe_windows_powershell() -> dict:
    """Return a mapping name -> dict with extra properties from Get-NetAdapter and Win32_NetworkAdapter.
    Uses PowerShell and returns empty dict on failure.
    """
    mapping = {}
    try:
        ps_cmd = (
            "Get-NetAdapter | Select-Object -Property Name,Status,InterfaceDescription,MacAddress,LinkSpeed,InterfaceType | "
            "ConvertTo-Json"
        )
        proc = subprocess.run(['powershell', '-NoProfile', '-Command', ps_cmd], capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=4)
        out = proc.stdout.strip()
        if not out:
            return mapping
        parsed = json.loads(out)
        items = parsed if isinstance(parsed, list) else [parsed]
        for it in items:
            name = it.get('Name')
            if not name:
                continue
            mapping[name] = {
                'ps_status': it.get('Status'),
                'ps_description': it.get('InterfaceDescription'),
                'ps_mac': it.get('MacAddress'),
                'ps_linkspeed': it.get('LinkSpeed'),
                'ps_type': it.get('InterfaceType')
            }
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        logger.debug('Get-NetAdapter enrichment failed', exc_info=True)
    return mapping


# --- main exporter ---

def list_interfaces(include_bandwidth: bool = True) -> List[NetInterface]:
    """Enumerate all network interfaces with platform enrichments.

    Args:
        include_bandwidth: when True (default), attach live upload/download
            rates from the shared :class:`BandwidthTracker`. The *first*
            call after process start (or after a long gap) has no prior
            snapshot, so rates will be ``None`` until a second call.
    """
    interfaces: List[NetInterface] = []
    try:
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
    except (OSError, ValueError) as e:
        logger.exception('psutil failed to enumerate network interfaces: %s', e)
        return interfaces

    # run probes
    linux_wg: List[str] = []
    win_ps: dict = {}
    wg_dump: Dict[str, WireguardTunnelInfo] = {}
    if sys.platform.startswith('linux'):
        linux_wg = _probe_linux_wireguard()
        wg_dump = _probe_wireguard_dump()
    elif sys.platform.startswith('win'):
        win_ps = _probe_windows_powershell()
        wg_dump = _probe_wireguard_dump()

    bandwidth_rates = _bandwidth_tracker.sample() if include_bandwidth else {}

    for name, addr_list in addrs.items():
        mac = None
        ipv4 = []
        ipv6 = []
        for a in addr_list:
            fam = getattr(a, 'family', None)
            if hasattr(psutil, 'AF_LINK') and fam == psutil.AF_LINK:
                mac = a.address
            else:
                if fam == socket.AF_INET:
                    ipv4.append(a.address.split('%')[0])
                elif fam == socket.AF_INET6:
                    ipv6.append(a.address.split('%')[0])
        st = stats.get(name)
        is_up = bool(st.isup) if st else False
        speed = int(st.speed) if st and st.speed is not None else None
        mtu = int(st.mtu) if st and hasattr(st, 'mtu') else None

        is_virtual = _is_virtual_by_name(name)
        is_bridge = False
        is_vpn = False
        type_hint = None

        # platform deep probes
        try:
            if sys.platform.startswith('linux'):
                info = _probe_linux_sysfs(name)
                is_bridge = info.get('is_bridge', False)
                if info.get('is_wireguard') or name in linux_wg:
                    is_vpn = True
                    type_hint = 'wireguard'
                elif info.get('is_wireless'):
                    type_hint = 'wireless'
                elif is_bridge:
                    type_hint = 'bridge'
            elif sys.platform.startswith('win'):
                wininfo = win_ps.get(name)
                if wininfo:
                    if wininfo.get('ps_type'):
                        type_hint = str(wininfo.get('ps_type'))
                    if wininfo.get('ps_linkspeed'):
                        try:
                            speed = int(wininfo.get('ps_linkspeed'))
                        except (TypeError, ValueError):
                            pass
                    # heuristics: interface descriptions containing 'vpn' or 'virtual' suggest VPN/virtual
                    desc = str(wininfo.get('ps_description') or '').lower()
                    # common VPN / ZTNA vendors heuristics
                    vendors = ('twingate', 'tailscale', 'zerotier', 'ztna')
                    if any(v in desc for v in vendors) or any(v in name.lower() for v in vendors):
                        is_vpn = True
                        is_virtual = True
                        # set a hint to the vendor name when found
                        for v in vendors:
                            if v in desc or v in name.lower():
                                type_hint = v
                                break
                    elif 'vpn' in desc or 'wireguard' in desc or 'tunnel' in desc:
                        is_vpn = True
                    if 'virtual' in desc or 'hyper-v' in desc or 'virtual' in name.lower():
                        is_virtual = True

        except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as e:
            logger.debug('Deep probe failed for %s: %s', name, e)

        # OS-agnostic fallback: catch VPN/ZTNA/tunnel/hypervisor interfaces
        # that the platform-specific probes above missed (missing binaries,
        # unrecognized vendor, or a platform without a deep probe at all).
        if not is_vpn or not type_hint:
            name_hint = _tunnel_hint_from_name(name)
            if name_hint:
                if name_hint == 'hyper-v':
                    is_virtual = True
                    type_hint = type_hint or name_hint
                else:
                    is_vpn = True
                    is_virtual = True
                    type_hint = type_hint or name_hint

        upload_bps, download_bps = bandwidth_rates.get(name, (None, None))

        vpn_endpoint = None
        vpn_handshake = None
        vpn_routed: List[str] = []
        wg_info = wg_dump.get(name)
        if wg_info:
            is_vpn = True
            type_hint = type_hint or 'wireguard'
            vpn_endpoint = wg_info.endpoint
            vpn_handshake = wg_info.latest_handshake_secs
            vpn_routed = list(wg_info.allowed_ips)

        interfaces.append(NetInterface(
            name=name,
            is_up=is_up,
            mac=mac,
            ipv4=ipv4,
            ipv6=ipv6,
            speed_mbps=speed,
            mtu=mtu,
            is_virtual=is_virtual,
            is_bridge=is_bridge,
            is_vpn=is_vpn,
            type_hint=type_hint,
            upload_bps=upload_bps,
            download_bps=download_bps,
            vpn_endpoint=vpn_endpoint,
            vpn_last_handshake_secs=vpn_handshake,
            vpn_routed_ips=vpn_routed,
        ))

    return interfaces
