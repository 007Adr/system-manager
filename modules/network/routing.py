"""Routing table retrieval for Linux and Windows.

Provides list_routes() -> List[Route]
Route: destination (str), netmask/prefix (str), gateway (str), interface (str), metric (Optional[int]), proto (Optional[str])
"""
from dataclasses import dataclass
from typing import List, Optional
import subprocess
import sys
import logging
import re

logger = logging.getLogger('system_manager.network.routing')


@dataclass
class Route:
    destination: str
    netmask: Optional[str]
    gateway: Optional[str]
    interface: Optional[str]
    metric: Optional[int]
    proto: Optional[str] = None


def _parse_linux_ip_route_line(line: str, is_ipv6: bool = False) -> Optional[Route]:
    # examples:
    # default via 192.168.1.1 dev eth0 proto dhcp metric 100
    # 192.168.1.0/24 dev eth0 proto kernel scope link src 192.168.1.10
    # IPv6 examples are similar: default via fe80::1 dev eth0 metric 1024
    parts = line.split()
    if not parts:
        return None
    dest = parts[0]
    gateway = None
    dev = None
    metric = None
    proto = None
    netmask = None
    # handle default
    if dest == 'default':
        dest = '::/0' if is_ipv6 else '0.0.0.0'
        # find via
        if 'via' in parts:
            try:
                gw = parts[parts.index('via') + 1]
                gateway = gw
            except Exception:
                gateway = None
    else:
        # dest may be CIDR like 192.168.1.0/24 or 2001:db8::/64
        if '/' in dest:
            net, prefix = dest.split('/', 1)
            netmask = '/' + prefix
        else:
            netmask = None
    if 'dev' in parts:
        try:
            dev = parts[parts.index('dev') + 1]
        except Exception:
            dev = None
    if 'metric' in parts:
        try:
            metric = int(parts[parts.index('metric') + 1])
        except Exception:
            metric = None
    if 'proto' in parts:
        try:
            proto = parts[parts.index('proto') + 1]
        except Exception:
            proto = None
    return Route(destination=dest, netmask=netmask, gateway=gateway, interface=dev, metric=metric, proto=proto)


def _linux_routes() -> List[Route]:
    routes: List[Route] = []
    # IPv4
    try:
        proc = subprocess.run(['ip', 'route', 'show'], capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=2)
        out = proc.stdout.strip()
        for line in out.splitlines():
            r = _parse_linux_ip_route_line(line.strip(), is_ipv6=False)
            if r:
                routes.append(r)
    except Exception as e:
        logger.debug('ip route failed: %s', e)
    # IPv6
    try:
        proc6 = subprocess.run(['ip', '-6', 'route', 'show'], capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=2)
        out6 = proc6.stdout.strip()
        for line in out6.splitlines():
            r = _parse_linux_ip_route_line(line.strip(), is_ipv6=True)
            if r:
                routes.append(r)
    except Exception as e:
        logger.debug('ip -6 route failed: %s', e)
    return routes


def _parse_windows_route_print(output: str) -> List[Route]:
    """
    Locale-agnostic parsing of Windows `route print` or `netstat -rn` output.
    This parser captures both IPv4 and IPv6 rows using regexes and a small continuation
    line assembler for IPv6 rows that may split across two lines.
    """
    routes: List[Route] = []
    # IPv4: five columns, last is numeric metric.
    ipv4_re = re.compile(r"^\s*(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s*$")
    # IPv6 row common format in 'route print' (If, Metric, Network Destination, Gateway)
    ipv6_re = re.compile(r"^\s*(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s*$")

    lines = output.splitlines()
    # Pre-assemble potential continuation lines for IPv6 where a destination may be on one line
    # and the gateway on the next indented line. We'll produce a normalized list to scan.
    normalized: List[str] = []
    skip_next = False
    for i, line in enumerate(lines):
        if skip_next:
            skip_next = False
            continue
        sline = line.rstrip()
        # detect an IPv6 destination-only line (contains ':' and '/'), and next non-empty line is a gateway
        if ':' in sline and '/' in sline:
            # peek next non-empty line
            j = i + 1
            while j < len(lines) and not lines[j].strip():
                j += 1
            if j < len(lines):
                next_line = lines[j].strip()
                # if next line looks like 'On-link' or an IPv6 address, combine
                if next_line.startswith('On-link') or ':' in next_line:
                    combined = f"{sline} {next_line}"
                    normalized.append(combined)
                    skip_next = True
                    continue
        normalized.append(sline)

    for line in normalized:
        m4 = ipv4_re.match(line)
        if m4:
            dest, netmask, gateway, interface, metric_s = m4.groups()
            try:
                metric = int(metric_s)
            except Exception:
                metric = None
            routes.append(Route(destination=dest, netmask=netmask, gateway=gateway, interface=interface, metric=metric))
            continue
        m6 = ipv6_re.match(line)
        if m6:
            if_index, metric_s, dest, gateway = m6.groups()
            try:
                metric = int(metric_s)
            except Exception:
                metric = None
            # For IPv6, keep dest as-is (e.g., ::/0 or 2001:db8::/64)
            routes.append(Route(destination=dest, netmask=None, gateway=gateway, interface=None, metric=metric))
            continue
    return routes


def _windows_routes() -> List[Route]:
    routes: List[Route] = []
    try:
        # try route print
        proc = subprocess.run(['route', 'print'], capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=4)
        out = proc.stdout
        routes = _parse_windows_route_print(out)
        if routes:
            return routes
        # fallback to netstat -rn
        proc = subprocess.run(['netstat', '-rn'], capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=4)
        out = proc.stdout
        routes = _parse_windows_route_print(out)
    except Exception as e:
        logger.debug('windows route query failed: %s', e)
    return routes


def list_routes() -> List[Route]:
    if sys.platform.startswith('linux'):
        return _linux_routes()
    elif sys.platform.startswith('win'):
        return _windows_routes()
    else:
        return []
