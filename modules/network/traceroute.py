"""Asynchronous, hop-by-hop traceroute for the "visual traceroute" feature.

Streams :class:`TracerouteHop` results one at a time via a generator so
the UI can render each hop as soon as it resolves, instead of waiting for
the whole route to finish. Uses the platform's native `tracert`/
`traceroute` binary and parses its line-buffered output incrementally
(never blocking on the *entire* subprocess) rather than shelling out
per-hop, which keeps behaviour consistent with the OS's own routing
diagnostics (ICMP/UDP probes, TTL handling, etc.).
"""
from __future__ import annotations

import re
import socket
import subprocess
import sys
import threading
from dataclasses import dataclass
from typing import Callable, Iterator, Optional

from core.logging_config import get_logger

logger = get_logger(__name__)

_WIN_HOP_RE = re.compile(
    r'^\s*(\d+)\s+(?:(<?\d+)\s*ms|\*)\s+(?:(<?\d+)\s*ms|\*)\s+(?:(<?\d+)\s*ms|\*)\s+(\S+)\s*$'
)
_UNIX_HOP_RE = re.compile(r'^\s*(\d+)\s+(\S+)')
_UNIX_RTT_RE = re.compile(r'([\d.]+)\s*ms')


@dataclass
class TracerouteHop:
    hop: int
    ip: Optional[str]
    hostname: Optional[str]
    rtt_ms: Optional[float]
    timed_out: bool = False


def _resolve_hostname(ip: str) -> Optional[str]:
    if not ip or ip == '*':
        return None
    try:
        socket.setdefaulttimeout(0.8)
        name, _, _ = socket.gethostbyaddr(ip)
        return name
    except (socket.herror, socket.gaierror, socket.timeout, OSError):
        return None
    finally:
        socket.setdefaulttimeout(None)


def _parse_windows_line(line: str) -> Optional[TracerouteHop]:
    m = _WIN_HOP_RE.match(line)
    if not m:
        return None
    hop_no = int(m.group(1))
    rtts = [g for g in (m.group(2), m.group(3), m.group(4)) if g]
    target = m.group(5)
    timed_out = target == '*' or not rtts
    ip = None if target == '*' else target
    rtt_ms = None
    for r in rtts:
        try:
            rtt_ms = float(r.lstrip('<'))
            break
        except ValueError:
            continue
    return TracerouteHop(hop=hop_no, ip=ip, hostname=None, rtt_ms=rtt_ms, timed_out=timed_out)


def _parse_unix_line(line: str) -> Optional[TracerouteHop]:
    m = _UNIX_HOP_RE.match(line)
    if not m:
        return None
    hop_no = int(m.group(1))
    rest = line[m.end():]
    if '*' in rest and not re.search(r'\d+\.\d+\.\d+\.\d+', rest):
        return TracerouteHop(hop=hop_no, ip=None, hostname=None, rtt_ms=None, timed_out=True)
    ip_match = re.search(r'\(([\d.]+)\)|(\d+\.\d+\.\d+\.\d+)', rest)
    ip = None
    if ip_match:
        ip = ip_match.group(1) or ip_match.group(2)
    rtt_match = _UNIX_RTT_RE.search(rest)
    rtt_ms = float(rtt_match.group(1)) if rtt_match else None
    return TracerouteHop(hop=hop_no, ip=ip, hostname=None, rtt_ms=rtt_ms, timed_out=ip is None)


def traceroute(
    target: str,
    max_hops: int = 30,
    timeout_per_hop: float = 2.0,
    resolve_dns: bool = True,
    stop_flag: Optional[Callable[[], bool]] = None,
) -> Iterator[TracerouteHop]:
    """Yield :class:`TracerouteHop` objects as the underlying OS traceroute
    command produces them, so callers can stream progress to the UI.

    Args:
        target: hostname or IP to trace.
        max_hops: maximum TTL to probe.
        timeout_per_hop: per-probe timeout in seconds (best-effort; not all
            platform tools accept this literally).
        resolve_dns: reverse-resolve each hop's IP to a hostname.
        stop_flag: optional callable polled between hops; return True to
            abort early and terminate the underlying process.
    """
    is_windows = sys.platform.startswith('win')
    if is_windows:
        cmd = ['tracert', '-d', '-h', str(max_hops), '-w', str(int(timeout_per_hop * 1000)), target]
    else:
        cmd = ['traceroute', '-n', '-m', str(max_hops), '-w', str(int(timeout_per_hop)), target]

    try:
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding='utf-8', errors='ignore', bufsize=1,
        )
    except (OSError, subprocess.SubprocessError) as e:
        logger.warning('Failed to launch traceroute binary (%s): %s', cmd[0], e)
        return

    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            if stop_flag is not None and stop_flag():
                break
            parsed = _parse_windows_line(line) if is_windows else _parse_unix_line(line)
            if parsed is None:
                continue
            if resolve_dns and parsed.ip:
                parsed.hostname = _resolve_hostname(parsed.ip)
            yield parsed
    finally:
        if proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except OSError:
                pass
