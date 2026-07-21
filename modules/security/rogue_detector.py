"""Active defense: rogue DHCP server and DNS spoofing detection.

Qt-free by design (see ``ui/views/security_view.py`` for the "Défense
Active" tab that orchestrates these calls via ``FuncWorker``). Both checks
rely on ``scapy`` for raw packet capture/crafting.

IMPORTANT — system prerequisites (outside pip):
    Raw packet capture (``scapy.all.sniff``) requires:
      1. Administrator/root privileges for this process, AND
      2. On Windows, `Npcap <https://npcap.com/>`_ installed system-wide
         (WinPcap-compatible mode recommended). Npcap is a separate OS-level
         installer; it is **not** a Python package and cannot be pip-installed.
      3. On Linux/macOS, either root or the ``CAP_NET_RAW``/``CAP_NET_ADMIN``
         capabilities on the interpreter (or running via sudo).

    Without these, every function below degrades gracefully: it catches
    ``PermissionError``, ``OSError`` and scapy's own capture exceptions and
    returns a clean ``{"error": "..."}`` result instead of raising or hanging.
    This is the *expected* outcome in this sandboxed/dev environment (no
    admin rights, no Npcap) and will also be common on end-user machines
    that haven't installed Npcap — the UI must render this error state
    clearly rather than looking broken/empty.
"""
from __future__ import annotations

import socket
from typing import Dict, List, Optional

from core.database import get_database
from core.logging_config import get_logger

logger = get_logger(__name__)

_CAPTURE_UNAVAILABLE_MSG = (
    'Capture réseau indisponible (droits administrateur et/ou Npcap requis).'
)

_DEFAULT_DNS_TEST_DOMAINS = ['google.com', 'cloudflare.com']
_PUBLIC_RESOLVERS = ['1.1.1.1', '8.8.8.8']


def _scapy_capture_exceptions() -> tuple:
    """Best-effort tuple of scapy-specific exception classes to catch
    alongside the always-present ``PermissionError``/``OSError``. Imported
    lazily/defensively since scapy itself may be entirely missing or its
    internal exception module layout may vary across versions."""
    excs: list = []
    try:
        from scapy.error import Scapy_Exception  # type: ignore
        excs.append(Scapy_Exception)
    except Exception:
        pass
    return tuple(excs)


def detect_rogue_dhcp(timeout: float = 5.0, expected_gateway: Optional[str] = None) -> dict:
    """Passively sniff for DHCP OFFER packets and flag rogue DHCP servers.

    A DHCP server IP is considered "rogue" if it doesn't match
    ``expected_gateway`` (when provided — typically the current default
    gateway, see ``modules/network/routing.py:list_routes()``). If
    ``expected_gateway`` is ``None``, we instead flag the situation where
    *more than one* distinct DHCP server IP answered, since a healthy LAN
    normally has exactly one authoritative DHCP server.

    Returns:
        dict with keys ``rogue_servers_found`` (list[str]), ``expected``
        (Optional[str]), ``all_servers_seen`` (list[str]), and ``error``
        (Optional[str], set on graceful degradation).
    """
    result: dict = {
        'rogue_servers_found': [],
        'expected': expected_gateway,
        'all_servers_seen': [],
        'error': None,
    }

    try:
        from scapy.all import sniff, DHCP, BOOTP  # type: ignore
    except ImportError as e:
        logger.warning('scapy unavailable, cannot sniff for rogue DHCP: %s', e)
        result['error'] = _CAPTURE_UNAVAILABLE_MSG
        return result

    catch_excs = (PermissionError, OSError) + _scapy_capture_exceptions()

    try:
        packets = sniff(filter='udp and (port 67 or port 68)', timeout=timeout)
    except catch_excs as e:
        logger.info('Rogue DHCP capture unavailable: %s', e)
        result['error'] = _CAPTURE_UNAVAILABLE_MSG
        return result
    except Exception as e:  # belt-and-braces: never let a capture quirk crash the caller
        logger.exception('Unexpected error during DHCP sniff')
        result['error'] = _CAPTURE_UNAVAILABLE_MSG
        return result

    servers_seen: set = set()
    for pkt in packets:
        try:
            if not pkt.haslayer(DHCP) or not pkt.haslayer(BOOTP):
                continue
            options = dict(
                (opt[0], opt[1]) for opt in pkt[DHCP].options if isinstance(opt, tuple) and len(opt) == 2
            )
            msg_type = options.get('message-type')
            # DHCP OFFER = message-type 2
            if msg_type != 2:
                continue
            server_id = options.get('server_id') or pkt[BOOTP].siaddr
            if server_id:
                servers_seen.add(str(server_id))
        except Exception:
            logger.debug('Skipping malformed DHCP packet during rogue-DHCP scan', exc_info=True)
            continue

    result['all_servers_seen'] = sorted(servers_seen)

    if expected_gateway:
        rogues = sorted(s for s in servers_seen if s != expected_gateway)
    else:
        rogues = sorted(servers_seen) if len(servers_seen) > 1 else []

    result['rogue_servers_found'] = rogues

    if rogues:
        try:
            get_database().log_incident(
                category='security',
                level='critical',
                title='Serveur DHCP non autorisé détecté',
                message=(
                    f"Serveur(s) DHCP suspect(s) détecté(s): {', '.join(rogues)} "
                    f"(attendu: {expected_gateway or 'inconnu'}). Un serveur DHCP non "
                    f"autorisé peut rediriger le trafic réseau (attaque de type "
                    f"man-in-the-middle)."
                ),
            )
        except Exception:
            logger.exception('Failed to log rogue-DHCP incident')

    return result


def _query_public_resolver(domain: str, resolver_ip: str, timeout: float) -> Optional[List[str]]:
    """Send a raw UDP DNS A-record query directly to ``resolver_ip`` (bypassing
    the system-configured DNS) using scapy's DNS layers, and return the list
    of resolved IPv4 addresses, or ``None`` if the query failed/timed out."""
    from scapy.all import IP, UDP, DNS, DNSQR, sr1  # type: ignore

    query = IP(dst=resolver_ip) / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname=domain, qtype='A'))
    answer = sr1(query, timeout=timeout, verbose=0)
    if answer is None or not answer.haslayer(DNS):
        return None
    dns_layer = answer[DNS]
    ips: List[str] = []
    for i in range(dns_layer.ancount or 0):
        rr = dns_layer.an[i]
        rdata = getattr(rr, 'rdata', None)
        if rdata:
            ips.append(str(rdata))
    return ips


def detect_dns_spoofing(domains: Optional[List[str]] = None, timeout: float = 5.0) -> dict:
    """Resolve a small list of well-known domains via the system's configured
    DNS and compare against direct queries to known-good public resolvers
    (Cloudflare/Google), flagging any mismatch as potential DNS spoofing.

    Returns:
        dict with keys ``mismatches`` (list[dict] with ``domain``,
        ``system_result``, ``public_result``, ``public_resolver``) and
        ``error`` (Optional[str], set on graceful degradation).
    """
    domains = domains or _DEFAULT_DNS_TEST_DOMAINS
    result: dict = {'mismatches': [], 'error': None}

    try:
        import scapy.all  # noqa: F401  (presence check only; used lazily per-query below)
    except ImportError as e:
        logger.warning('scapy unavailable, cannot craft raw DNS queries: %s', e)
        result['error'] = _CAPTURE_UNAVAILABLE_MSG
        return result

    catch_excs = (PermissionError, OSError) + _scapy_capture_exceptions()
    mismatches: List[dict] = []
    any_public_query_succeeded = False

    for domain in domains:
        try:
            system_ips = sorted({addr[4][0] for addr in socket.getaddrinfo(domain, None, socket.AF_INET)})
        except socket.gaierror as e:
            logger.info('System DNS resolution failed for %s: %s', domain, e)
            continue

        public_ips: List[str] = []
        for resolver in _PUBLIC_RESOLVERS:
            try:
                answer = _query_public_resolver(domain, resolver, timeout)
            except catch_excs as e:
                logger.info('Raw DNS query to %s unavailable: %s', resolver, e)
                continue
            except Exception:
                logger.exception('Unexpected error querying public resolver %s for %s', resolver, domain)
                continue
            if answer:
                any_public_query_succeeded = True
                public_ips = sorted(set(answer))
                break

        if not public_ips:
            # Either no scapy capture capability, or the raw query genuinely
            # timed out — either way we cannot compare for this domain.
            continue

        if set(system_ips) and not (set(system_ips) & set(public_ips)):
            mismatches.append({
                'domain': domain,
                'system_result': system_ips,
                'public_result': public_ips,
                'public_resolver': _PUBLIC_RESOLVERS[0],
            })

    if not any_public_query_succeeded:
        result['error'] = _CAPTURE_UNAVAILABLE_MSG
        return result

    result['mismatches'] = mismatches

    if mismatches:
        try:
            details = '; '.join(
                f"{m['domain']}: système={m['system_result']} vs public={m['public_result']}"
                for m in mismatches
            )
            get_database().log_incident(
                category='security',
                level='critical',
                title='Possible usurpation DNS (DNS spoofing) détectée',
                message=(
                    f"Divergence entre la résolution DNS système et un résolveur public "
                    f"de référence: {details}. Cela peut indiquer une attaque de type "
                    f"DNS spoofing/cache poisoning ou un serveur DNS local compromis."
                ),
            )
        except Exception:
            logger.exception('Failed to log DNS-spoofing incident')

    return result
