"""UDP-layer stability analyzer: jitter, loss and a "tickrate suitability"
verdict, aimed at diagnosing whether the current network path is fit for
latency-sensitive real-time traffic (online games, VoIP, VR streaming).

Classic ICMP ping (see ``modules/network/ping_monitor.py``) is a reasonable
proxy for general reachability, but many ISPs/routers apply different QoS
treatment to ICMP than to UDP, which is what real-time game/voice traffic
actually uses. This module measures genuine UDP round-trips instead, using
a minimal, well-formed DNS query (UDP/53) as the transport payload — any
public DNS resolver (8.8.8.8, 1.1.1.1, ...) will legitimately answer a
tiny "A" record query, giving us a real UDP request/response cycle without
requiring a bespoke echo server.

All socket I/O is synchronous and blocking by design: this module must
only ever be invoked from a background worker (``QThreadPool``), never
from the UI thread.
"""
from __future__ import annotations

import random
import socket
import struct
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional

from core.logging_config import get_logger

logger = get_logger(__name__)

DEFAULT_PROBE_HOST = '1.1.1.1'
DEFAULT_PROBE_PORT = 53
_QUERY_DOMAIN = 'example.com'


def _build_dns_query(transaction_id: int) -> bytes:
    """Minimal, valid DNS query for an A record of ``_QUERY_DOMAIN``."""
    header = struct.pack('>HHHHHH', transaction_id, 0x0100, 1, 0, 0, 0)
    question = b''.join(
        bytes([len(label)]) + label.encode('ascii')
        for label in _QUERY_DOMAIN.split('.')
    ) + b'\x00'
    question += struct.pack('>HH', 1, 1)  # QTYPE=A, QCLASS=IN
    return header + question


@dataclass
class StabilitySample:
    sequence: int
    rtt_ms: Optional[float]  # None => lost/timeout


@dataclass
class StabilityReport:
    target: str
    port: int
    sent: int
    received: int
    loss_percent: float
    avg_rtt_ms: Optional[float]
    min_rtt_ms: Optional[float]
    max_rtt_ms: Optional[float]
    jitter_ms: Optional[float]  # RFC 3550-style mean absolute consecutive delta
    verdict: str
    verdict_detail: str
    samples: List[StabilitySample] = field(default_factory=list)
    error: Optional[str] = None


def _classify_verdict(avg_rtt: Optional[float], jitter: Optional[float], loss: float) -> tuple:
    if avg_rtt is None or jitter is None:
        return 'Indéterminé', 'Pas assez de réponses pour conclure.'
    if loss > 10:
        return 'Mauvais', f'Perte de paquets élevée ({loss:.1f}%) : jouable uniquement en mode tolérant.'
    if loss > 3 or jitter > 30 or avg_rtt > 120:
        return 'Instable', 'Gigue ou latence trop élevées pour un serveur haute fréquence (ex: FPS 64-tick).'
    if jitter <= 10 and avg_rtt <= 40 and loss <= 1:
        return 'Excellent', 'Idéal pour du temps réel exigeant (FPS compétitif, VoIP, cloud gaming).'
    if jitter <= 20 and avg_rtt <= 80 and loss <= 2:
        return 'Bon', 'Convient à la grande majorité des jeux en ligne et de la VoIP.'
    return 'Correct', 'Utilisable, mais des micro-saccades occasionnelles sont possibles.'


def measure_udp_stability(
    target: str = DEFAULT_PROBE_HOST,
    port: int = DEFAULT_PROBE_PORT,
    count: int = 30,
    interval: float = 0.05,
    timeout: float = 1.0,
    on_sample: Optional[Callable[[StabilitySample], None]] = None,
    should_stop: Optional[Callable[[], bool]] = None,
) -> StabilityReport:
    """Blocking UDP jitter/loss probe. Call from a background worker only.

    ``on_sample`` (optional) is invoked synchronously after each probe, so
    a caller can stream progress to the UI via a queued signal.
    ``should_stop`` (optional) is polled between samples to allow
    cooperative cancellation from the UI.
    """
    samples: List[StabilitySample] = []
    rtts: List[float] = []

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
    except OSError as exc:
        logger.error('Failed to open UDP socket for stability probe: %s', exc)
        return StabilityReport(
            target=target, port=port, sent=0, received=0, loss_percent=100.0,
            avg_rtt_ms=None, min_rtt_ms=None, max_rtt_ms=None, jitter_ms=None,
            verdict='Erreur', verdict_detail=str(exc), error=str(exc),
        )

    try:
        for seq in range(count):
            if should_stop is not None and should_stop():
                break
            tx_id = random.randint(0, 0xFFFF)
            payload = _build_dns_query(tx_id)
            start = time.perf_counter()
            rtt_ms: Optional[float] = None
            try:
                sock.sendto(payload, (target, port))
                sock.recvfrom(1024)
                rtt_ms = (time.perf_counter() - start) * 1000.0
                rtts.append(rtt_ms)
            except socket.timeout:
                rtt_ms = None
            except OSError as exc:
                logger.debug('UDP probe #%d to %s:%d failed: %s', seq, target, port, exc)
                rtt_ms = None

            sample = StabilitySample(sequence=seq, rtt_ms=rtt_ms)
            samples.append(sample)
            if on_sample is not None:
                try:
                    on_sample(sample)
                except Exception:
                    logger.debug('on_sample callback raised', exc_info=True)

            elapsed = time.perf_counter() - start
            sleep_for = interval - elapsed
            if sleep_for > 0:
                time.sleep(sleep_for)
    finally:
        sock.close()

    sent = len(samples)
    received = len(rtts)
    loss_percent = ((sent - received) / sent * 100.0) if sent else 100.0

    avg_rtt = sum(rtts) / len(rtts) if rtts else None
    min_rtt = min(rtts) if rtts else None
    max_rtt = max(rtts) if rtts else None

    jitter: Optional[float] = None
    if len(rtts) >= 2:
        deltas = [abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))]
        jitter = sum(deltas) / len(deltas)

    verdict, detail = _classify_verdict(avg_rtt, jitter, loss_percent)

    return StabilityReport(
        target=target, port=port, sent=sent, received=received,
        loss_percent=loss_percent, avg_rtt_ms=avg_rtt, min_rtt_ms=min_rtt,
        max_rtt_ms=max_rtt, jitter_ms=jitter, verdict=verdict,
        verdict_detail=detail, samples=samples,
    )
