"""Pure alerting rules engine (no Qt dependency).

Evaluates system / network / security signals against configurable
thresholds and produces edge-triggered `AlertEvent` objects: a rule only
fires once when a condition transitions from OK to breached (not on every
poll), which keeps toast notifications from spamming the user.

This module has zero UI dependencies on purpose so it stays trivial to
unit-test; `ui/services/alert_service.py` wires it to Qt (QTimer + tray
notifications).
"""
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Iterable, List, Optional, Set, Tuple
import time


class AlertLevel(Enum):
    INFO = 'info'
    WARNING = 'warning'
    CRITICAL = 'critical'


@dataclass
class AlertEvent:
    category: str          # 'cpu' | 'latency' | 'security'
    level: AlertLevel
    title: str
    message: str
    timestamp: float = field(default_factory=time.time)


class AlertEngine:
    """Stateful, edge-triggered rule evaluator.

    Feed it periodic samples (e.g. every 2s) via `evaluate(...)`. It keeps
    internal state so each rule raises an event only once per breach, and
    is ready to re-fire once the condition clears and re-occurs.
    """

    def __init__(
        self,
        cpu_threshold: float = 90.0,
        cpu_sustain_seconds: float = 10.0,
        latency_threshold_ms: float = 150.0,
        loss_threshold_percent: float = 5.0,
    ):
        self.cpu_threshold = cpu_threshold
        self.cpu_sustain_seconds = cpu_sustain_seconds
        self.latency_threshold_ms = latency_threshold_ms
        self.loss_threshold_percent = loss_threshold_percent

        self._cpu_high_since: Optional[float] = None
        self._cpu_alert_active: bool = False

        self._latency_alert_targets: Set[str] = set()
        self._known_public_shares: Set[str] = set()
        self._shares_initialized: bool = False

    # --- individual rules -------------------------------------------------

    def check_cpu(self, cpu_percent: float, now: Optional[float] = None) -> List[AlertEvent]:
        """CPU > threshold sustained for `cpu_sustain_seconds`."""
        now = now if now is not None else time.time()
        events: List[AlertEvent] = []

        if cpu_percent >= self.cpu_threshold:
            if self._cpu_high_since is None:
                self._cpu_high_since = now
            elif not self._cpu_alert_active and (now - self._cpu_high_since) >= self.cpu_sustain_seconds:
                self._cpu_alert_active = True
                events.append(AlertEvent(
                    category='cpu',
                    level=AlertLevel.CRITICAL,
                    title='Charge CPU élevée',
                    message=(
                        f"Le CPU dépasse {self.cpu_threshold:.0f}% depuis plus de "
                        f"{self.cpu_sustain_seconds:.0f}s (actuellement {cpu_percent:.1f}%)."
                    ),
                ))
        else:
            self._cpu_high_since = None
            self._cpu_alert_active = False

        return events

    def check_latency(self, stats: Dict[str, Tuple[Optional[float], Optional[float], float]]) -> List[AlertEvent]:
        """High latency (> threshold ms) or packet loss (> threshold %) per target."""
        events: List[AlertEvent] = []
        current_bad: Set[str] = set()

        for target, values in (stats or {}).items():
            avg, _jitter, loss = values
            is_bad = (avg is not None and avg > self.latency_threshold_ms) or \
                     (loss is not None and loss > self.loss_threshold_percent)
            if is_bad:
                current_bad.add(target)
                if target not in self._latency_alert_targets:
                    reasons = []
                    if avg is not None and avg > self.latency_threshold_ms:
                        reasons.append(f"latence {avg:.0f} ms")
                    if loss is not None and loss > self.loss_threshold_percent:
                        reasons.append(f"perte de paquets {loss:.1f}%")
                    events.append(AlertEvent(
                        category='latency',
                        level=AlertLevel.WARNING,
                        title=f'Réseau dégradé: {target}',
                        message=f"Cible {target}: " + ', '.join(reasons) + '.',
                    ))

        self._latency_alert_targets = current_bad
        return events

    def check_shares(self, shares: Iterable) -> List[AlertEvent]:
        """New share transitioning to 'public' since the last check."""
        events: List[AlertEvent] = []
        current_public = {
            getattr(s, 'path', None) or getattr(s, 'name', '')
            for s in (shares or [])
            if getattr(s, 'is_public', False)
        }

        if self._shares_initialized:
            for share_key in (current_public - self._known_public_shares):
                events.append(AlertEvent(
                    category='security',
                    level=AlertLevel.CRITICAL,
                    title='Nouveau partage public détecté',
                    message=f"Le partage '{share_key}' est désormais accessible publiquement. "
                            f"Vérifiez les permissions immédiatement.",
                ))
        else:
            # First observation: establish baseline without alerting on
            # shares that were already public before the app started.
            self._shares_initialized = True

        self._known_public_shares = current_public
        return events

    # --- convenience aggregate --------------------------------------------

    def evaluate(
        self,
        *,
        cpu_percent: Optional[float] = None,
        latency_stats: Optional[Dict[str, Tuple[Optional[float], Optional[float], float]]] = None,
        shares: Optional[Iterable] = None,
        now: Optional[float] = None,
    ) -> List[AlertEvent]:
        events: List[AlertEvent] = []
        if cpu_percent is not None:
            events.extend(self.check_cpu(cpu_percent, now=now))
        if latency_stats is not None:
            events.extend(self.check_latency(latency_stats))
        if shares is not None:
            events.extend(self.check_shares(shares))
        return events
