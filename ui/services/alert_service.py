"""Qt glue between the pure `AlertEngine` and the rest of the UI.

Polls cheap in-memory metrics (CPU, latency stats) on a fast QTimer and
polls the more expensive share enumeration (spawns subprocess calls) on a
slower QTimer via QThreadPool, so the UI thread is never blocked. Emits
`alert_raised(AlertEvent)` for consumption by e.g. the tray manager.
"""
from PySide6.QtCore import QObject, QRunnable, QThreadPool, QTimer, Signal, Slot

from core.database import get_database
from core.logging_config import get_logger
from modules.performance.metrics import _collector
from modules.network.latency import get_default_monitor
from modules.security.shares import list_local_shares
from modules.system.alert_engine import AlertEngine

logger = get_logger(__name__)


class _WorkerSignals(QObject):
    finished = Signal(object)


class _FuncWorker(QRunnable):
    """Minimal background runnable to keep blocking calls off the UI thread."""

    def __init__(self, fn, *args, **kwargs):
        super().__init__()
        self.fn = fn
        self.args = args
        self.kwargs = kwargs
        self.signals = _WorkerSignals()

    @Slot()
    def run(self):
        try:
            result = self.fn(*self.args, **self.kwargs)
        except Exception as e:  # pragma: no cover - defensive
            result = e
        self.signals.finished.emit(result)


class AlertService(QObject):
    """Periodically evaluates alert rules and emits AlertEvent objects."""

    alert_raised = Signal(object)  # modules.system.alert_engine.AlertEvent

    def __init__(self, engine: AlertEngine = None, parent=None,
                 fast_interval_ms: int = 2000, shares_interval_ms: int = 20000):
        super().__init__(parent)
        self.engine = engine or AlertEngine()
        self.pool = QThreadPool.globalInstance()
        self._shares_worker_running = False

        self._fast_timer = QTimer(self)
        self._fast_timer.setInterval(fast_interval_ms)
        self._fast_timer.timeout.connect(self._tick_fast)

        self._shares_timer = QTimer(self)
        self._shares_timer.setInterval(shares_interval_ms)
        self._shares_timer.timeout.connect(self._tick_shares)

    def start(self):
        self._fast_timer.start()
        self._shares_timer.start()
        # Kick off an immediate shares baseline so the first alert check
        # doesn't wait a full interval.
        self._tick_shares()

    def shutdown(self):
        self._fast_timer.stop()
        self._shares_timer.stop()

    # --- polling callbacks -------------------------------------------------

    def _tick_fast(self):
        try:
            metrics = _collector.get_metrics()
            latency_stats = get_default_monitor().get_all_stats()
            events = self.engine.evaluate(cpu_percent=metrics.cpu_percent, latency_stats=latency_stats)
            for event in events:
                self._persist_event(event)
                self.alert_raised.emit(event)
        except Exception:
            logger.exception('Alert fast-tick evaluation failed')

    def _persist_event(self, event) -> None:
        """Log the alert to the local SQLite telemetry store so it shows up
        in the "Historique des Incidents" view later. Best-effort: a
        persistence failure must never block the toast notification."""
        try:
            get_database().log_incident(
                category=event.category,
                level=event.level.value,
                title=event.title,
                message=event.message,
                timestamp=event.timestamp,
            )
        except Exception:
            logger.exception('Failed to persist alert event to telemetry database')

    def _tick_shares(self):
        if self._shares_worker_running:
            return
        self._shares_worker_running = True
        worker = _FuncWorker(list_local_shares)
        worker.signals.finished.connect(self._on_shares_loaded)
        self.pool.start(worker)

    def _on_shares_loaded(self, result):
        self._shares_worker_running = False
        if isinstance(result, Exception):
            logger.debug('Share enumeration failed for alert check: %s', result)
            return
        try:
            events = self.engine.check_shares(result)
            for event in events:
                self._persist_event(event)
                self.alert_raised.emit(event)
        except Exception:
            logger.exception('Alert shares-check evaluation failed')
