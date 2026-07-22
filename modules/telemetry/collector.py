"""Periodic telemetry sampler writing into the DuckDB time-series store.

Designed for Qt-free use: :meth:`TelemetryCollector.sample_once` can be
invoked from a ``FuncWorker`` / ``QTimer`` in the UI layer, or registered
as the ``telemetry_collect`` job on :mod:`core.job_scheduler` (default
interval 10s via :meth:`start`).
"""
from __future__ import annotations

import threading
import time
from typing import Any, Dict, Optional

from core.job_scheduler import JOB_TELEMETRY_COLLECT, get_scheduler
from core.logging_config import get_logger
from core.timeseries import get_timeseries

logger = get_logger(__name__)

_DEFAULT_INTERVAL_S = 10.0


class TelemetryCollector:
    """Gather local metrics once and persist them to DuckDB."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._started = False
        self._last_net = None
        self._last_net_ts: Optional[float] = None

    def sample_once(self, *_args: Any, **_kwargs: Any) -> Dict[str, Any]:
        """Collect one sample set and write to the time-series store.

        Extra args/kwargs are ignored so this can be used as a job handler
        (payload dict) or a bare callable from a timer.
        """
        ts = time.time()
        summary: Dict[str, Any] = {'ts': ts, 'host': False, 'latency': 0, 'net': False, 'security': False}
        store = get_timeseries()
        if not store.available:
            return summary

        # --- host metrics ---------------------------------------------------
        try:
            from modules.performance.metrics import _collector as metrics_collector
            m = metrics_collector.get_metrics()
            store.insert_host({
                'ts': getattr(m, 'timestamp', ts),
                'cpu_percent': m.cpu_percent,
                'memory_percent': m.memory_percent,
                'memory_used': m.memory_used,
                'memory_available': m.memory_available,
                'disk_read_rate_bps': m.disk_read_rate_bps,
                'disk_write_rate_bps': m.disk_write_rate_bps,
            })
            summary['host'] = True
        except Exception:
            logger.exception('Telemetry host sample failed')

        # --- latency (existing ping monitor, if available) ------------------
        try:
            from modules.network.latency import get_default_monitor
            monitor = get_default_monitor()
            rows = []
            for target, (avg, jitter, loss) in monitor.get_all_stats().items():
                # Prefer last successful sample from worker history when present.
                latency_ms = avg
                try:
                    worker = monitor._workers.get(target)
                    if worker and worker.history:
                        last = worker.history[-1]
                        if last is not None:
                            latency_ms = last
                except Exception:
                    pass
                rows.append({
                    'ts': ts,
                    'target': target,
                    'latency_ms': latency_ms,
                    'avg_ms': avg,
                    'jitter_ms': jitter,
                    'loss_pct': loss,
                })
            if rows:
                store.insert_latency(rows)
                summary['latency'] = len(rows)
        except Exception:
            logger.debug('Telemetry latency sample skipped', exc_info=True)

        # --- basic network I/O via psutil -----------------------------------
        try:
            import psutil
            counters = psutil.net_io_counters()
            sent_rate = recv_rate = None
            with self._lock:
                if self._last_net is not None and self._last_net_ts is not None:
                    dt = ts - self._last_net_ts
                    if dt > 0:
                        sent_rate = (counters.bytes_sent - self._last_net.bytes_sent) / dt
                        recv_rate = (counters.bytes_recv - self._last_net.bytes_recv) / dt
                self._last_net = counters
                self._last_net_ts = ts
            store.insert_net({
                'ts': ts,
                'bytes_sent': counters.bytes_sent,
                'bytes_recv': counters.bytes_recv,
                'packets_sent': counters.packets_sent,
                'packets_recv': counters.packets_recv,
                'bytes_sent_rate': sent_rate,
                'bytes_recv_rate': recv_rate,
            })
            summary['net'] = True
        except Exception:
            logger.debug('Telemetry net sample skipped', exc_info=True)

        # --- security posture (best-effort; skip lightly on failure) --------
        try:
            from modules.security.threat_detector import compute_security_posture
            posture = compute_security_posture()
            store.insert_security({
                'ts': ts,
                'score': posture.score,
                'grade': posture.grade,
                'factors': list(getattr(posture, 'factors', []) or []),
            })
            summary['security'] = True
        except Exception:
            logger.debug('Telemetry security sample skipped', exc_info=True)

        return summary

    def start(self, interval_seconds: float = _DEFAULT_INTERVAL_S) -> None:
        """Register with the job scheduler (interval default 10s)."""
        with self._lock:
            if self._started:
                return
            scheduler = get_scheduler()
            scheduler.register_handler(JOB_TELEMETRY_COLLECT, self.sample_once)
            scheduler.schedule_interval(
                JOB_TELEMETRY_COLLECT,
                interval_seconds=interval_seconds,
                payload_dict={},
                run_immediately=True,
            )
            self._started = True
        logger.info('TelemetryCollector started (interval=%ss)', interval_seconds)

    def stop(self) -> None:
        """Unregister the scheduler handler (job row left enabled=False)."""
        with self._lock:
            if not self._started:
                return
            try:
                get_scheduler().unregister_handler(JOB_TELEMETRY_COLLECT)
            except Exception:
                pass
            try:
                from core.database import get_database
                get_database().upsert_job(
                    name=JOB_TELEMETRY_COLLECT,
                    enabled=False,
                )
            except Exception:
                logger.debug('Could not disable telemetry job row', exc_info=True)
            self._started = False
        logger.info('TelemetryCollector stopped')


_default_collector: Optional[TelemetryCollector] = None
_default_collector_lock = threading.Lock()


def get_collector() -> TelemetryCollector:
    """Return the process-wide singleton :class:`TelemetryCollector`."""
    global _default_collector
    if _default_collector is None:
        with _default_collector_lock:
            if _default_collector is None:
                _default_collector = TelemetryCollector()
    return _default_collector


def sample_once(*args: Any, **kwargs: Any) -> Dict[str, Any]:
    """Module-level alias for :meth:`TelemetryCollector.sample_once`."""
    return get_collector().sample_once(*args, **kwargs)
