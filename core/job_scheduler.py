"""Local persistent job scheduler (no APScheduler).

Jobs are stored in the SQLite :class:`core.database.Database` and executed
when :meth:`JobScheduler.tick` finds due rows. Handlers are registered by
name in-process; unknown job names are skipped with a warning.

Built-in job name constants (handlers registered by collector / self-heal
later)::

    telemetry_collect, retention, self_heal_tick, hunt_tick
"""
from __future__ import annotations

import json
import threading
import time
from typing import Any, Callable, Dict, Optional

from core.database import JobRecord, get_database
from core.logging_config import get_logger

logger = get_logger(__name__)

# Reserved job names for upcoming modules (handlers registered later).
JOB_TELEMETRY_COLLECT = 'telemetry_collect'
JOB_RETENTION = 'retention'
JOB_SELF_HEAL_TICK = 'self_heal_tick'
JOB_HUNT_TICK = 'hunt_tick'

BUILTIN_JOB_NAMES = (
    JOB_TELEMETRY_COLLECT,
    JOB_RETENTION,
    JOB_SELF_HEAL_TICK,
    JOB_HUNT_TICK,
)

Handler = Callable[[Optional[Dict[str, Any]]], Any]


def _parse_payload(raw: Optional[str]) -> Dict[str, Any]:
    if not raw:
        return {}
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else {'value': data}
    except Exception:
        return {'raw': raw}


def _interval_from_job(job: JobRecord, payload: Dict[str, Any]) -> Optional[float]:
    """Resolve interval seconds from payload or ``cron_like`` (`interval:N`)."""
    for key in ('interval_seconds', 'interval'):
        if key in payload:
            try:
                return float(payload[key])
            except (TypeError, ValueError):
                pass
    cron = (job.cron_like or '').strip()
    if cron.startswith('interval:'):
        try:
            return float(cron.split(':', 1)[1])
        except (TypeError, ValueError):
            pass
    return None


class JobScheduler:
    """Tick-driven scheduler backed by SQLite job rows."""

    def __init__(self) -> None:
        self._handlers: Dict[str, Handler] = {}
        self._lock = threading.Lock()
        self._running_names: set = set()

    def register_handler(self, name: str, callback: Handler) -> None:
        """Bind ``callback(payload_dict)`` to job ``name``."""
        with self._lock:
            self._handlers[name] = callback
        logger.debug('Registered job handler: %s', name)

    def unregister_handler(self, name: str) -> None:
        with self._lock:
            self._handlers.pop(name, None)

    def schedule_interval(
        self,
        name: str,
        interval_seconds: float,
        payload_dict: Optional[Dict[str, Any]] = None,
        enabled: bool = True,
        run_immediately: bool = False,
    ) -> None:
        """Upsert an interval job and set ``next_run`` relative to now."""
        interval = max(1.0, float(interval_seconds))
        payload = dict(payload_dict or {})
        payload['interval_seconds'] = interval
        now = time.time()
        next_run = now if run_immediately else now + interval
        get_database().upsert_job(
            name=name,
            cron_like=f'interval:{int(interval)}',
            enabled=enabled,
            next_run=next_run,
            payload=payload,
        )

    def tick(self, now: Optional[float] = None, run_in_thread: bool = True) -> int:
        """Check due jobs and run matching handlers.

        Returns the number of jobs started (or completed synchronously).
        """
        ts = now if now is not None else time.time()
        due = get_database().get_due_jobs(ts)
        started = 0
        for job in due:
            with self._lock:
                handler = self._handlers.get(job.name)
                if job.name in self._running_names:
                    continue
            if handler is None:
                logger.debug('No handler for due job "%s"; skipping', job.name)
                continue
            payload = _parse_payload(job.payload)
            interval = _interval_from_job(job, payload)
            # Reserve next_run before execution to avoid re-entry on rapid ticks.
            next_run = (ts + interval) if interval else None
            get_database().mark_job_ran(job.id, last_run=ts, next_run=next_run)

            if run_in_thread:
                with self._lock:
                    self._running_names.add(job.name)
                thread = threading.Thread(
                    target=self._run_job,
                    args=(job, handler, payload, ts),
                    name=f'job-{job.name}',
                    daemon=True,
                )
                thread.start()
            else:
                self._run_job(job, handler, payload, ts)
            started += 1
        return started

    def _run_job(
        self,
        job: JobRecord,
        handler: Handler,
        payload: Dict[str, Any],
        started: float,
    ) -> None:
        success = False
        message = ''
        try:
            result = handler(payload)
            success = True
            if result is not None:
                message = str(result)[:500]
        except Exception as exc:
            message = f'{type(exc).__name__}: {exc}'
            logger.exception('Job "%s" failed', job.name)
        finally:
            finished = time.time()
            try:
                get_database().record_job_run(
                    job_id=job.id,
                    started=started,
                    finished=finished,
                    success=success,
                    message=message,
                )
            except Exception:
                logger.exception('Failed to record run for job "%s"', job.name)
            with self._lock:
                self._running_names.discard(job.name)


_default_scheduler: Optional[JobScheduler] = None
_default_scheduler_lock = threading.Lock()


def get_scheduler() -> JobScheduler:
    """Return the process-wide singleton :class:`JobScheduler`."""
    global _default_scheduler
    if _default_scheduler is None:
        with _default_scheduler_lock:
            if _default_scheduler is None:
                _default_scheduler = JobScheduler()
    return _default_scheduler
