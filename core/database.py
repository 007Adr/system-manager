"""Lightweight embedded SQLite telemetry store.

Persists alert/incident history so users can review what happened while
they were away (CPU spikes, network degradation, new public shares, ...).

Thread-safety: a single ``sqlite3.Connection`` is opened with
``check_same_thread=False`` and every access is serialized through an
internal ``threading.Lock``. Writes are cheap (single row insert on a
local file) so callers may invoke these methods directly from a Qt
timer callback on the UI thread without noticeable jank; read-heavy
call sites should still route through a ``QThreadPool`` worker to keep
the golden "never block the UI" rule.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from core.logging_config import get_logger
from core.paths import get_config_path

logger = get_logger(__name__)

_DB_FILENAME = 'telemetry.sqlite3'

_SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    category TEXT NOT NULL,
    level TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_timestamp ON incidents(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_level ON incidents(level);

CREATE TABLE IF NOT EXISTS fim_baselines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT UNIQUE NOT NULL,
    sha256 TEXT NOT NULL,
    baseline_at TEXT NOT NULL,
    last_checked TEXT,
    last_status TEXT
);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    details TEXT,
    dry_run INTEGER NOT NULL DEFAULT 0,
    success INTEGER NOT NULL DEFAULT 1,
    message TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_events_timestamp ON audit_events(timestamp DESC);

CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    cron_like TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run REAL,
    next_run REAL,
    payload TEXT
);

CREATE TABLE IF NOT EXISTS job_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id INTEGER NOT NULL,
    started REAL NOT NULL,
    finished REAL,
    success INTEGER,
    message TEXT,
    FOREIGN KEY (job_id) REFERENCES jobs(id)
);
CREATE INDEX IF NOT EXISTS idx_job_runs_job_id ON job_runs(job_id);
"""


@dataclass
class IncidentRecord:
    id: int
    timestamp: float
    category: str
    level: str
    title: str
    message: str


@dataclass
class FimBaselineRecord:
    id: int
    path: str
    sha256: str
    baseline_at: str
    last_checked: Optional[str]
    last_status: Optional[str]


@dataclass
class AuditEventRecord:
    id: int
    timestamp: float
    actor: str
    action: str
    target: str
    details: str
    dry_run: bool
    success: bool
    message: str


@dataclass
class JobRecord:
    id: int
    name: str
    cron_like: Optional[str]
    enabled: bool
    last_run: Optional[float]
    next_run: Optional[float]
    payload: Optional[str]


@dataclass
class JobRunRecord:
    id: int
    job_id: int
    started: float
    finished: Optional[float]
    success: Optional[bool]
    message: Optional[str]


class Database:
    """Singleton-style SQLite wrapper for the incidents/telemetry table."""

    def __init__(self, path: Optional[str] = None) -> None:
        self.path = path or get_config_path(_DB_FILENAME)
        self._lock = threading.Lock()
        self._conn: Optional[sqlite3.Connection] = None
        self._connect()

    def _connect(self) -> None:
        try:
            self._conn = sqlite3.connect(self.path, check_same_thread=False)
            self._conn.execute('PRAGMA journal_mode=WAL;')
            self._conn.execute('PRAGMA synchronous=NORMAL;')
            with self._lock:
                self._conn.executescript(_SCHEMA)
                self._conn.commit()
        except sqlite3.Error:
            logger.exception('Failed to open/initialize telemetry database at %s', self.path)
            self._conn = None

    @property
    def available(self) -> bool:
        return self._conn is not None

    def log_incident(self, category: str, level: str, title: str, message: str,
                      timestamp: Optional[float] = None) -> None:
        """Insert a new incident row. Best-effort: logs and swallows errors
        so a telemetry failure can never crash an alert callback."""
        if self._conn is None:
            return
        ts = timestamp if timestamp is not None else time.time()
        try:
            with self._lock:
                self._conn.execute(
                    'INSERT INTO incidents (timestamp, category, level, title, message) '
                    'VALUES (?, ?, ?, ?, ?)',
                    (ts, category, level, title, message),
                )
                self._conn.commit()
        except sqlite3.Error:
            logger.exception('Failed to persist incident "%s"', title)

    def get_incidents(self, limit: int = 500, level: Optional[str] = None,
                       since: Optional[float] = None,
                       category: Optional[str] = None) -> List[IncidentRecord]:
        if self._conn is None:
            return []
        query = 'SELECT id, timestamp, category, level, title, message FROM incidents'
        clauses = []
        params: list = []
        if level and level.lower() != 'all':
            clauses.append('level = ?')
            params.append(level)
        if category and category.lower() != 'all':
            clauses.append('category = ?')
            params.append(category)
        if since is not None:
            clauses.append('timestamp >= ?')
            params.append(since)
        if clauses:
            query += ' WHERE ' + ' AND '.join(clauses)
        query += ' ORDER BY timestamp DESC LIMIT ?'
        params.append(int(limit))
        try:
            with self._lock:
                cur = self._conn.execute(query, params)
                rows = cur.fetchall()
            return [IncidentRecord(*row) for row in rows]
        except sqlite3.Error:
            logger.exception('Failed to read incidents from telemetry database')
            return []

    def count_incidents(self) -> int:
        if self._conn is None:
            return 0
        try:
            with self._lock:
                cur = self._conn.execute('SELECT COUNT(*) FROM incidents')
                (count,) = cur.fetchone()
            return int(count)
        except sqlite3.Error:
            logger.exception('Failed to count incidents')
            return 0

    def prune_older_than(self, days: int = 30) -> int:
        """Delete incidents older than ``days`` days. Returns rows deleted."""
        if self._conn is None:
            return 0
        cutoff = time.time() - (days * 86400)
        try:
            with self._lock:
                cur = self._conn.execute('DELETE FROM incidents WHERE timestamp < ?', (cutoff,))
                self._conn.commit()
                return cur.rowcount if cur.rowcount is not None else 0
        except sqlite3.Error:
            logger.exception('Failed to prune old incidents')
            return 0

    # --- File Integrity Monitoring (FIM) baselines --------------------------

    def add_or_update_fim_baseline(self, path: str, sha256: str,
                                    baseline_at: Optional[str] = None) -> None:
        """Insert or refresh the stored baseline hash for ``path``.
        Best-effort: logs and swallows errors, mirroring :meth:`log_incident`."""
        if self._conn is None:
            return
        ts = baseline_at if baseline_at is not None else datetime.now(timezone.utc).isoformat()
        try:
            with self._lock:
                self._conn.execute(
                    'INSERT INTO fim_baselines (path, sha256, baseline_at, last_checked, last_status) '
                    'VALUES (?, ?, ?, ?, ?) '
                    'ON CONFLICT(path) DO UPDATE SET sha256=excluded.sha256, '
                    'baseline_at=excluded.baseline_at, last_checked=excluded.last_checked, '
                    'last_status=excluded.last_status',
                    (path, sha256, ts, ts, 'unchanged'),
                )
                self._conn.commit()
        except sqlite3.Error:
            logger.exception('Failed to persist FIM baseline for "%s"', path)

    def update_fim_status(self, path: str, last_status: str,
                           last_checked: Optional[str] = None) -> None:
        """Update the last-checked timestamp/status for an existing baseline
        row without touching the stored hash (used after each integrity
        check pass, including for "modified"/"missing" outcomes)."""
        if self._conn is None:
            return
        ts = last_checked if last_checked is not None else datetime.now(timezone.utc).isoformat()
        try:
            with self._lock:
                self._conn.execute(
                    'UPDATE fim_baselines SET last_checked = ?, last_status = ? WHERE path = ?',
                    (ts, last_status, path),
                )
                self._conn.commit()
        except sqlite3.Error:
            logger.exception('Failed to update FIM status for "%s"', path)

    def get_fim_baselines(self) -> List[FimBaselineRecord]:
        if self._conn is None:
            return []
        try:
            with self._lock:
                cur = self._conn.execute(
                    'SELECT id, path, sha256, baseline_at, last_checked, last_status '
                    'FROM fim_baselines ORDER BY path ASC'
                )
                rows = cur.fetchall()
            return [FimBaselineRecord(*row) for row in rows]
        except sqlite3.Error:
            logger.exception('Failed to read FIM baselines from telemetry database')
            return []

    def delete_fim_baseline(self, path: str) -> None:
        if self._conn is None:
            return
        try:
            with self._lock:
                self._conn.execute('DELETE FROM fim_baselines WHERE path = ?', (path,))
                self._conn.commit()
        except sqlite3.Error:
            logger.exception('Failed to delete FIM baseline for "%s"', path)

    # --- Audit events -------------------------------------------------------

    def log_audit_event(
        self,
        action: str,
        details: Optional[Any] = None,
        actor: str = 'system',
        target: str = '',
        dry_run: bool = False,
        success: bool = True,
        message: str = '',
        timestamp: Optional[float] = None,
    ) -> None:
        """Persist an audit trail row. Best-effort: never raises to callers."""
        if self._conn is None:
            return
        ts = timestamp if timestamp is not None else time.time()
        if details is None:
            details_text = ''
        elif isinstance(details, str):
            details_text = details
        else:
            try:
                details_text = json.dumps(details, ensure_ascii=False, default=str)
            except Exception:
                details_text = str(details)
        try:
            with self._lock:
                self._conn.execute(
                    'INSERT INTO audit_events '
                    '(timestamp, actor, action, target, details, dry_run, success, message) '
                    'VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                    (
                        ts,
                        actor or 'system',
                        action,
                        target or '',
                        details_text,
                        1 if dry_run else 0,
                        1 if success else 0,
                        message or '',
                    ),
                )
                self._conn.commit()
        except sqlite3.Error:
            logger.exception('Failed to persist audit event "%s"', action)

    def get_audit_events(self, limit: int = 200) -> List[AuditEventRecord]:
        if self._conn is None:
            return []
        try:
            with self._lock:
                cur = self._conn.execute(
                    'SELECT id, timestamp, actor, action, target, details, '
                    'dry_run, success, message '
                    'FROM audit_events ORDER BY timestamp DESC LIMIT ?',
                    (int(limit),),
                )
                rows = cur.fetchall()
            return [
                AuditEventRecord(
                    id=r[0],
                    timestamp=r[1],
                    actor=r[2],
                    action=r[3],
                    target=r[4] or '',
                    details=r[5] or '',
                    dry_run=bool(r[6]),
                    success=bool(r[7]),
                    message=r[8] or '',
                )
                for r in rows
            ]
        except sqlite3.Error:
            logger.exception('Failed to read audit events')
            return []

    # --- Persistent jobs ----------------------------------------------------

    def upsert_job(
        self,
        name: str,
        cron_like: Optional[str] = None,
        enabled: bool = True,
        next_run: Optional[float] = None,
        payload: Optional[Any] = None,
        last_run: Optional[float] = None,
    ) -> None:
        """Insert or update a named job definition."""
        if self._conn is None:
            return
        if payload is None:
            payload_text = None
        elif isinstance(payload, str):
            payload_text = payload
        else:
            try:
                payload_text = json.dumps(payload, ensure_ascii=False, default=str)
            except Exception:
                payload_text = str(payload)
        try:
            with self._lock:
                self._conn.execute(
                    'INSERT INTO jobs (name, cron_like, enabled, last_run, next_run, payload) '
                    'VALUES (?, ?, ?, ?, ?, ?) '
                    'ON CONFLICT(name) DO UPDATE SET '
                    'cron_like=COALESCE(excluded.cron_like, jobs.cron_like), '
                    'enabled=excluded.enabled, '
                    'next_run=COALESCE(excluded.next_run, jobs.next_run), '
                    'payload=COALESCE(excluded.payload, jobs.payload), '
                    'last_run=COALESCE(excluded.last_run, jobs.last_run)',
                    (
                        name,
                        cron_like,
                        1 if enabled else 0,
                        last_run,
                        next_run,
                        payload_text,
                    ),
                )
                self._conn.commit()
        except sqlite3.Error:
            logger.exception('Failed to upsert job "%s"', name)

    def list_jobs(self) -> List[JobRecord]:
        if self._conn is None:
            return []
        try:
            with self._lock:
                cur = self._conn.execute(
                    'SELECT id, name, cron_like, enabled, last_run, next_run, payload '
                    'FROM jobs ORDER BY name ASC'
                )
                rows = cur.fetchall()
            return [
                JobRecord(
                    id=r[0],
                    name=r[1],
                    cron_like=r[2],
                    enabled=bool(r[3]),
                    last_run=r[4],
                    next_run=r[5],
                    payload=r[6],
                )
                for r in rows
            ]
        except sqlite3.Error:
            logger.exception('Failed to list jobs')
            return []

    def record_job_run(
        self,
        job_id: int,
        started: float,
        finished: Optional[float] = None,
        success: Optional[bool] = None,
        message: str = '',
    ) -> None:
        if self._conn is None:
            return
        success_int = None if success is None else (1 if success else 0)
        try:
            with self._lock:
                self._conn.execute(
                    'INSERT INTO job_runs (job_id, started, finished, success, message) '
                    'VALUES (?, ?, ?, ?, ?)',
                    (int(job_id), started, finished, success_int, message or ''),
                )
                self._conn.commit()
        except sqlite3.Error:
            logger.exception('Failed to record job run for job_id=%s', job_id)

    def get_due_jobs(self, now: Optional[float] = None) -> List[JobRecord]:
        """Return enabled jobs whose ``next_run`` is due (or never scheduled)."""
        if self._conn is None:
            return []
        ts = now if now is not None else time.time()
        try:
            with self._lock:
                cur = self._conn.execute(
                    'SELECT id, name, cron_like, enabled, last_run, next_run, payload '
                    'FROM jobs '
                    'WHERE enabled = 1 AND (next_run IS NULL OR next_run <= ?) '
                    'ORDER BY COALESCE(next_run, 0) ASC',
                    (ts,),
                )
                rows = cur.fetchall()
            return [
                JobRecord(
                    id=r[0],
                    name=r[1],
                    cron_like=r[2],
                    enabled=bool(r[3]),
                    last_run=r[4],
                    next_run=r[5],
                    payload=r[6],
                )
                for r in rows
            ]
        except sqlite3.Error:
            logger.exception('Failed to fetch due jobs')
            return []

    def mark_job_ran(
        self,
        job_id: int,
        last_run: Optional[float] = None,
        next_run: Optional[float] = None,
    ) -> None:
        """Update ``last_run`` / ``next_run`` after a job execution."""
        if self._conn is None:
            return
        ran_at = last_run if last_run is not None else time.time()
        try:
            with self._lock:
                if next_run is None:
                    self._conn.execute(
                        'UPDATE jobs SET last_run = ? WHERE id = ?',
                        (ran_at, int(job_id)),
                    )
                else:
                    self._conn.execute(
                        'UPDATE jobs SET last_run = ?, next_run = ? WHERE id = ?',
                        (ran_at, next_run, int(job_id)),
                    )
                self._conn.commit()
        except sqlite3.Error:
            logger.exception('Failed to mark job_id=%s as ran', job_id)

    def close(self) -> None:
        if self._conn is None:
            return
        try:
            with self._lock:
                self._conn.close()
        except sqlite3.Error:
            logger.exception('Failed to close telemetry database cleanly')
        finally:
            self._conn = None


_default_db: Optional[Database] = None
_default_db_lock = threading.Lock()


def get_database() -> Database:
    """Return the process-wide singleton :class:`Database` instance."""
    global _default_db
    if _default_db is None:
        with _default_db_lock:
            if _default_db is None:
                _default_db = Database()
    return _default_db
