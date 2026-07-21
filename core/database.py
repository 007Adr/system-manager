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

import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List, Optional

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
                       since: Optional[float] = None) -> List[IncidentRecord]:
        if self._conn is None:
            return []
        query = 'SELECT id, timestamp, category, level, title, message FROM incidents'
        clauses = []
        params: list = []
        if level and level.lower() != 'all':
            clauses.append('level = ?')
            params.append(level)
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
