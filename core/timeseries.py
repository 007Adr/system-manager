"""Embedded DuckDB store for high-volume telemetry samples.

Persists host / latency / network / security / Proxmox time series under
``~/.system_manager/telemetry.duckdb`` via :func:`core.paths.get_config_path`.

DuckDB is an optional dependency: if the package is missing or the file
cannot be opened, :attr:`TimeSeriesStore.available` is ``False`` and all
write/query methods become no-ops (empty results). Callers must tolerate
degraded mode.

Thread-safety: every access is serialized through an internal lock.
"""
from __future__ import annotations

import json
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Union

from core.logging_config import get_logger
from core.paths import get_config_path

logger = get_logger(__name__)

_DB_FILENAME = 'telemetry.duckdb'
_DEFAULT_RETENTION_DAYS = 14

try:
    import duckdb as _duckdb
except ImportError:  # pragma: no cover - optional dependency
    _duckdb = None  # type: ignore[assignment]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS samples_host (
    ts DOUBLE NOT NULL,
    cpu_percent DOUBLE,
    memory_percent DOUBLE,
    memory_used BIGINT,
    memory_available BIGINT,
    disk_read_rate_bps DOUBLE,
    disk_write_rate_bps DOUBLE
);
CREATE TABLE IF NOT EXISTS samples_latency (
    ts DOUBLE NOT NULL,
    target VARCHAR NOT NULL,
    latency_ms DOUBLE,
    avg_ms DOUBLE,
    jitter_ms DOUBLE,
    loss_pct DOUBLE
);
CREATE TABLE IF NOT EXISTS samples_net (
    ts DOUBLE NOT NULL,
    bytes_sent BIGINT,
    bytes_recv BIGINT,
    packets_sent BIGINT,
    packets_recv BIGINT,
    bytes_sent_rate DOUBLE,
    bytes_recv_rate DOUBLE
);
CREATE TABLE IF NOT EXISTS samples_security (
    ts DOUBLE NOT NULL,
    score INTEGER,
    grade VARCHAR,
    factors VARCHAR
);
CREATE TABLE IF NOT EXISTS samples_proxmox (
    ts DOUBLE NOT NULL,
    node VARCHAR,
    vmid INTEGER,
    name VARCHAR,
    status VARCHAR,
    cpu DOUBLE,
    mem_percent DOUBLE,
    details VARCHAR
);
CREATE TABLE IF NOT EXISTS samples_host_5m (
    bucket_ts DOUBLE NOT NULL,
    cpu_avg DOUBLE,
    cpu_max DOUBLE,
    memory_avg DOUBLE,
    memory_max DOUBLE,
    sample_count INTEGER
);
"""

RowLike = Union[Dict[str, Any], Sequence[Any]]


def _as_rows(data: Union[RowLike, Iterable[RowLike]]) -> List[RowLike]:
    if isinstance(data, dict):
        return [data]
    if isinstance(data, (list, tuple)) and data and not isinstance(data[0], (dict, list, tuple)):
        # single positional tuple/list row
        return [data]  # type: ignore[list-item]
    return list(data)  # type: ignore[arg-type]


class TimeSeriesStore:
    """Singleton-style DuckDB wrapper for telemetry samples."""

    def __init__(self, path: Optional[str] = None) -> None:
        self.path = path or get_config_path(_DB_FILENAME)
        self._lock = threading.Lock()
        self._conn = None
        self._connect()

    def _connect(self) -> None:
        if _duckdb is None:
            logger.warning(
                'duckdb is not installed; time-series store unavailable '
                '(pip install duckdb). Path would be %s',
                self.path,
            )
            return
        try:
            self._conn = _duckdb.connect(self.path)
            with self._lock:
                self._conn.execute(_SCHEMA)
        except Exception:
            logger.exception('Failed to open/initialize DuckDB store at %s', self.path)
            self._conn = None

    @property
    def available(self) -> bool:
        return self._conn is not None

    def _executemany(self, sql: str, rows: List[tuple]) -> None:
        if self._conn is None or not rows:
            return
        try:
            with self._lock:
                self._conn.executemany(sql, rows)
        except Exception:
            logger.exception('DuckDB executemany failed')

    # --- inserts (batch-friendly) -------------------------------------------

    def insert_host(self, rows: Union[RowLike, Iterable[RowLike]]) -> None:
        prepared: List[tuple] = []
        for row in _as_rows(rows):
            if isinstance(row, dict):
                prepared.append((
                    float(row.get('ts', time.time())),
                    row.get('cpu_percent'),
                    row.get('memory_percent'),
                    row.get('memory_used'),
                    row.get('memory_available'),
                    row.get('disk_read_rate_bps'),
                    row.get('disk_write_rate_bps'),
                ))
            else:
                prepared.append(tuple(row))
        self._executemany(
            'INSERT INTO samples_host VALUES (?, ?, ?, ?, ?, ?, ?)',
            prepared,
        )

    def insert_latency(self, rows: Union[RowLike, Iterable[RowLike]]) -> None:
        prepared: List[tuple] = []
        for row in _as_rows(rows):
            if isinstance(row, dict):
                prepared.append((
                    float(row.get('ts', time.time())),
                    str(row.get('target', '')),
                    row.get('latency_ms'),
                    row.get('avg_ms'),
                    row.get('jitter_ms'),
                    row.get('loss_pct'),
                ))
            else:
                prepared.append(tuple(row))
        self._executemany(
            'INSERT INTO samples_latency VALUES (?, ?, ?, ?, ?, ?)',
            prepared,
        )

    def insert_net(self, rows: Union[RowLike, Iterable[RowLike]]) -> None:
        prepared: List[tuple] = []
        for row in _as_rows(rows):
            if isinstance(row, dict):
                prepared.append((
                    float(row.get('ts', time.time())),
                    row.get('bytes_sent'),
                    row.get('bytes_recv'),
                    row.get('packets_sent'),
                    row.get('packets_recv'),
                    row.get('bytes_sent_rate'),
                    row.get('bytes_recv_rate'),
                ))
            else:
                prepared.append(tuple(row))
        self._executemany(
            'INSERT INTO samples_net VALUES (?, ?, ?, ?, ?, ?, ?)',
            prepared,
        )

    def insert_security(self, rows: Union[RowLike, Iterable[RowLike]]) -> None:
        prepared: List[tuple] = []
        for row in _as_rows(rows):
            if isinstance(row, dict):
                factors = row.get('factors')
                if not isinstance(factors, str):
                    factors = json.dumps(factors or [], ensure_ascii=False)
                prepared.append((
                    float(row.get('ts', time.time())),
                    row.get('score'),
                    row.get('grade'),
                    factors,
                ))
            else:
                prepared.append(tuple(row))
        self._executemany(
            'INSERT INTO samples_security VALUES (?, ?, ?, ?)',
            prepared,
        )

    def insert_proxmox(self, rows: Union[RowLike, Iterable[RowLike]]) -> None:
        prepared: List[tuple] = []
        for row in _as_rows(rows):
            if isinstance(row, dict):
                details = row.get('details')
                if details is not None and not isinstance(details, str):
                    details = json.dumps(details, ensure_ascii=False)
                prepared.append((
                    float(row.get('ts', time.time())),
                    row.get('node'),
                    row.get('vmid'),
                    row.get('name'),
                    row.get('status'),
                    row.get('cpu'),
                    row.get('mem_percent'),
                    details,
                ))
            else:
                prepared.append(tuple(row))
        self._executemany(
            'INSERT INTO samples_proxmox VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            prepared,
        )

    # --- queries ------------------------------------------------------------

    def query_latency_series(
        self,
        target: str,
        since_ts: Optional[float] = None,
        limit: int = 1000,
    ) -> List[Dict[str, Any]]:
        if self._conn is None:
            return []
        since = since_ts if since_ts is not None else 0.0
        try:
            with self._lock:
                cur = self._conn.execute(
                    'SELECT ts, target, latency_ms, avg_ms, jitter_ms, loss_pct '
                    'FROM samples_latency '
                    'WHERE target = ? AND ts >= ? '
                    'ORDER BY ts DESC LIMIT ?',
                    [target, since, int(limit)],
                )
                rows = cur.fetchall()
            return [
                {
                    'ts': r[0],
                    'target': r[1],
                    'latency_ms': r[2],
                    'avg_ms': r[3],
                    'jitter_ms': r[4],
                    'loss_pct': r[5],
                }
                for r in rows
            ]
        except Exception:
            logger.exception('Failed to query latency series for %s', target)
            return []

    def query_host_series(
        self,
        since_ts: Optional[float] = None,
        limit: int = 1000,
    ) -> List[Dict[str, Any]]:
        if self._conn is None:
            return []
        since = since_ts if since_ts is not None else 0.0
        try:
            with self._lock:
                cur = self._conn.execute(
                    'SELECT ts, cpu_percent, memory_percent, memory_used, '
                    'memory_available, disk_read_rate_bps, disk_write_rate_bps '
                    'FROM samples_host '
                    'WHERE ts >= ? '
                    'ORDER BY ts DESC LIMIT ?',
                    [since, int(limit)],
                )
                rows = cur.fetchall()
            return [
                {
                    'ts': r[0],
                    'cpu_percent': r[1],
                    'memory_percent': r[2],
                    'memory_used': r[3],
                    'memory_available': r[4],
                    'disk_read_rate_bps': r[5],
                    'disk_write_rate_bps': r[6],
                }
                for r in rows
            ]
        except Exception:
            logger.exception('Failed to query host series')
            return []

    # --- retention ----------------------------------------------------------

    def prune_raw(self, days: int = _DEFAULT_RETENTION_DAYS) -> int:
        """Delete raw samples older than ``days``. Returns approximate rows deleted."""
        if self._conn is None:
            return 0
        cutoff = time.time() - (max(1, int(days)) * 86400)
        total = 0
        tables = (
            'samples_host',
            'samples_latency',
            'samples_net',
            'samples_security',
            'samples_proxmox',
        )
        try:
            with self._lock:
                for table in tables:
                    try:
                        cur = self._conn.execute(
                            f'DELETE FROM {table} WHERE ts < ?',
                            [cutoff],
                        )
                        # DuckDB may expose rowcount via fetchone / changes
                        try:
                            deleted = cur.fetchone()
                            if deleted and deleted[0] is not None:
                                total += int(deleted[0])
                        except Exception:
                            pass
                    except Exception:
                        logger.exception('Failed to prune table %s', table)
        except Exception:
            logger.exception('Failed to prune raw samples')
        return total

    def rollup_and_prune(self, days: int = _DEFAULT_RETENTION_DAYS) -> None:
        """Best-effort 5-minute host rollup then prune raw samples.

        Aggregates ``samples_host`` into ``samples_host_5m`` for rows older
        than the retention window's active band is not attempted; instead we
        roll up everything older than 1 hour that is not yet rolled, then
        prune raw data past ``days``.
        """
        if self._conn is None:
            return
        rollup_before = time.time() - 3600
        try:
            with self._lock:
                self._conn.execute(
                    """
                    INSERT INTO samples_host_5m
                    SELECT
                        FLOOR(ts / 300.0) * 300.0 AS bucket_ts,
                        AVG(cpu_percent),
                        MAX(cpu_percent),
                        AVG(memory_percent),
                        MAX(memory_percent),
                        COUNT(*)::INTEGER
                    FROM samples_host
                    WHERE ts < ?
                      AND FLOOR(ts / 300.0) * 300.0 NOT IN (
                          SELECT bucket_ts FROM samples_host_5m
                      )
                    GROUP BY 1
                    """,
                    [rollup_before],
                )
                # Also prune old rollup buckets beyond retention
                cutoff = time.time() - (max(1, int(days)) * 86400)
                self._conn.execute(
                    'DELETE FROM samples_host_5m WHERE bucket_ts < ?',
                    [cutoff],
                )
        except Exception:
            logger.exception('Host rollup failed (best-effort)')
        self.prune_raw(days=days)

    def close(self) -> None:
        if self._conn is None:
            return
        try:
            with self._lock:
                self._conn.close()
        except Exception:
            logger.exception('Failed to close DuckDB store cleanly')
        finally:
            self._conn = None


_default_ts: Optional[TimeSeriesStore] = None
_default_ts_lock = threading.Lock()


def get_timeseries() -> TimeSeriesStore:
    """Return the process-wide singleton :class:`TimeSeriesStore` instance."""
    global _default_ts
    if _default_ts is None:
        with _default_ts_lock:
            if _default_ts is None:
                _default_ts = TimeSeriesStore()
    return _default_ts
