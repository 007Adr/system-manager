import time
from collections import deque
from typing import Any, Dict, List, Optional, Tuple

import pyqtgraph as pg
from PySide6.QtCore import QThreadPool, QTimer, Qt
from PySide6.QtWidgets import (
    QButtonGroup, QHBoxLayout, QLabel, QLineEdit, QPushButton,
    QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from core.logging_config import get_logger
from core.timeseries import get_timeseries
from modules.network.latency import get_default_monitor, PingMonitor
from ui.workers import FuncWorker

logger = get_logger(__name__)

HISTORY_REFRESH_MS = 30_000

# Range key → (seconds lookback or None for live, query limit, French label)
_HISTORY_RANGES: Dict[str, Tuple[Optional[int], int, str]] = {
    'live': (None, 0, 'Live'),
    '1h': (3600, 500, '1 h'),
    '24h': (86400, 3000, '24 h'),
}

_RANGE_BTN_STYLE = """
    QPushButton {
        background: #1A2436;
        color: #94A3B8;
        border: 1px solid #334155;
        border-radius: 4px;
        padding: 4px 10px;
        font-size: 11px;
        font-weight: 600;
    }
    QPushButton:checked {
        background: #223049;
        color: #22D3EE;
        border-color: #22D3EE;
    }
    QPushButton:hover { color: #E2E8F0; }
"""


class LatencyView(QWidget):
    def __init__(self, parent=None, history=120):
        super().__init__(parent)
        self.history_len = history
        self.monitor: PingMonitor = get_default_monitor()
        self.pool = QThreadPool.globalInstance()
        self._history_range = 'live'
        self._history_worker_running = False

        # per-target histories and curves
        self.lat_histories: Dict[str, deque] = {}
        self.curves: Dict[str, pg.PlotDataItem] = {}

        layout = QVBoxLayout(self)
        header = QLabel('<b>Latence</b>')
        layout.addWidget(header)

        ctrl_row = QHBoxLayout()
        # show current targets as comma-separated
        self.target_input = QLineEdit(', '.join(self.monitor.list_targets()))
        self.target_input.setPlaceholderText(
            'Liste de cibles séparées par des virgules (ex: 8.8.8.8,1.1.1.1)'
        )
        self.set_btn = QPushButton('Appliquer')
        self.set_btn.clicked.connect(self._on_set_target)
        ctrl_row.addWidget(QLabel('Cibles:'))
        ctrl_row.addWidget(self.target_input)
        ctrl_row.addWidget(self.set_btn)
        ctrl_row.addStretch()
        layout.addLayout(ctrl_row)

        # History range: live deque vs DuckDB 1h / 24h
        range_row = QHBoxLayout()
        range_row.setSpacing(6)
        range_caption = QLabel('Historique:')
        range_caption.setStyleSheet('color: #94A3B8; font-size: 11px;')
        range_row.addWidget(range_caption)
        self._range_group = QButtonGroup(self)
        self._range_group.setExclusive(True)
        for key, (_lb, _lim, label) in _HISTORY_RANGES.items():
            btn = QPushButton(label)
            btn.setCheckable(True)
            btn.setChecked(key == 'live')
            btn.setStyleSheet(_RANGE_BTN_STYLE)
            btn.setProperty('range_key', key)
            self._range_group.addButton(btn)
            range_row.addWidget(btn)
        self._range_group.buttonClicked.connect(self._on_history_range_clicked)
        self.history_status = QLabel('')
        self.history_status.setStyleSheet('color: #64748B; font-size: 11px;')
        range_row.addWidget(self.history_status)
        range_row.addStretch()
        layout.addLayout(range_row)

        # plot — X axis is sample index 0..N-1 (oldest → newest), not
        # relative-negative seconds which confused operators.
        self.plot = pg.PlotWidget(title='Ping (ms) — Live')
        self.plot.showGrid(x=True, y=True)
        self.plot.setLabel('left', 'Temps (ms)')
        self.plot.setLabel('bottom', 'Échantillons (ancien → récent)')
        self.plot.addLegend(offset=(10, 10))
        layout.addWidget(self.plot, stretch=3)

        # stats table with Action column
        self.stats_table = QTableWidget(0, 5)
        self.stats_table.setHorizontalHeaderLabels(
            ['Cible', 'Moyenne (ms)', 'Jitter (ms)', 'Perte (%)', 'Action']
        )
        self.stats_table.setAlternatingRowColors(True)
        layout.addWidget(QLabel('<i>Statistiques par cible</i>'))
        layout.addWidget(self.stats_table, stretch=1)

        # timer to refresh UI (live curves + stats)
        self.ui_timer = QTimer(self)
        self.ui_timer.setInterval(1000)
        self.ui_timer.timeout.connect(self._on_refresh)
        self.ui_timer.start()

        self.history_timer = QTimer(self)
        self.history_timer.setInterval(HISTORY_REFRESH_MS)
        self.history_timer.timeout.connect(self._refresh_history_series)

        # register callback
        self.monitor.register_callback(self._on_sample)

        # initialize UI targets
        self._ensure_targets_ui(self.monitor.list_targets())

    def _on_history_range_clicked(self, btn: QPushButton) -> None:
        key = btn.property('range_key') or 'live'
        if key == self._history_range:
            return
        self._history_range = key
        label = _HISTORY_RANGES[key][2]
        self.plot.setTitle(f'Ping (ms) — {label}')
        if key == 'live':
            self.history_timer.stop()
            self.history_status.setText('')
            self.plot.setLabel('bottom', 'Échantillons (ancien → récent)')
            return
        self.plot.setLabel('bottom', 'Échantillons historiques (ancien → récent)')
        self.history_status.setText('Chargement de l\'historique…')
        self.history_timer.start()
        self._refresh_history_series()

    @staticmethod
    def _fetch_latency_history(
        targets: List[str], range_key: str
    ) -> Dict[str, Any]:
        lookback, limit, _ = _HISTORY_RANGES.get(range_key, _HISTORY_RANGES['1h'])
        store = get_timeseries()
        if not store.available:
            return {'available': False, 'series': {}}
        since = time.time() - float(lookback or 3600)
        series: Dict[str, List[Optional[float]]] = {}
        for target in targets:
            rows = store.query_latency_series(target, since_ts=since, limit=limit)
            # oldest → newest
            rows = list(reversed(rows))
            vals: List[Optional[float]] = []
            for r in rows:
                v = r.get('latency_ms')
                if v is None:
                    v = r.get('avg_ms')
                vals.append(float(v) if v is not None else None)
            series[target] = vals
        return {'available': True, 'series': series}

    def _refresh_history_series(self) -> None:
        if self._history_range == 'live' or self._history_worker_running:
            return
        targets = list(self.lat_histories.keys())
        if not targets:
            self.history_status.setText('Aucune cible')
            return
        self._history_worker_running = True
        worker = FuncWorker(self._fetch_latency_history, targets, self._history_range)
        worker.signals.finished.connect(self._on_history_loaded)
        self.pool.start(worker)

    def _on_history_loaded(self, result) -> None:
        self._history_worker_running = False
        if self._history_range == 'live':
            return
        if isinstance(result, Exception):
            logger.exception('Latency history query failed')
            self.history_status.setText('Historique: erreur de lecture')
            return
        if not result or not result.get('available'):
            self.history_status.setText('Historique indisponible (DuckDB)')
            for t, curve in self.curves.items():
                try:
                    curve.setData([], [])
                except Exception:
                    pass
            return
        series = result.get('series') or {}
        total = 0
        for t, vals in series.items():
            if t not in self.curves:
                continue
            y = [v if v is not None else float('nan') for v in vals]
            x = list(range(len(y)))
            try:
                self.curves[t].setData(x, y)
            except Exception:
                pass
            total += len(vals)
        if total == 0:
            self.history_status.setText('Aucun échantillon sur cette plage')
        else:
            self.history_status.setText(f'{total} échantillon(s) chargés')

    def _ensure_targets_ui(self, targets: List[str]):
        # add missing targets
        current = set(self.lat_histories.keys())
        new_set = set(targets)
        for t in new_set - current:
            self.lat_histories[t] = deque([None] * self.history_len, maxlen=self.history_len)
            color = pg.intColor(len(self.curves), maxValue=max(6, len(targets)))
            curve = self.plot.plot(pen=pg.mkPen(color=color, width=2), name=t)
            self.curves[t] = curve
        # remove old targets
        for t in current - new_set:
            # remove curve
            try:
                self.plot.removeItem(self.curves[t])
            except Exception:
                pass
            self.curves.pop(t, None)
            self.lat_histories.pop(t, None)
        # rebuild stats table rows
        self._rebuild_stats_table()
        if self._history_range != 'live':
            self._refresh_history_series()

    def _rebuild_stats_table(self):
        targets = list(self.lat_histories.keys())
        self.stats_table.setRowCount(len(targets))
        for r, t in enumerate(targets):
            item = QTableWidgetItem(t)
            item.setFlags(item.flags() ^ Qt.ItemIsEditable)
            self.stats_table.setItem(r, 0, item)
            for c in range(1, 4):
                it = QTableWidgetItem('')
                it.setFlags(it.flags() ^ Qt.ItemIsEditable)
                it.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
                self.stats_table.setItem(r, c, it)
            # action button (Pause/Resume)
            btn = QPushButton('Pause' if self.monitor.is_running(t) else 'Reprendre')
            btn.clicked.connect(lambda _, targ=t, b=btn: self._toggle_target(targ, b))
            self.stats_table.setCellWidget(r, 4, btn)

    def _on_set_target(self):
        txt = self.target_input.text().strip()
        if not txt:
            return
        targets = [t.strip() for t in txt.split(',') if t.strip()]
        if not targets:
            return
        self.monitor.set_targets(targets)
        self._ensure_targets_ui(targets)

    def focus_target(self, target: str, *, replace: bool = False) -> None:
        """Add (or replace) a ping target and refresh the UI."""
        target = (target or '').strip()
        if not target:
            return
        if replace:
            targets = [target]
        else:
            current = list(self.monitor.list_targets())
            if target in current:
                targets = current
            else:
                targets = current + [target]
        self.target_input.setText(', '.join(targets))
        self.monitor.set_targets(targets)
        self._ensure_targets_ui(targets)

    def _on_sample(self, target: str, ts: float, latency_ms: Optional[float]):
        # called from worker thread; append to appropriate history
        try:
            if target not in self.lat_histories:
                # ensure UI structures exist
                self._ensure_targets_ui(self.monitor.list_targets())
            self.lat_histories[target].append(latency_ms)
        except Exception:
            pass

    def _on_refresh(self):
        # Live curves only when in live mode; historical curves are set by DuckDB load
        if self._history_range == 'live':
            targets = list(self.lat_histories.keys())
            for t in targets:
                vals = [v if v is not None else float('nan') for v in list(self.lat_histories[t])]
                x = list(range(len(vals)))
                try:
                    self.curves[t].setData(x, vals)
                except Exception:
                    pass
        # update stats table from monitor (always live stats)
        stats = self.monitor.get_all_stats()
        targets = list(self.lat_histories.keys())
        for r, t in enumerate(targets):
            s = stats.get(t, (None, None, 0.0))
            avg, jitter, loss = s
            avg_item = self.stats_table.item(r, 1)
            jit_item = self.stats_table.item(r, 2)
            loss_item = self.stats_table.item(r, 3)
            if avg_item:
                avg_item.setText('--' if avg is None else f'{avg:.2f}')
            if jit_item:
                jit_item.setText('--' if jitter is None else f'{jitter:.2f}')
            if loss_item:
                loss_item.setText(f'{loss:.1f}')
            # update button label according to running state
            widget = self.stats_table.cellWidget(r, 4)
            if widget and hasattr(widget, 'setText'):
                try:
                    widget.setText('Pause' if self.monitor.is_running(t) else 'Reprendre')
                except Exception:
                    pass

    def _toggle_target(self, target: str, btn):
        try:
            if self.monitor.is_running(target):
                self.monitor.pause_target(target)
                btn.setText('Reprendre')
            else:
                self.monitor.resume_target(target)
                btn.setText('Pause')
        except Exception:
            pass

    def closeEvent(self, event):
        self.shutdown()
        return super().closeEvent(event)

    def shutdown(self):
        """Stop the UI refresh timer and detach from the ping monitor.

        Called explicitly from the parent chain (NetworkView -> MainWindow
        closeEvent) since this widget is nested inside a QTabWidget and its
        own closeEvent never fires on normal application shutdown.
        """
        try:
            self.ui_timer.stop()
        except Exception:
            pass
        try:
            self.history_timer.stop()
        except Exception:
            pass
        try:
            self.monitor.unregister_callback(self._on_sample)
        except Exception:
            pass
