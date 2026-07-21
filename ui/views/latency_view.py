from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QLabel, QHBoxLayout, QLineEdit, QPushButton, QTableWidget, QTableWidgetItem
)
from PySide6.QtCore import QTimer, Qt
import pyqtgraph as pg
from collections import deque
from typing import Optional, Dict, List

from modules.network.latency import get_default_monitor, PingMonitor
from PySide6.QtWidgets import QPushButton


class LatencyView(QWidget):
    def __init__(self, parent=None, history=120):
        super().__init__(parent)
        self.history_len = history
        self.monitor: PingMonitor = get_default_monitor()

        # per-target histories and curves
        self.lat_histories: Dict[str, deque] = {}
        self.curves: Dict[str, pg.PlotDataItem] = {}

        layout = QVBoxLayout(self)
        header = QLabel('<b>Latence</b>')
        layout.addWidget(header)

        ctrl_row = QHBoxLayout()
        # show current targets as comma-separated
        self.target_input = QLineEdit(', '.join(self.monitor.list_targets()))
        self.target_input.setPlaceholderText('Liste de cibles séparées par des virgules (ex: 8.8.8.8,1.1.1.1)')
        self.set_btn = QPushButton('Set')
        self.set_btn.clicked.connect(self._on_set_target)
        ctrl_row.addWidget(QLabel('Cibles:'))
        ctrl_row.addWidget(self.target_input)
        ctrl_row.addWidget(self.set_btn)
        ctrl_row.addStretch()
        layout.addLayout(ctrl_row)

        # plot
        self.plot = pg.PlotWidget(title='Ping (ms)')
        self.plot.showGrid(x=True, y=True)
        self.plot.setLabel('left', 'Temps (ms)')
        self.plot.addLegend(offset=(10, 10))
        layout.addWidget(self.plot, stretch=3)

        # stats table with Action column
        self.stats_table = QTableWidget(0, 5)
        self.stats_table.setHorizontalHeaderLabels(['Cible', 'Moyenne (ms)', 'Jitter (ms)', 'Perte (%)', 'Action'])
        self.stats_table.setAlternatingRowColors(True)
        layout.addWidget(QLabel('<i>Statistiques par cible</i>'))
        layout.addWidget(self.stats_table, stretch=1)

        # timer to refresh UI
        self.ui_timer = QTimer(self)
        self.ui_timer.setInterval(1000)
        self.ui_timer.timeout.connect(self._on_refresh)
        self.ui_timer.start()

        # register callback
        self.monitor.register_callback(self._on_sample)

        # initialize UI targets
        self._ensure_targets_ui(self.monitor.list_targets())

    def _ensure_targets_ui(self, targets: List[str]):
        # add missing targets
        current = set(self.lat_histories.keys())
        new_set = set(targets)
        for t in new_set - current:
            self.lat_histories[t] = deque([None]*self.history_len, maxlen=self.history_len)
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
            btn = QPushButton('Pause' if self.monitor.is_running(t) else 'Resume')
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
        # update curves
        targets = list(self.lat_histories.keys())
        x = list(range(-self.history_len+1, 1))
        for t in targets:
            vals = [v if v is not None else float('nan') for v in list(self.lat_histories[t])]
            try:
                self.curves[t].setData(x, vals)
            except Exception:
                pass
        # update stats table from monitor
        stats = self.monitor.get_all_stats()
        targets = list(self.lat_histories.keys())
        for r, t in enumerate(targets):
            s = stats.get(t, (None, None, 0.0))
            avg, jitter, loss = s
            avg_item = self.stats_table.item(r, 1)
            jit_item = self.stats_table.item(r, 2)
            loss_item = self.stats_table.item(r, 3)
            avg_item.setText('--' if avg is None else f"{avg:.2f}")
            jit_item.setText('--' if jitter is None else f"{jitter:.2f}")
            loss_item.setText(f"{loss:.1f}")
            # update button label according to running state
            widget = self.stats_table.cellWidget(r, 4)
            if widget and hasattr(widget, 'setText'):
                try:
                    widget.setText('Pause' if self.monitor.is_running(t) else 'Resume')
                except Exception:
                    pass

    def _toggle_target(self, target: str, btn):
        try:
            if self.monitor.is_running(target):
                self.monitor.pause_target(target)
                btn.setText('Resume')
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
            self.monitor.unregister_callback(self._on_sample)
        except Exception:
            pass
