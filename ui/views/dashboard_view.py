"""Main Dashboard: KPI banner (public IP/ISP, uptime, security score), live
rolling charts (CPU/RAM/latency) plus DuckDB-backed 1h/24h history, and
composite status cards (network, security posture, storage)."""
import time
from collections import deque
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QGridLayout, QGroupBox,
    QProgressBar, QPushButton, QFrame, QSizePolicy, QTableWidget,
    QTableWidgetItem, QHeaderView, QAbstractItemView, QButtonGroup,
)
from PySide6.QtCore import QTimer, Qt, Signal, QThreadPool
from PySide6.QtGui import QFont, QColor

from core.database import get_database
from core.logging_config import get_logger
from core.timeseries import get_timeseries
from modules.performance.metrics import _collector, sample_top_processes
from modules.network.latency import get_default_monitor
from modules.network.public_ip import get_public_ip_info, PublicIpInfo
from modules.security.shares import list_local_shares
from modules.security.ports import list_listening_ports
from modules.security.firewall import list_firewall_status_and_rules
from modules.security.threat_detector import compute_security_posture
from modules.storage.disk_manager import list_disks
from ui.workers import FuncWorker

logger = get_logger(__name__)

HISTORY_SECONDS = 60
PUBLIC_IP_REFRESH_MS = 5 * 60 * 1000  # public IP/ISP rarely changes; be gentle with the API
TOP_PROCS_REFRESH_MS = 2000
ALERTS_REFRESH_MS = 10_000
HISTORY_REFRESH_MS = 30_000  # DuckDB range reload while 1h/24h is selected
_ALERT_LEVELS = frozenset({'critical', 'warning'})

# Range key → (seconds lookback, query limit, French card suffix)
_HISTORY_RANGES: Dict[str, Tuple[Optional[int], int, str]] = {
    'live': (None, HISTORY_SECONDS, '60 s'),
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

_PROC_TABLE_STYLE = """
    QTableWidget {
        background: transparent;
        border: none;
        gridline-color: #334155;
        color: #E2E8F0;
        font-size: 12px;
    }
    QTableWidget::item { padding: 2px 4px; }
    QHeaderView::section {
        background: #1A2436;
        color: #94A3B8;
        border: none;
        border-bottom: 1px solid #334155;
        padding: 4px;
        font-size: 11px;
        font-weight: 600;
    }
"""


class DashboardCard(QGroupBox):
    """Reusable dashboard card widget with the premium "Deep Space" look.

    Visual depth is achieved with a pure-QSS two-tone gradient background
    and a slightly lighter border instead of a QGraphicsDropShadowEffect:
    nesting a QGraphicsEffect on a card inside a view that itself gets a
    QGraphicsOpacityEffect during the tab-switch fade (see
    MainWindow._transition_to) causes Qt to render the whole subtree blank.

    IMPORTANT: the body layout is stored as ``_body`` — never as ``self.layout``,
    which would shadow ``QWidget.layout()`` and break subsequent ``setLayout`` /
    layout introspection (empty cards)."""
    def __init__(self, title: str, parent: Optional[QWidget] = None):
        super().__init__(title, parent)
        self._body = QVBoxLayout(self)
        self._body.setContentsMargins(14, 18, 14, 12)
        self._body.setSpacing(6)
        self._body.setAlignment(Qt.AlignTop)
        self.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Maximum)
        self.setStyleSheet("""
            QGroupBox {
                border: 1px solid #334155;
                border-radius: 8px;
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #223049, stop:1 #1A2436);
                margin-top: 10px;
                padding-top: 12px;
                font-weight: 600;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 4px;
                color: #94A3B8;
                font-size: 11px;
                text-transform: uppercase;
            }
            QGroupBox QLabel {
                padding: 2px 0;
                color: #E2E8F0;
            }
        """)

    def add_widget(self, widget):
        self._body.addWidget(widget)

    def add_layout(self, layout):
        self._body.addLayout(layout)


class KpiCard(QFrame):
    """Compact top-banner KPI card: big value + small caption, e.g.
    "Score de sécurité: 92/100" or "Uptime: 3j 04h"."""

    def __init__(self, title: str, accent: str = '#22D3EE', parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setStyleSheet(f"""
            QFrame {{
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #223049, stop:1 #1A2436);
                border: 1px solid #334155;
                border-radius: 8px;
            }}
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(2)

        title_label = QLabel(title.upper())
        title_label.setStyleSheet("color: #94A3B8; font-size: 11px; font-weight: 600; border: none;")
        layout.addWidget(title_label)

        self.value_label = QLabel('--')
        value_font = QFont()
        value_font.setPointSize(18)
        value_font.setBold(True)
        self.value_label.setFont(value_font)
        self.value_label.setStyleSheet(f"color: {accent}; border: none;")
        layout.addWidget(self.value_label)

        self.caption_label = QLabel('')
        self.caption_label.setStyleSheet("color: #64748B; font-size: 11px; border: none;")
        self.caption_label.setWordWrap(True)
        layout.addWidget(self.caption_label)

    def set_value(self, text: str, accent: Optional[str] = None) -> None:
        self.value_label.setText(text)
        if accent:
            self.value_label.setStyleSheet(f"color: {accent}; border: none;")

    def set_caption(self, text: str) -> None:
        self.caption_label.setText(text)


_pg_configured = False


class _MiniHistoryChart(QWidget):
    """Compact rolling line chart (sparkline-style) used for CPU/RAM/latency
    on the dashboard. Lazily imports pyqtgraph so the dashboard's construction
    cost stays low until it's actually shown.

    Supports live ``push`` (60 s deque) and ``set_series`` for DuckDB-backed
    multi-hour history. Rendered neon-on-black: antialiased line, soft fill,
    no grid/axes clutter."""

    def __init__(self, color=(34, 211, 238), y_max: Optional[float] = 100.0, parent=None):
        super().__init__(parent)
        import pyqtgraph as pg  # local import: defers pyqtgraph's import cost to first use
        self._pg = pg
        self._y_max = y_max

        global _pg_configured
        if not _pg_configured:
            pg.setConfigOptions(antialias=True, background=None, foreground='#94A3B8')
            _pg_configured = True

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.plot_widget = pg.PlotWidget()
        self.plot_widget.setBackground(None)
        self.plot_widget.setMenuEnabled(False)
        self.plot_widget.setMouseEnabled(x=False, y=False)
        self.plot_widget.hideButtons()
        self.plot_widget.showGrid(x=False, y=False, alpha=0)
        self.plot_widget.getAxis('bottom').hide()
        self.plot_widget.getAxis('left').hide()
        self.plot_widget.setContentsMargins(0, 0, 0, 0)
        if y_max is not None:
            self.plot_widget.setYRange(0, y_max)
        self.plot_widget.setFixedHeight(64)
        self.plot_widget.setMaximumHeight(64)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)

        line_color = QColor(*color)
        fill_color = QColor(*color)
        fill_color.setAlpha(45)
        pen = pg.mkPen(color=line_color, width=2)
        brush = pg.mkBrush(fill_color)
        self.curve = self.plot_widget.plot(pen=pen, fillLevel=0, brush=brush)
        layout.addWidget(self.plot_widget)

        self.history = deque([0.0] * HISTORY_SECONDS, maxlen=HISTORY_SECONDS)

    def push(self, value: float):
        self.history.append(value)
        self._paint(list(self.history))

    def reset_live(self) -> None:
        """Clear and restore the fixed-length live deque (60 s mode)."""
        self.history = deque([0.0] * HISTORY_SECONDS, maxlen=HISTORY_SECONDS)
        self._paint(list(self.history))

    def set_series(self, values: List[float]) -> None:
        """Replace the sparkline with an arbitrary-length historical series."""
        vals = [float(v) if v is not None else float('nan') for v in values]
        self._paint(vals)

    def _paint(self, values: List[float]) -> None:
        if not values:
            self.curve.setData([], [])
            return
        x = list(range(-len(values) + 1, 1))
        self.curve.setData(x, values)
        if self._y_max is None:
            finite = [v for v in values if v == v]  # filter NaN
            if finite:
                peak = max(finite)
                self.plot_widget.setYRange(0, max(peak * 1.15, 1.0))


class DashboardView(QWidget):
    export_requested = Signal()
    html_report_requested = Signal()
    pdf_report_requested = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        root = QVBoxLayout(self)

        header_row = QHBoxLayout()
        header = QLabel('<b>Tableau de Bord</b>')
        header_font = QFont()
        header_font.setPointSize(14)
        header.setFont(header_font)
        header_row.addWidget(header)
        header_row.addStretch()
        self.export_btn = QPushButton('Exporter le rapport (CSV)')
        self.export_btn.clicked.connect(self.export_requested.emit)
        header_row.addWidget(self.export_btn)
        self.html_report_btn = QPushButton('Générer un Rapport HTML')
        self.html_report_btn.clicked.connect(self.html_report_requested.emit)
        header_row.addWidget(self.html_report_btn)
        self.pdf_report_btn = QPushButton("Générer un Rapport d'Audit (PDF)")
        self.pdf_report_btn.clicked.connect(self.pdf_report_requested.emit)
        header_row.addWidget(self.pdf_report_btn)
        root.addLayout(header_row)

        # --- KPI banner: Public IP/ISP, Uptime, Security score --------------
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(12)
        self.kpi_ip_card = KpiCard('IP Publique / FAI', accent='#22D3EE')
        self.kpi_uptime_card = KpiCard('Uptime système', accent='#34D399')
        self.kpi_score_card = KpiCard('Score de sécurité', accent='#22D3EE')
        kpi_row.addWidget(self.kpi_ip_card)
        kpi_row.addWidget(self.kpi_uptime_card)
        kpi_row.addWidget(self.kpi_score_card)
        root.addLayout(kpi_row)

        # History range: live 60s deques vs DuckDB-backed 1h / 24h
        range_row = QHBoxLayout()
        range_row.setSpacing(6)
        range_caption = QLabel('Historique graphiques:')
        range_caption.setStyleSheet('color: #94A3B8; font-size: 11px;')
        range_row.addWidget(range_caption)
        self._history_range = 'live'
        self._range_group = QButtonGroup(self)
        self._range_group.setExclusive(True)
        for key, label in (('live', '60 s'), ('1h', '1 h'), ('24h', '24 h')):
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
        root.addLayout(range_row)

        # Grid for cards
        grid = QGridLayout()
        grid.setSpacing(12)

        # Performance Card — rolling CPU/RAM charts (live or DuckDB history)
        self.perf_card = DashboardCard('Performance (60 s)')
        self.cpu_label = QLabel('CPU: --')
        self.cpu_chart = _MiniHistoryChart(color=(34, 211, 238), y_max=100.0)   # neon cyan
        self.ram_label = QLabel('RAM: --')
        self.ram_chart = _MiniHistoryChart(color=(232, 65, 214), y_max=100.0)   # neon magenta
        self.perf_card.add_widget(self.cpu_label)
        self.perf_card.add_widget(self.cpu_chart)
        self.perf_card.add_widget(self.ram_label)
        self.perf_card.add_widget(self.ram_chart)
        self.perf_card._body.addStretch()
        grid.addWidget(self.perf_card, 0, 0, Qt.AlignTop)

        # Network Card — rolling latency chart
        self.net_card = DashboardCard('Réseau (60 s)')
        self.latency_label = QLabel('Latence (8.8.8.8): -- ms')
        self.latency_chart = _MiniHistoryChart(color=(57, 255, 140), y_max=None)  # neon green
        self.latency_status = QLabel('Statut: N/A')
        self.net_card.add_widget(self.latency_label)
        self.net_card.add_widget(self.latency_chart)
        self.net_card.add_widget(self.latency_status)
        self.net_card._body.addStretch()
        grid.addWidget(self.net_card, 0, 1, Qt.AlignTop)

        # Security Card — posture factors + public shares count (the score
        # itself now headlines the KPI banner above)
        self.sec_card = DashboardCard("Détails Sécurité")
        self.posture_factors_label = QLabel("En attente de l'analyse...")
        self.posture_factors_label.setWordWrap(True)
        self.posture_factors_label.setAlignment(Qt.AlignTop | Qt.AlignLeft)
        self.shares_label = QLabel("Partages publics: --")
        self.shares_label.setWordWrap(True)
        self.sec_card.add_widget(self.shares_label)
        self.sec_card.add_widget(self.posture_factors_label)
        self.sec_card._body.addStretch()
        grid.addWidget(self.sec_card, 0, 2, Qt.AlignTop)

        # Storage Card
        self.storage_card = DashboardCard("Stockage")
        self.storage_label = QLabel("Espace utilisé: --")
        self.storage_bar = QProgressBar()
        self.storage_bar.setMaximum(100)
        self.storage_bar.setMaximumHeight(18)
        self.storage_card.add_widget(self.storage_label)
        self.storage_card.add_widget(self.storage_bar)
        self.storage_card._body.addStretch()
        grid.addWidget(self.storage_card, 0, 3, Qt.AlignTop)

        # Row 1 — top processes + recent critical/warning alerts
        self.proc_card = DashboardCard("Processus les plus lourds")
        self.proc_table = QTableWidget(5, 4)
        self.proc_table.setHorizontalHeaderLabels(['Nom', 'PID', 'CPU %', 'RAM'])
        self.proc_table.verticalHeader().setVisible(False)
        self.proc_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.proc_table.setSelectionMode(QAbstractItemView.NoSelection)
        self.proc_table.setFocusPolicy(Qt.NoFocus)
        self.proc_table.setShowGrid(False)
        self.proc_table.setAlternatingRowColors(False)
        self.proc_table.setStyleSheet(_PROC_TABLE_STYLE)
        header = self.proc_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.proc_table.verticalHeader().setDefaultSectionSize(22)
        self.proc_table.setFixedHeight(5 * 22 + 28)
        for row in range(5):
            for col in range(4):
                self.proc_table.setItem(row, col, QTableWidgetItem('--'))
        self.proc_card.add_widget(self.proc_table)
        self.proc_card._body.addStretch()
        grid.addWidget(self.proc_card, 1, 0, 1, 2, Qt.AlignTop)

        self.alerts_card = DashboardCard("Dernières alertes")
        self.alerts_label = QLabel("Aucune alerte critique ou warning récente.")
        self.alerts_label.setWordWrap(True)
        self.alerts_label.setAlignment(Qt.AlignTop | Qt.AlignLeft)
        self.alerts_label.setStyleSheet("color: #E2E8F0;")
        self.alerts_card.add_widget(self.alerts_label)
        self.alerts_card._body.addStretch()
        grid.addWidget(self.alerts_card, 1, 2, 1, 2, Qt.AlignTop)

        grid.setRowStretch(0, 0)
        grid.setRowStretch(1, 0)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(2, 1)
        grid.setColumnStretch(3, 1)

        root.addLayout(grid, stretch=0)
        root.addStretch(1)

        self.pool = QThreadPool.globalInstance()
        self._posture_worker_running = False
        self._public_ip_worker_running = False
        self._procs_worker_running = False
        self._alerts_worker_running = False
        self._history_worker_running = False

        # timers
        self.perf_timer = QTimer(self)
        self.perf_timer.setInterval(1000)
        self.perf_timer.timeout.connect(self._refresh_performance)
        self.perf_timer.start()

        self.net_timer = QTimer(self)
        self.net_timer.setInterval(1000)
        self.net_timer.timeout.connect(self._refresh_network)
        self.net_timer.start()

        self.sec_timer = QTimer(self)
        self.sec_timer.setInterval(8000)
        self.sec_timer.timeout.connect(self._refresh_security)
        self.sec_timer.start()

        self.storage_timer = QTimer(self)
        self.storage_timer.setInterval(10000)
        self.storage_timer.timeout.connect(self._refresh_storage)
        self.storage_timer.start()

        self.uptime_timer = QTimer(self)
        self.uptime_timer.setInterval(1000)
        self.uptime_timer.timeout.connect(self._refresh_uptime)
        self.uptime_timer.start()

        self.public_ip_timer = QTimer(self)
        self.public_ip_timer.setInterval(PUBLIC_IP_REFRESH_MS)
        self.public_ip_timer.timeout.connect(self._refresh_public_ip)
        self.public_ip_timer.start()

        self.procs_timer = QTimer(self)
        self.procs_timer.setInterval(TOP_PROCS_REFRESH_MS)
        self.procs_timer.timeout.connect(self._refresh_top_processes)
        self.procs_timer.start()

        self.alerts_timer = QTimer(self)
        self.alerts_timer.setInterval(ALERTS_REFRESH_MS)
        self.alerts_timer.timeout.connect(self._refresh_alerts)
        self.alerts_timer.start()

        self.history_timer = QTimer(self)
        self.history_timer.setInterval(HISTORY_REFRESH_MS)
        self.history_timer.timeout.connect(self._refresh_history_series)

        # initial refresh
        self._refresh_performance()
        self._refresh_network()
        self._refresh_security()
        self._refresh_storage()
        self._refresh_uptime()
        self._refresh_public_ip()
        self._refresh_top_processes()
        self._refresh_alerts()

    def _on_history_range_clicked(self, btn: QPushButton) -> None:
        key = btn.property('range_key') or 'live'
        if key == self._history_range:
            return
        self._history_range = key
        suffix = _HISTORY_RANGES[key][2]
        self.perf_card.setTitle(f'Performance ({suffix})')
        self.net_card.setTitle(f'Réseau ({suffix})')
        if key == 'live':
            self.history_timer.stop()
            self.history_status.setText('')
            self.cpu_chart.reset_live()
            self.ram_chart.reset_live()
            self.latency_chart.reset_live()
            return
        # DuckDB-backed range — clear charts until the worker returns
        self.cpu_chart.set_series([])
        self.ram_chart.set_series([])
        self.latency_chart.set_series([])
        self.history_status.setText('Chargement de l\'historique…')
        self.history_timer.start()
        self._refresh_history_series()

    @staticmethod
    def _fetch_history_bundle(range_key: str) -> Dict[str, Any]:
        """Background: query DuckDB host + latency series for the selected range."""
        lookback, limit, _suffix = _HISTORY_RANGES.get(range_key, _HISTORY_RANGES['1h'])
        store = get_timeseries()
        if not store.available:
            return {'available': False, 'host': [], 'latency': [], 'target': None}
        since = time.time() - float(lookback or 3600)
        host_rows = store.query_host_series(since_ts=since, limit=limit)
        # oldest → newest for sparklines
        host_rows = list(reversed(host_rows))
        target = None
        try:
            targets = get_default_monitor().list_targets()
            target = targets[0] if targets else None
        except Exception:
            target = None
        latency_rows: List[Dict[str, Any]] = []
        if target:
            latency_rows = store.query_latency_series(target, since_ts=since, limit=limit)
            latency_rows = list(reversed(latency_rows))
        return {
            'available': True,
            'host': host_rows,
            'latency': latency_rows,
            'target': target,
        }

    def _refresh_history_series(self) -> None:
        if self._history_range == 'live' or self._history_worker_running:
            return
        self._history_worker_running = True
        worker = FuncWorker(self._fetch_history_bundle, self._history_range)
        worker.signals.finished.connect(self._on_history_loaded)
        self.pool.start(worker)

    def _on_history_loaded(self, result) -> None:
        self._history_worker_running = False
        if self._history_range == 'live':
            return
        if isinstance(result, Exception):
            logger.exception('Dashboard history query failed')
            self.history_status.setText('Historique: erreur de lecture')
            return
        if not result or not result.get('available'):
            self.history_status.setText('Historique indisponible (DuckDB)')
            self.cpu_chart.set_series([])
            self.ram_chart.set_series([])
            self.latency_chart.set_series([])
            return
        host = result.get('host') or []
        latency = result.get('latency') or []
        cpu_vals = [r.get('cpu_percent') for r in host if r.get('cpu_percent') is not None]
        ram_vals = [r.get('memory_percent') for r in host if r.get('memory_percent') is not None]
        lat_vals = []
        for r in latency:
            v = r.get('latency_ms')
            if v is None:
                v = r.get('avg_ms')
            if v is not None:
                lat_vals.append(float(v))
        self.cpu_chart.set_series([float(v) for v in cpu_vals])
        self.ram_chart.set_series([float(v) for v in ram_vals])
        self.latency_chart.set_series(lat_vals)
        n = len(host)
        if n == 0 and not lat_vals:
            self.history_status.setText('Aucun échantillon sur cette plage')
        else:
            self.history_status.setText(f'{n} échantillon(s) hôte · {len(lat_vals)} latence')

    def _refresh_performance(self):
        """Real-time CPU/RAM labels; chart push only in live (60 s) mode."""
        try:
            m = _collector.get_metrics()
            self.cpu_label.setText(f"CPU: {m.cpu_percent:.1f} %")
            self.ram_label.setText(f"RAM: {m.memory_percent:.1f} %")
            if self._history_range == 'live':
                self.cpu_chart.push(m.cpu_percent)
                self.ram_chart.push(m.memory_percent)
        except Exception:
            logger.exception('Dashboard performance refresh failed')
            self.cpu_label.setText("CPU: Error")

    def _refresh_network(self):
        """Latency of default target; chart push only in live (60 s) mode."""
        try:
            monitor = get_default_monitor()
            targets = monitor.list_targets()
            if not targets:
                self.latency_label.setText("Latence: pas de cible")
                self.latency_status.setText("Statut: N/A")
                return
            target = targets[0]
            avg, jitter, loss = monitor.get_stats(target)
            if avg is not None:
                self.latency_label.setText(f"Latence ({target}): {avg:.2f} ms")
                if self._history_range == 'live':
                    self.latency_chart.push(avg)
                status = f"Jitter: {jitter:.2f} ms | Perte: {loss:.1f}%"
                if loss > 5:
                    status = f"⚠️ {status}"
                self.latency_status.setText(f"Statut: {status}")
            else:
                self.latency_label.setText(f"Latence ({target}): -- ms")
                self.latency_status.setText("Statut: Acquisition en cours...")
        except Exception:
            logger.exception('Dashboard network refresh failed')
            self.latency_label.setText("Latence: Error")

    def _refresh_uptime(self):
        """System uptime, computed locally (no I/O) from psutil.boot_time()."""
        try:
            import psutil  # local import: keep psutil off the dashboard's cold-start path
            uptime_secs = max(0.0, time.time() - psutil.boot_time())
            days, rem = divmod(int(uptime_secs), 86400)
            hours, rem = divmod(rem, 3600)
            minutes, _ = divmod(rem, 60)
            if days > 0:
                text = f"{days}j {hours:02d}h{minutes:02d}"
            else:
                text = f"{hours:02d}h{minutes:02d}m"
            self.kpi_uptime_card.set_value(text)
            self.kpi_uptime_card.set_caption('Depuis le dernier démarrage')
        except Exception:
            logger.exception('Dashboard uptime refresh failed')
            self.kpi_uptime_card.set_value('Error')

    def _refresh_public_ip(self):
        """Async lookup of the public IP/ISP (ipapi.co), throttled to once
        every few minutes since it essentially never changes mid-session."""
        if self._public_ip_worker_running:
            return
        self._public_ip_worker_running = True
        self.kpi_ip_card.set_caption('Résolution en cours...')
        worker = FuncWorker(get_public_ip_info)
        worker.signals.finished.connect(self._on_public_ip_loaded)
        self.pool.start(worker)

    def _on_public_ip_loaded(self, result):
        self._public_ip_worker_running = False
        if isinstance(result, Exception) or not isinstance(result, PublicIpInfo) or not result.available:
            self.kpi_ip_card.set_value('Indisponible', accent='#64748B')
            self.kpi_ip_card.set_caption('Hors ligne ou service inaccessible')
            return
        self.kpi_ip_card.set_value(result.ip)
        caption = result.isp or ''
        if result.city or result.country:
            caption += f" — {result.city or ''}{', ' if result.city and result.country else ''}{result.country or ''}"
        self.kpi_ip_card.set_caption(caption or 'FAI inconnu')

    def _refresh_security(self):
        """Fetch shares/ports/firewall and compute the Security Posture Score."""
        if self._posture_worker_running:
            return
        self._posture_worker_running = True
        worker = FuncWorker(self._compute_posture_bundle)
        worker.signals.finished.connect(self._on_posture_loaded)
        self.pool.start(worker)

    @staticmethod
    def _compute_posture_bundle():
        shares = list_local_shares()
        ports = list_listening_ports()
        profiles, _rules = list_firewall_status_and_rules()
        posture = compute_security_posture(shares=shares, ports=ports, firewall_profiles=profiles)
        public_count = sum(1 for s in shares if s.is_public)
        return posture, public_count, len(shares)

    def _on_posture_loaded(self, result):
        self._posture_worker_running = False
        if isinstance(result, Exception):
            self.kpi_score_card.set_value('Error')
            return
        posture, public_count, total_count = result

        if posture.score >= 80:
            color = '#34D399'
        elif posture.score >= 50:
            color = '#FBBF24'
        else:
            color = '#F87171'
        self.kpi_score_card.set_value(f"{posture.score}/100", accent=color)
        self.kpi_score_card.set_caption(f"Note {posture.grade}")

        self.posture_factors_label.setText(
            '\n'.join(f'• {f}' for f in posture.factors[:3]) or 'Aucun facteur notable.'
        )

        self.shares_label.setText(f"Partages publics: {public_count} / {total_count}")
        if public_count > 0:
            self.shares_label.setStyleSheet("color: #F87171; font-weight: bold;")
        else:
            self.shares_label.setStyleSheet("")

    def _refresh_storage(self):
        """Fetch disk usage."""
        worker = FuncWorker(list_disks)
        worker.signals.finished.connect(self._on_disks_loaded)
        self.pool.start(worker)

    def _on_disks_loaded(self, result):
        if isinstance(result, Exception):
            self.storage_label.setText("Espace: Error")
            return
        disks = result if result else []
        if not disks:
            self.storage_label.setText("Espace: Aucun disque")
            return
        # aggregate usage
        total_size = sum(d.total_gb for d in disks if d.total_gb)
        used_size = sum(d.used_gb for d in disks if d.used_gb)
        if total_size > 0:
            usage_percent = (used_size / total_size) * 100
            self.storage_label.setText(f"Espace utilisé: {usage_percent:.1f}%")
            self.storage_bar.setValue(int(usage_percent))
            if usage_percent > 80:
                self.storage_bar.setStyleSheet("QProgressBar::chunk { background-color: #F87171; }")
            elif usage_percent > 50:
                self.storage_bar.setStyleSheet("QProgressBar::chunk { background-color: #FBBF24; }")
            else:
                self.storage_bar.setStyleSheet("QProgressBar::chunk { background-color: #34D399; }")
        else:
            self.storage_label.setText("Espace: --")

    def _refresh_top_processes(self):
        """Sample top-5 CPU/RAM processes off the UI thread."""
        if self._procs_worker_running:
            return
        self._procs_worker_running = True
        worker = FuncWorker(sample_top_processes, 5)
        worker.signals.finished.connect(self._on_top_processes_loaded)
        self.pool.start(worker)

    def _on_top_processes_loaded(self, result):
        self._procs_worker_running = False
        if isinstance(result, Exception):
            logger.exception('Dashboard top-processes refresh failed')
            for col in range(4):
                item = self.proc_table.item(0, col)
                if item:
                    item.setText('Error' if col == 0 else '')
            for row in range(1, 5):
                self.proc_table.setRowHidden(row, True)
            return
        procs = result or []
        for row in range(5):
            if row < len(procs):
                p = procs[row]
                ram_mb = int(p.get('memory_rss', 0)) / (1024.0 * 1024.0)
                values = [
                    str(p.get('name') or 'Inconnu'),
                    str(p.get('pid', '')),
                    f"{float(p.get('cpu_percent', 0.0)):.1f}",
                    f"{ram_mb:.1f} Mo",
                ]
                for col, text in enumerate(values):
                    item = self.proc_table.item(row, col)
                    if item:
                        item.setText(text)
                self.proc_table.setRowHidden(row, False)
            else:
                for col in range(4):
                    item = self.proc_table.item(row, col)
                    if item:
                        item.setText('--')
                self.proc_table.setRowHidden(row, True)

    def _refresh_alerts(self):
        """Load recent incidents and keep the last 3 critical/warning ones."""
        if self._alerts_worker_running:
            return
        self._alerts_worker_running = True
        worker = FuncWorker(self._fetch_recent_alerts)
        worker.signals.finished.connect(self._on_alerts_loaded)
        self.pool.start(worker)

    @staticmethod
    def _fetch_recent_alerts():
        records = get_database().get_incidents(limit=50)
        filtered = [r for r in records if (r.level or '').lower() in _ALERT_LEVELS]
        return filtered[:3]

    def _on_alerts_loaded(self, result):
        self._alerts_worker_running = False
        if isinstance(result, Exception):
            logger.exception('Dashboard alerts refresh failed')
            self.alerts_label.setText('Alertes: Error')
            return
        alerts = result or []
        if not alerts:
            self.alerts_label.setText('Aucune alerte critique ou warning récente.')
            self.alerts_label.setStyleSheet('color: #94A3B8;')
            return
        lines = []
        for rec in alerts:
            try:
                ts = datetime.fromtimestamp(rec.timestamp).strftime('%H:%M:%S')
            except Exception:
                ts = '--:--:--'
            level = (rec.level or '').upper()
            title = rec.title or rec.message or '(sans titre)'
            lines.append(f'[{ts}] {level} — {title}')
        self.alerts_label.setText('\n'.join(lines))
        self.alerts_label.setStyleSheet('color: #E2E8F0;')

    def shutdown(self):
        """Stop all periodic timers so no callback fires after teardown."""
        for timer in (self.perf_timer, self.net_timer, self.sec_timer, self.storage_timer,
                      self.uptime_timer, self.public_ip_timer, self.procs_timer,
                      self.alerts_timer, self.history_timer):
            try:
                timer.stop()
            except Exception:
                logger.debug('Failed to stop dashboard timer during shutdown', exc_info=True)
