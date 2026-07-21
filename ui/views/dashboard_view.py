"""Main Dashboard: KPI banner (public IP/ISP, uptime, security score), live
rolling charts (CPU/RAM/latency, 60s history) and composite status cards
(network, security posture, storage)."""
import time
from collections import deque
from typing import Optional

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QGridLayout, QGroupBox,
    QProgressBar, QPushButton, QFrame
)
from PySide6.QtCore import QTimer, Qt, Signal, QThreadPool
from PySide6.QtGui import QFont, QColor

from core.logging_config import get_logger
from modules.performance.metrics import _collector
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


class DashboardCard(QGroupBox):
    """Reusable dashboard card widget with the premium "Deep Space" look.

    Visual depth is achieved with a pure-QSS two-tone gradient background
    and a slightly lighter border instead of a QGraphicsDropShadowEffect:
    nesting a QGraphicsEffect on a card inside a view that itself gets a
    QGraphicsOpacityEffect during the tab-switch fade (see
    MainWindow._transition_to) causes Qt to render the whole subtree blank."""
    def __init__(self, title: str, parent: Optional[QWidget] = None):
        super().__init__(title, parent)
        self.layout = QVBoxLayout(self)
        self.setStyleSheet("""
            QGroupBox {
                border: 1px solid #334155;
                border-radius: 8px;
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #223049, stop:1 #1A2436);
                margin-top: 10px;
                padding-top: 10px;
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
        """)

    def add_widget(self, widget):
        self.layout.addWidget(widget)

    def add_layout(self, layout):
        self.layout.addLayout(layout)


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
    60-second history on the dashboard. Lazily imports pyqtgraph so the
    dashboard's construction cost stays low until it's actually shown.

    Rendered "neon on black" style: antialiased line, semi-transparent
    fill down to zero, no grid/axes clutter — a glanceable sparkline
    rather than a full analytical chart."""

    def __init__(self, color=(34, 211, 238), y_max: Optional[float] = 100.0, parent=None):
        super().__init__(parent)
        import pyqtgraph as pg  # local import: defers pyqtgraph's import cost to first use
        self._pg = pg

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
        self.plot_widget.setFixedHeight(70)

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
        x = list(range(-len(self.history) + 1, 1))
        self.curve.setData(x, list(self.history))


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

        # Grid for cards
        grid = QGridLayout()
        grid.setSpacing(12)

        # Performance Card — rolling 60s CPU/RAM charts instead of static bars
        self.perf_card = DashboardCard("Performance (60s)")
        self.perf_layout = QVBoxLayout()
        self.cpu_label = QLabel("CPU: --")
        self.cpu_chart = _MiniHistoryChart(color=(34, 211, 238), y_max=100.0)   # neon cyan
        self.ram_label = QLabel("RAM: --")
        self.ram_chart = _MiniHistoryChart(color=(232, 65, 214), y_max=100.0)   # neon magenta
        self.perf_layout.addWidget(self.cpu_label)
        self.perf_layout.addWidget(self.cpu_chart)
        self.perf_layout.addWidget(self.ram_label)
        self.perf_layout.addWidget(self.ram_chart)
        self.perf_card.setLayout(self.perf_layout)
        grid.addWidget(self.perf_card, 0, 0)

        # Network Card — rolling latency chart
        self.net_card = DashboardCard("Réseau (60s)")
        self.net_layout = QVBoxLayout()
        self.latency_label = QLabel("Latence (8.8.8.8): -- ms")
        self.latency_chart = _MiniHistoryChart(color=(57, 255, 140), y_max=None)  # neon green
        self.latency_status = QLabel("Statut: N/A")
        self.net_layout.addWidget(self.latency_label)
        self.net_layout.addWidget(self.latency_chart)
        self.net_layout.addWidget(self.latency_status)
        self.net_card.setLayout(self.net_layout)
        grid.addWidget(self.net_card, 0, 1)

        # Security Card — posture factors + public shares count (the score
        # itself now headlines the KPI banner above)
        self.sec_card = DashboardCard("Détails Sécurité")
        self.sec_layout = QVBoxLayout()
        self.posture_factors_label = QLabel("En attente de l'analyse...")
        self.posture_factors_label.setWordWrap(True)
        self.shares_label = QLabel("Partages publics: --")
        self.sec_layout.addWidget(self.shares_label)
        self.sec_layout.addWidget(self.posture_factors_label)
        self.sec_layout.addStretch()
        self.sec_card.setLayout(self.sec_layout)
        grid.addWidget(self.sec_card, 0, 2)

        # Storage Card
        self.storage_card = DashboardCard("Stockage")
        self.storage_layout = QVBoxLayout()
        self.storage_label = QLabel("Espace utilisé: --")
        self.storage_bar = QProgressBar()
        self.storage_bar.setMaximum(100)
        self.storage_layout.addWidget(self.storage_label)
        self.storage_layout.addWidget(self.storage_bar)
        self.storage_layout.addStretch()
        self.storage_card.setLayout(self.storage_layout)
        grid.addWidget(self.storage_card, 0, 3)

        grid.setRowStretch(0, 1)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(2, 1)
        grid.setColumnStretch(3, 1)

        root.addLayout(grid, stretch=1)
        root.addStretch()

        self.pool = QThreadPool.globalInstance()
        self._posture_worker_running = False
        self._public_ip_worker_running = False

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

        # initial refresh
        self._refresh_performance()
        self._refresh_network()
        self._refresh_security()
        self._refresh_storage()
        self._refresh_uptime()
        self._refresh_public_ip()

    def _refresh_performance(self):
        """Real-time CPU/RAM rolling chart update."""
        try:
            m = _collector.get_metrics()
            self.cpu_label.setText(f"CPU: {m.cpu_percent:.1f} %")
            self.cpu_chart.push(m.cpu_percent)
            self.ram_label.setText(f"RAM: {m.memory_percent:.1f} %")
            self.ram_chart.push(m.memory_percent)
        except Exception:
            logger.exception('Dashboard performance refresh failed')
            self.cpu_label.setText("CPU: Error")

    def _refresh_network(self):
        """Latency of default target, fed into the rolling chart."""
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

        self.posture_factors_label.setText(' • '.join(posture.factors[:3]) or 'Aucun facteur notable.')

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

    def shutdown(self):
        """Stop all periodic timers so no callback fires after teardown."""
        for timer in (self.perf_timer, self.net_timer, self.sec_timer, self.storage_timer,
                      self.uptime_timer, self.public_ip_timer):
            try:
                timer.stop()
            except Exception:
                logger.debug('Failed to stop dashboard timer during shutdown', exc_info=True)
