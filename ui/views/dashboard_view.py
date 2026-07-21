from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QGridLayout, QGroupBox,
    QProgressBar, QPushButton
)
from PySide6.QtCore import QTimer, Qt, QRunnable, Slot, QObject, Signal, QThreadPool
from PySide6.QtGui import QFont, QColor
import pyqtgraph as pg

from modules.performance.metrics import _collector
from modules.network.latency import get_default_monitor
from modules.security.shares import list_local_shares
from modules.storage.disk_manager import list_disks


class WorkerSignals(QObject):
    finished = Signal(object)


class FuncWorker(QRunnable):
    def __init__(self, fn, *args, **kwargs):
        super().__init__()
        self.fn = fn
        self.args = args
        self.kwargs = kwargs
        self.signals = WorkerSignals()

    @Slot()
    def run(self):
        try:
            res = self.fn(*self.args, **self.kwargs)
        except Exception as e:
            res = e
        self.signals.finished.emit(res)


class DashboardCard(QGroupBox):
    """Reusable dashboard card widget."""
    def __init__(self, title: str, parent=None):
        super().__init__(title, parent)
        self.layout = QVBoxLayout(self)
        self.setStyleSheet("""
            QGroupBox {
                border: 1px solid #ddd;
                border-radius: 8px;
                margin-top: 8px;
                padding-top: 8px;
                font-weight: bold;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 8px;
                padding: 0 3px 0 3px;
            }
        """)

    def add_widget(self, widget):
        self.layout.addWidget(widget)

    def add_layout(self, layout):
        self.layout.addLayout(layout)


class DashboardView(QWidget):
    export_requested = Signal()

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
        root.addLayout(header_row)

        # Grid for cards
        grid = QGridLayout()
        grid.setSpacing(12)

        # Performance Card
        self.perf_card = DashboardCard("Performance")
        self.perf_layout = QVBoxLayout()
        self.cpu_label = QLabel("CPU: --")
        self.cpu_bar = QProgressBar()
        self.cpu_bar.setMaximum(100)
        self.ram_label = QLabel("RAM: --")
        self.ram_bar = QProgressBar()
        self.ram_bar.setMaximum(100)
        self.perf_layout.addWidget(self.cpu_label)
        self.perf_layout.addWidget(self.cpu_bar)
        self.perf_layout.addWidget(self.ram_label)
        self.perf_layout.addWidget(self.ram_bar)
        self.perf_card.setLayout(self.perf_layout)
        grid.addWidget(self.perf_card, 0, 0)

        # Network Card
        self.net_card = DashboardCard("Réseau")
        self.net_layout = QVBoxLayout()
        self.latency_label = QLabel("Latence (8.8.8.8): -- ms")
        self.latency_status = QLabel("Statut: N/A")
        self.net_layout.addWidget(self.latency_label)
        self.net_layout.addWidget(self.latency_status)
        self.net_card.setLayout(self.net_layout)
        grid.addWidget(self.net_card, 0, 1)

        # Security Card
        self.sec_card = DashboardCard("Sécurité")
        self.sec_layout = QVBoxLayout()
        self.shares_label = QLabel("Partages publics: --")
        self.shares_desc = QLabel("Total: --")
        self.sec_layout.addWidget(self.shares_label)
        self.sec_layout.addWidget(self.shares_desc)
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

        # timers
        self.perf_timer = QTimer(self)
        self.perf_timer.setInterval(1000)
        self.perf_timer.timeout.connect(self._refresh_performance)
        self.perf_timer.start()

        self.net_timer = QTimer(self)
        self.net_timer.setInterval(2000)
        self.net_timer.timeout.connect(self._refresh_network)
        self.net_timer.start()

        self.sec_timer = QTimer(self)
        self.sec_timer.setInterval(5000)
        self.sec_timer.timeout.connect(self._refresh_security)
        self.sec_timer.start()

        self.storage_timer = QTimer(self)
        self.storage_timer.setInterval(10000)
        self.storage_timer.timeout.connect(self._refresh_storage)
        self.storage_timer.start()

        # initial refresh
        self._refresh_performance()
        self._refresh_network()
        self._refresh_security()
        self._refresh_storage()

    def _refresh_performance(self):
        """Real-time CPU/RAM update."""
        try:
            m = _collector.get_metrics()
            self.cpu_label.setText(f"CPU: {m.cpu_percent:.1f} %")
            self.cpu_bar.setValue(int(m.cpu_percent))
            self.ram_label.setText(f"RAM: {m.memory_percent:.1f} %")
            self.ram_bar.setValue(int(m.memory_percent))
            # Color code bars
            if m.cpu_percent > 80:
                self.cpu_bar.setStyleSheet("QProgressBar::chunk { background-color: #ff4444; }")
            elif m.cpu_percent > 50:
                self.cpu_bar.setStyleSheet("QProgressBar::chunk { background-color: #ffaa00; }")
            else:
                self.cpu_bar.setStyleSheet("QProgressBar::chunk { background-color: #44aa44; }")
            if m.memory_percent > 80:
                self.ram_bar.setStyleSheet("QProgressBar::chunk { background-color: #ff4444; }")
            elif m.memory_percent > 50:
                self.ram_bar.setStyleSheet("QProgressBar::chunk { background-color: #ffaa00; }")
            else:
                self.ram_bar.setStyleSheet("QProgressBar::chunk { background-color: #44aa44; }")
        except Exception as e:
            self.cpu_label.setText(f"CPU: Error ({e})")

    def _refresh_network(self):
        """Latency of default target."""
        try:
            monitor = get_default_monitor()
            targets = monitor.list_targets()
            if not targets:
                self.latency_label.setText("Latence: pas de cible")
                self.latency_status.setText("Statut: N/A")
                return
            # Use first target
            target = targets[0]
            avg, jitter, loss = monitor.get_stats(target)
            if avg is not None:
                self.latency_label.setText(f"Latence ({target}): {avg:.2f} ms")
                status = f"Jitter: {jitter:.2f} ms | Perte: {loss:.1f}%"
                if loss > 5:
                    status = f"⚠️ {status}"
                self.latency_status.setText(f"Statut: {status}")
            else:
                self.latency_label.setText(f"Latence ({target}): -- ms")
                self.latency_status.setText("Statut: Acquisition en cours...")
        except Exception as e:
            self.latency_label.setText(f"Latence: Error")

    def _refresh_security(self):
        """Fetch shares and count public ones."""
        worker = FuncWorker(list_local_shares)
        worker.signals.finished.connect(self._on_shares_loaded)
        self.pool.start(worker)

    def _on_shares_loaded(self, result):
        if isinstance(result, Exception):
            self.shares_label.setText("Partages publics: Error")
            return
        shares = result if result else []
        public_count = sum(1 for s in shares if s.is_public)
        total_count = len(shares)
        self.shares_label.setText(f"Partages publics: {public_count}")
        self.shares_desc.setText(f"Total: {total_count}")
        if public_count > 0:
            self.shares_label.setStyleSheet("color: #ff4444; font-weight: bold;")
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
                self.storage_bar.setStyleSheet("QProgressBar::chunk { background-color: #ff4444; }")
            elif usage_percent > 50:
                self.storage_bar.setStyleSheet("QProgressBar::chunk { background-color: #ffaa00; }")
            else:
                self.storage_bar.setStyleSheet("QProgressBar::chunk { background-color: #44aa44; }")
        else:
            self.storage_label.setText("Espace: --")

    def shutdown(self):
        """Stop all periodic timers so no callback fires after teardown."""
        for timer in (self.perf_timer, self.net_timer, self.sec_timer, self.storage_timer):
            try:
                timer.stop()
            except Exception:
                pass
