"""Routing table view plus an asynchronous, hop-by-hop visual traceroute."""
from typing import Optional

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QLabel, QTableWidget, QTableWidgetItem, QPushButton,
    QHBoxLayout, QHeaderView, QLineEdit, QTabWidget, QProgressBar, QMenu
)
from PySide6.QtCore import Qt, QRunnable, Slot, QObject, Signal, QThreadPool, QPoint

from core.logging_config import get_logger
from core.safe_subprocess import validate_ip
from modules.network.routing import list_routes
from modules.network.interfaces import list_interfaces
from modules.network.traceroute import traceroute, TracerouteHop
from ui.widgets.context_actions import (
    add_block_ip_action, add_copy_action, add_ping_action, add_traceroute_action
)
from ui.workers import FuncWorker, WorkerSignals

logger = get_logger(__name__)


class TracerouteSignals(QObject):
    hop_found = Signal(object)   # TracerouteHop
    finished = Signal()


class TracerouteWorker(QRunnable):
    """Runs `traceroute()` in the background, streaming each hop back to
    the UI thread as soon as it resolves (no waiting for the full route)."""

    def __init__(self, target: str, max_hops: int = 30):
        super().__init__()
        self.target = target
        self.max_hops = max_hops
        self.signals = TracerouteSignals()
        self._stop_requested = False

    def stop(self):
        self._stop_requested = True

    @Slot()
    def run(self):
        try:
            for hop in traceroute(self.target, max_hops=self.max_hops, stop_flag=lambda: self._stop_requested):
                if self._stop_requested:
                    break
                try:
                    self.signals.hop_found.emit(hop)
                except RuntimeError:
                    break
        except Exception:
            logger.exception('Traceroute towards %s failed', self.target)
        finally:
            try:
                self.signals.finished.emit()
            except RuntimeError:
                pass


class TracerouteWidget(QWidget):
    """Visual, asynchronous traceroute: one row is added per hop as soon
    as it comes back from the OS traceroute tool, instead of blocking the
    UI until the whole route finishes."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)

        header = QLabel('<b>Traceroute visuel</b>')
        layout.addWidget(header)

        target_row = QHBoxLayout()
        target_row.addWidget(QLabel('Cible (IP/Hostname):'))
        self.target_input = QLineEdit()
        self.target_input.setText('8.8.8.8')
        self.target_input.returnPressed.connect(self._on_start_clicked)
        target_row.addWidget(self.target_input)

        self.start_btn = QPushButton('Démarrer')
        self.start_btn.clicked.connect(self._on_start_clicked)
        target_row.addWidget(self.start_btn)

        self.stop_btn = QPushButton('Arrêter')
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self._on_stop_clicked)
        target_row.addWidget(self.stop_btn)
        layout.addLayout(target_row)

        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        self.progress_bar.setMaximum(0)  # indeterminate
        layout.addWidget(self.progress_bar)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(['Saut', 'IP', 'Hostname', 'RTT (ms)'])
        header_h = self.table.horizontalHeader()
        header_h.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        header_h.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        header_h.setSectionResizeMode(2, QHeaderView.Stretch)
        header_h.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table.setAlternatingRowColors(True)
        layout.addWidget(self.table)

        self.status_label = QLabel('Prêt')
        layout.addWidget(self.status_label)

        self.pool = QThreadPool.globalInstance()
        self._worker: Optional[TracerouteWorker] = None

    def _on_start_clicked(self):
        if self._worker is not None:
            return
        target = self.target_input.text().strip()
        if not target:
            return
        self.table.setRowCount(0)
        self.status_label.setText(f'Traceroute vers {target}...')
        self.progress_bar.setVisible(True)
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)

        worker = TracerouteWorker(target)
        worker.signals.hop_found.connect(self._on_hop_found)
        worker.signals.finished.connect(self._on_finished)
        self._worker = worker
        self.pool.start(worker)

    def _on_stop_clicked(self):
        if self._worker is not None:
            self._worker.stop()
        self.status_label.setText('Arrêt demandé...')

    def _on_hop_found(self, hop: TracerouteHop):
        row = self.table.rowCount()
        self.table.insertRow(row)
        self.table.setItem(row, 0, QTableWidgetItem(str(hop.hop)))
        self.table.setItem(row, 1, QTableWidgetItem(hop.ip or '*'))
        self.table.setItem(row, 2, QTableWidgetItem(hop.hostname or ''))
        self.table.setItem(row, 3, QTableWidgetItem(f'{hop.rtt_ms:.1f}' if hop.rtt_ms is not None else '--'))
        self.table.scrollToBottom()

    def _on_finished(self):
        self._worker = None
        self.progress_bar.setVisible(False)
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.status_label.setText(f'Terminé — {self.table.rowCount()} saut(s)')

    def shutdown(self):
        if self._worker is not None:
            try:
                self._worker.stop()
            except Exception:
                logger.debug('Failed to stop in-flight traceroute worker', exc_info=True)


class RoutingTableWidget(QWidget):
    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        header = QLabel('<b>Table de Routage</b>')
        layout.addWidget(header)

        btn_row = QHBoxLayout()
        self.refresh_btn = QPushButton('Refresh')
        self.refresh_btn.clicked.connect(lambda: self.load_routes(refresh=True))
        btn_row.addWidget(self.refresh_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(['Destination', 'Netmask/Prefix', 'Gateway', 'Interface', 'Metric', 'Proto'])
        header_h = self.table.horizontalHeader()
        for col in range(self.table.columnCount() - 1):
            header_h.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        header_h.setSectionResizeMode(self.table.columnCount() - 1, QHeaderView.Stretch)
        self.table.setSortingEnabled(True)
        self.table.setAlternatingRowColors(True)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._on_context_menu)
        layout.addWidget(self.table)

        self.pool = QThreadPool.globalInstance()
        self.load_routes()

    def load_routes(self, refresh: bool = False):
        worker = FuncWorker(lambda: (list_routes(), list_interfaces(include_bandwidth=False)))
        worker.signals.finished.connect(self.on_routes_loaded)
        self.pool.start(worker)

    def on_routes_loaded(self, result):
        if isinstance(result, Exception):
            header = self.findChild(QLabel)
            if header:
                header.setText(f"<b>Table de Routage</b> — Error: {result}")
            return
        try:
            routes, ifaces = result
        except (TypeError, ValueError):
            routes = result
            ifaces = []

        ip_to_name = {}
        for it in ifaces:
            for ip in getattr(it, 'ipv4', []) or []:
                ip_to_name[ip] = it.name
            for ip in getattr(it, 'ipv6', []) or []:
                ip_to_name[ip] = it.name

        self.table.setRowCount(0)
        for r in routes:
            row = self.table.rowCount()
            self.table.insertRow(row)
            self.table.setItem(row, 0, QTableWidgetItem(r.destination))
            self.table.setItem(row, 1, QTableWidgetItem(str(r.netmask or '')))
            self.table.setItem(row, 2, QTableWidgetItem(str(r.gateway or '')))
            iface_display = ''
            if r.interface:
                iface_display = ip_to_name.get(str(r.interface), str(r.interface))
            self.table.setItem(row, 3, QTableWidgetItem(iface_display))
            self.table.setItem(row, 4, QTableWidgetItem(str(r.metric or '')))
            self.table.setItem(row, 5, QTableWidgetItem(str(r.proto or '')))
        self.table.resizeRowsToContents()

    def _on_context_menu(self, pos: QPoint) -> None:
        """Traceroute/Ping/Copy/Block IP on whichever cell was right-clicked
        (Gateway or Destination), reusing the shared context-menu helpers.
        Falls back silently if the cell doesn't hold a real IP (e.g. an
        "on-link" gateway or a network/CIDR destination)."""
        item = self.table.itemAt(pos)
        if not item:
            return
        row = item.row()
        gateway_item = self.table.item(row, 2)
        destination_item = self.table.item(row, 0)

        ip = None
        for candidate_item in (gateway_item, item, destination_item):
            if candidate_item is None:
                continue
            text = candidate_item.text().strip().split('/')[0]
            try:
                ip = validate_ip(text)
                break
            except ValueError:
                continue
        if ip is None:
            return

        menu = QMenu(self)
        add_copy_action(menu, ip, "Copier l'IP", self)
        add_ping_action(menu, ip, self.pool, self)
        add_traceroute_action(menu, ip, self.pool, self)
        add_block_ip_action(menu, ip, self.pool, self)
        menu.exec_(self.table.viewport().mapToGlobal(pos))


class RoutingView(QWidget):
    """Tabbed view: static routing table + visual asynchronous traceroute."""

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)

        self.tabs = QTabWidget()
        self.table_widget = RoutingTableWidget()
        self.traceroute_widget = TracerouteWidget()
        self.tabs.addTab(self.table_widget, 'Table de routage')
        self.tabs.addTab(self.traceroute_widget, 'Traceroute visuel')
        layout.addWidget(self.tabs)

    def shutdown(self):
        try:
            self.traceroute_widget.shutdown()
        except Exception:
            logger.debug('Error shutting down traceroute widget', exc_info=True)
