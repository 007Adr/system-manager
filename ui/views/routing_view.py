from PySide6.QtWidgets import QWidget, QVBoxLayout, QLabel, QTableWidget, QTableWidgetItem, QPushButton, QHBoxLayout, QHeaderView
from PySide6.QtCore import Qt, QRunnable, Slot, QObject, Signal, QThreadPool

from modules.network.routing import list_routes
from modules.network.interfaces import list_interfaces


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


class RoutingView(QWidget):
    def __init__(self, parent=None):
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
        header = self.table.horizontalHeader()
        for col in range(self.table.columnCount() - 1):
            header.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(self.table.columnCount() - 1, QHeaderView.Stretch)
        self.table.setSortingEnabled(True)
        layout.addWidget(self.table)

        self.pool = QThreadPool.globalInstance()
        self.load_routes()

    def load_routes(self, refresh: bool = False):
        # fetch both routes and interfaces in background, return a tuple (routes, interfaces)
        worker = FuncWorker(lambda: (list_routes(), list_interfaces()))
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
        except Exception:
            # backward compatibility: if single list returned
            routes = result
            ifaces = []

        # build IP -> human-friendly interface name map
        ip_to_name = {}
        for it in ifaces:
            # map IPv4 addresses
            for ip in getattr(it, 'ipv4', []) or []:
                ip_to_name[ip] = it.name
            # map IPv6 addresses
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
