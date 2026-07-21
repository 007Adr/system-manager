from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QLabel, QTableWidget, QTableWidgetItem, QPushButton, QHBoxLayout, QHeaderView
)
from PySide6.QtCore import Qt, QRunnable, Slot, QObject, Signal, QThreadPool
from PySide6.QtGui import QColor, QBrush

try:
    import qtawesome as qta
except Exception:
    qta = None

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


class NetworkView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        header = QLabel('<b>Réseau</b>')
        layout.addWidget(header)

        # Tab widget to host Interfaces and Latency
        from PySide6.QtWidgets import QTabWidget
        from ui.views.latency_view import LatencyView

        self.tabs = QTabWidget()
        # Interfaces tab
        iface_tab = QWidget()
        iface_layout = QVBoxLayout(iface_tab)

        btn_row = QHBoxLayout()
        self.refresh_btn = QPushButton('Refresh')
        self.refresh_btn.clicked.connect(lambda: self.load_interfaces(refresh=True))
        btn_row.addWidget(self.refresh_btn)
        btn_row.addStretch()
        iface_layout.addLayout(btn_row)

        self.table = QTableWidget(0, 10)
        self.table.setHorizontalHeaderLabels([
            'Name', 'Status', 'MAC', 'IPv4', 'IPv6', 'Speed (Mbps)', 'MTU', 'Virtual', 'Bridge', 'Type'
        ])
        header = self.table.horizontalHeader()
        for col in range(self.table.columnCount() - 1):
            header.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(self.table.columnCount() - 1, QHeaderView.Stretch)
        self.table.setSortingEnabled(True)
        iface_layout.addWidget(self.table)

        self.tabs.addTab(iface_tab, 'Interfaces')

        # Latency tab
        self.latency_view = LatencyView()
        self.tabs.addTab(self.latency_view, 'Latence')
        
        # Inspector tab (Connections + Port Scanner)
        from ui.views.inspector_view import InspectorView
        self.inspector_view = InspectorView()
        self.tabs.addTab(self.inspector_view, 'Inspecteur')

        layout.addWidget(self.tabs)

        self.pool = QThreadPool.globalInstance()

        # load initial
        self.load_interfaces()

    def load_interfaces(self, refresh: bool = False):
        worker = FuncWorker(list_interfaces)
        worker.signals.finished.connect(self.on_interfaces_loaded)
        self.pool.start(worker)

    def on_interfaces_loaded(self, result):
        if isinstance(result, Exception):
            header = self.findChild(QLabel)
            if header:
                header.setText(f"<b>Réseau</b> — Error: {result}")
            return
        interfaces = result

        # Update existing rows in place instead of clearing the table, to
        # avoid any visible flicker (golden rule: never rebuild QTableWidget
        # content wholesale on refresh).
        self.table.setSortingEnabled(False)
        current_rows = self.table.rowCount()
        target_rows = len(interfaces)
        if target_rows > current_rows:
            self.table.setRowCount(target_rows)
        elif target_rows < current_rows:
            self.table.setRowCount(target_rows)

        vpn_brush = QBrush(QColor(255, 244, 214))
        vpn_fg = QBrush(QColor(150, 90, 0))

        for row, iface in enumerate(interfaces):
            name_item = self.table.item(row, 0) or QTableWidgetItem()
            self.table.setItem(row, 0, name_item)
            name_item.setText(iface.name)

            icon = None
            try:
                hint = (iface.type_hint or '') or ''
                n = iface.name.lower()
                if ('wireless' in hint) or ('wire' in hint) or any(x in n for x in ('wl', 'wifi', 'wlan')):
                    if qta:
                        icon = qta.icon('fa.wifi')
                elif iface.is_vpn:
                    if qta:
                        icon = qta.icon('fa.lock')
                elif iface.is_bridge:
                    if qta:
                        icon = qta.icon('fa.share-alt')
                else:
                    if qta:
                        icon = qta.icon('fa.network-wired')
            except Exception:
                icon = None
            if icon:
                name_item.setIcon(icon)

            values = [
                'Up' if iface.is_up else 'Down',
                iface.mac or '',
                ', '.join(iface.ipv4),
                ', '.join(iface.ipv6),
                str(iface.speed_mbps or ''),
                str(iface.mtu or ''),
                'Yes' if iface.is_virtual else 'No',
                'Yes' if iface.is_bridge else 'No',
                str(iface.type_hint or ''),
            ]
            for col, value in enumerate(values, start=1):
                item = self.table.item(row, col) or QTableWidgetItem()
                self.table.setItem(row, col, item)
                item.setText(value)

            # Highlight VPN / tunnel / ZTNA interfaces (diagnostic aid for
            # encapsulated traffic: MAC + MTU columns are already visible).
            row_items = [self.table.item(row, c) for c in range(self.table.columnCount())]
            for item in row_items:
                if item is None:
                    continue
                if iface.is_vpn:
                    item.setBackground(vpn_brush)
                    item.setForeground(vpn_fg)
                else:
                    item.setBackground(QBrush())
                    item.setForeground(QBrush())

        self.table.setSortingEnabled(True)
        self.table.resizeRowsToContents()

    def shutdown(self):
        """Stop any nested timers/workers before the app closes."""
        for child in (getattr(self, 'latency_view', None), getattr(self, 'inspector_view', None)):
            if child is not None and hasattr(child, 'shutdown'):
                try:
                    child.shutdown()
                except Exception:
                    pass
