from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QLabel, QTableWidget, QTableWidgetItem, QPushButton, QHBoxLayout, QHeaderView,
    QMenu, QTreeWidget, QTreeWidgetItem
)
from PySide6.QtCore import QTimer, Qt, QThreadPool, QPoint
from PySide6.QtGui import QColor, QBrush

try:
    import qtawesome as qta
except ImportError:
    qta = None

from core.logging_config import get_logger
from core.safe_subprocess import validate_ip
from modules.network.interfaces import list_interfaces
from modules.network.topology import TopologyNode, scan_topology
from ui.widgets.badge import make_badge_cell
from ui.widgets.context_actions import (
    add_block_ip_action, add_copy_action, add_ping_action, add_traceroute_action
)
from ui.workers import FuncWorker, WorkerSignals

logger = get_logger(__name__)

_TOPOLOGY_ROLE_LABELS = {
    'local': 'Cette machine',
    'gateway': 'Passerelle',
    'lan_device': 'Appareil LAN',
    'wan_hop': 'Saut WAN',
}
_TOPOLOGY_ROLE_BADGE_KIND = {
    'local': 'info',
    'gateway': 'ztna',
    'lan_device': 'success',
    'wan_hop': 'neutral',
}
_TOPOLOGY_ROLE_ICONS = {
    'local': 'fa.desktop',
    'gateway': 'fa.random',
    'lan_device': 'fa.network-wired',
    'wan_hop': 'fa.globe',
}


def _format_bps(bps) -> str:
    if bps is None:
        return '--'
    try:
        mib = float(bps) / (1024.0 * 1024.0)
    except (TypeError, ValueError):
        return '--'
    if mib < 0.01:
        return '0.00 Mo/s'
    return f'{mib:.2f} Mo/s'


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

        self.table = QTableWidget(0, 13)
        self.table.setHorizontalHeaderLabels([
            'Name', 'Status', 'MAC', 'IPv4', 'IPv6', 'Speed (Mbps)', 'MTU', 'Virtual', 'Bridge', 'Type',
            '↑ Upload', '↓ Download', 'VPN Endpoint / Handshake'
        ])
        header = self.table.horizontalHeader()
        for col in range(self.table.columnCount() - 1):
            header.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(self.table.columnCount() - 1, QHeaderView.Stretch)
        self.table.setSortingEnabled(True)
        self.table.setAlternatingRowColors(True)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._on_context_menu)
        iface_layout.addWidget(self.table)

        self.tabs.addTab(iface_tab, 'Interfaces')

        # Latency tab
        self.latency_view = LatencyView()
        self.tabs.addTab(self.latency_view, 'Latence')

        # Inspector tab (Connections + Port Scanner)
        from ui.views.inspector_view import InspectorView
        self.inspector_view = InspectorView()
        self.tabs.addTab(self.inspector_view, 'Inspecteur')

        # ZTNA control tab (switch active WireGuard/Tailscale/Twingate domain)
        from ui.views.ztna_control_view import ZtnaControlView
        self.ztna_view = ZtnaControlView()
        self.tabs.addTab(self.ztna_view, 'Contrôle ZTNA')

        # UDP jitter/stability analyzer tab
        from ui.views.stability_view import StabilityView
        self.stability_view = StabilityView()
        self.tabs.addTab(self.stability_view, 'Analyseur de Stabilité')

        # Topology tab: device tree (this machine -> gateway -> LAN/WAN)
        self._build_topology_tab()

        layout.addWidget(self.tabs)

        self.pool = QThreadPool.globalInstance()
        self._load_in_flight = False
        self._topology_scan_in_flight = False

        # Auto-refresh so upload/download rates and VPN handshake ages stay
        # live without requiring a manual click (golden rule: real-time UI).
        self.refresh_timer = QTimer(self)
        self.refresh_timer.setInterval(2000)
        self.refresh_timer.timeout.connect(lambda: self.load_interfaces())
        self.refresh_timer.start()

        # load initial
        self.load_interfaces()

    def _build_topology_tab(self) -> None:
        topo_tab = QWidget()
        topo_layout = QVBoxLayout(topo_tab)

        info = QLabel(
            "Arbre des appareils détectés : cette machine → passerelle → voisins LAN "
            "(cache ARP) et sauts WAN en amont (traceroute)."
        )
        info.setWordWrap(True)
        info.setStyleSheet('color: #94A3B8;')
        topo_layout.addWidget(info)

        topo_btn_row = QHBoxLayout()
        self.topology_scan_btn = QPushButton('Scanner le réseau')
        self.topology_scan_btn.clicked.connect(self._on_scan_topology_clicked)
        topo_btn_row.addWidget(self.topology_scan_btn)
        self.topology_status_label = QLabel('')
        self.topology_status_label.setStyleSheet('color: #94A3B8;')
        topo_btn_row.addWidget(self.topology_status_label)
        topo_btn_row.addStretch()
        topo_layout.addLayout(topo_btn_row)

        self.topology_tree = QTreeWidget()
        self.topology_tree.setHeaderLabels(['Appareil', 'Rôle', 'IP', 'MAC', 'Fabricant'])
        self.topology_tree.setAlternatingRowColors(True)
        self.topology_tree.setUniformRowHeights(True)
        self.topology_tree.setAnimated(True)
        topo_header = self.topology_tree.header()
        topo_header.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        topo_header.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        topo_header.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        topo_header.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        topo_header.setSectionResizeMode(4, QHeaderView.Stretch)
        topo_layout.addWidget(self.topology_tree)

        self.tabs.addTab(topo_tab, 'Topologie')

    def _on_scan_topology_clicked(self) -> None:
        if self._topology_scan_in_flight:
            return
        self._topology_scan_in_flight = True
        self.topology_scan_btn.setEnabled(False)
        self.topology_scan_btn.setText('Analyse en cours...')
        self.topology_status_label.setText(
            'Lecture du cache ARP et traceroute en cours (quelques secondes)...'
        )
        worker = FuncWorker(scan_topology)
        worker.signals.finished.connect(self._on_topology_scanned)
        self.pool.start(worker)

    def _on_topology_scanned(self, result) -> None:
        self._topology_scan_in_flight = False
        self.topology_scan_btn.setEnabled(True)
        self.topology_scan_btn.setText('Scanner le réseau')

        if isinstance(result, Exception):
            logger.debug('Topology scan failed: %s', result)
            self.topology_status_label.setText(f'Erreur: {result}')
            return

        root: TopologyNode = result
        self.topology_tree.clear()
        root_item, flat_nodes = self._make_topology_item(root)
        self.topology_tree.addTopLevelItem(root_item)
        # Role badges use setItemWidget, which requires the item to already
        # belong to the tree, hence this second pass after addTopLevelItem.
        for item, node in flat_nodes:
            kind = _TOPOLOGY_ROLE_BADGE_KIND.get(node.role, 'neutral')
            self.topology_tree.setItemWidget(item, 1, make_badge_cell(
                _TOPOLOGY_ROLE_LABELS.get(node.role, node.role), kind
            ))
        self.topology_tree.expandAll()
        self.topology_status_label.setText(f'{root.count()} appareil(s) détecté(s).')

    def _make_topology_item(self, node: TopologyNode) -> tuple:
        """Builds a QTreeWidgetItem tree, returning (item, flat_list) where
        flat_list is [(item, node), ...] for every node in the subtree
        (used afterwards to attach role badges via setItemWidget)."""
        label = _TOPOLOGY_ROLE_LABELS.get(node.role, node.role)
        if node.hostname:
            label = f'{label} ({node.hostname})'
        item = QTreeWidgetItem([label, '', node.ip or '', node.mac or '', node.vendor or ''])
        if qta:
            icon_name = _TOPOLOGY_ROLE_ICONS.get(node.role)
            if icon_name:
                try:
                    item.setIcon(0, qta.icon(icon_name))
                except Exception:
                    pass
        flat_nodes = [(item, node)]
        for child in node.children:
            child_item, child_flat = self._make_topology_item(child)
            item.addChild(child_item)
            flat_nodes.extend(child_flat)
        return item, flat_nodes

    def load_interfaces(self, refresh: bool = False):
        if self._load_in_flight:
            return
        self._load_in_flight = True
        worker = FuncWorker(list_interfaces)
        worker.signals.finished.connect(self.on_interfaces_loaded)
        self.pool.start(worker)

    def on_interfaces_loaded(self, result):
        self._load_in_flight = False
        if isinstance(result, Exception):
            logger.debug('Interface enumeration failed: %s', result)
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

            # Status badge: distinguishes plain connectivity from an
            # active ZTNA/VPN tunnel at a glance (rounded, semi-transparent
            # pill, refreshed in place to avoid any flicker).
            if iface.is_vpn and iface.is_up:
                badge_text, badge_kind = 'ZTNA Actif', 'ztna'
            elif iface.is_up:
                badge_text, badge_kind = 'Connecté', 'success'
            else:
                badge_text, badge_kind = 'Down', 'neutral'
            cell_widget = self.table.cellWidget(row, 1)
            if cell_widget is not None and hasattr(cell_widget, 'badge'):
                cell_widget.badge.set_text_and_kind(badge_text, badge_kind)
            else:
                self.table.setCellWidget(row, 1, make_badge_cell(badge_text, badge_kind))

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

            vpn_diag = ''
            if iface.is_vpn:
                parts = []
                if iface.vpn_endpoint:
                    parts.append(f'Endpoint: {iface.vpn_endpoint}')
                if iface.vpn_last_handshake_secs is not None:
                    parts.append(f'Handshake il y a {int(iface.vpn_last_handshake_secs)}s')
                if iface.vpn_routed_ips:
                    parts.append(f'Routes: {", ".join(iface.vpn_routed_ips[:3])}')
                vpn_diag = ' | '.join(parts)

            values = [
                iface.mac or '',
                ', '.join(iface.ipv4),
                ', '.join(iface.ipv6),
                str(iface.speed_mbps or ''),
                str(iface.mtu or ''),
                'Yes' if iface.is_virtual else 'No',
                'Yes' if iface.is_bridge else 'No',
                str(iface.type_hint or ''),
                _format_bps(iface.upload_bps),
                _format_bps(iface.download_bps),
                vpn_diag,
            ]
            for col, value in enumerate(values, start=2):
                item = self.table.item(row, col) or QTableWidgetItem()
                self.table.setItem(row, col, item)
                item.setText(value)

            # Highlight VPN / tunnel / ZTNA interfaces (diagnostic aid for
            # encapsulated traffic: MAC + MTU columns are already visible).
            # Column 1 holds the status badge widget, not a QTableWidgetItem.
            row_items = [self.table.item(row, c) for c in range(self.table.columnCount()) if c != 1]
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

    def _on_context_menu(self, pos: QPoint) -> None:
        """Traceroute/Ping/Copy/Block IP on the interface's first IPv4
        address, reusing the shared context-menu helpers. Interfaces with
        no IPv4 address (e.g. a down link) simply get no menu."""
        item = self.table.itemAt(pos)
        if not item:
            return
        row = item.row()
        ipv4_item = self.table.item(row, 3)
        if not ipv4_item:
            return
        first_ip_text = ipv4_item.text().split(',')[0].strip()
        try:
            ip = validate_ip(first_ip_text)
        except ValueError:
            return

        menu = QMenu(self)
        add_copy_action(menu, ip, "Copier l'IP", self)
        add_ping_action(menu, ip, self.pool, self)
        add_traceroute_action(menu, ip, self.pool, self)
        add_block_ip_action(menu, ip, self.pool, self)
        menu.exec_(self.table.viewport().mapToGlobal(pos))

    def focus_latency(self, target: str) -> None:
        """Switch to the Latence tab and ensure ``target`` is monitored."""
        target = (target or '').strip()
        if not target:
            return
        idx = self.tabs.indexOf(self.latency_view)
        if idx >= 0:
            self.tabs.setCurrentIndex(idx)
        if hasattr(self.latency_view, 'focus_target'):
            self.latency_view.focus_target(target, replace=False)

    def shutdown(self):
        """Stop any nested timers/workers before the app closes."""
        try:
            self.refresh_timer.stop()
        except Exception:
            logger.debug('Failed to stop network interfaces refresh timer', exc_info=True)
        for child in (getattr(self, 'latency_view', None), getattr(self, 'inspector_view', None),
                      getattr(self, 'ztna_view', None), getattr(self, 'stability_view', None)):
            if child is not None and hasattr(child, 'shutdown'):
                try:
                    child.shutdown()
                except Exception:
                    pass
