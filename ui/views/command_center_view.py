"""Vue Command Center : graphe nœuds/arêtes (QGraphicsView) + panneau détails."""
from __future__ import annotations

import math
from typing import Any, Dict, List, Optional

from PySide6.QtCore import QThreadPool, QTimer, Qt, QRectF, Signal
from PySide6.QtGui import QBrush, QColor, QPen, QFont, QPainter, QPainterPath
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QFrame, QSizePolicy,
    QGraphicsView, QGraphicsScene, QGraphicsLineItem, QGraphicsTextItem, QGraphicsItem,
    QMessageBox, QInputDialog,
)

from core.logging_config import get_logger
from ui.workers import FuncWorker

logger = get_logger(__name__)

_KIND_COLORS = {
    'local': QColor('#22D3EE'),
    'gateway': QColor('#F59E0B'),
    'lan_device': QColor('#34D399'),
    'lan_host': QColor('#34D399'),
    'wan_hop': QColor('#A78BFA'),
    'ssh': QColor('#60A5FA'),
    'proxmox': QColor('#F472B6'),
    'vm': QColor('#C084FC'),
    'ztna': QColor('#FB7185'),
}

_KIND_GLYPHS = {
    'local': 'H',
    'gateway': 'G',
    'lan_device': 'H',
    'lan_host': 'H',
    'wan_hop': 'W',
    'ssh': 'S',
    'proxmox': 'P',
    'vm': 'V',
    'ztna': 'Z',
}

_KIND_LABELS = {
    'local': 'Hôte local',
    'gateway': 'Passerelle',
    'lan_device': 'Appareil LAN',
    'lan_host': 'Hôte LAN',
    'wan_hop': 'Saut WAN',
    'ssh': 'SSH',
    'proxmox': 'Proxmox',
    'vm': 'Machine virtuelle',
    'ztna': 'ZTNA',
}

_DAEMON_REQUIRED_MSG = 'Daemon requis pour la topologie live'


def _glyph_for(kind: Optional[str]) -> str:
    if not kind:
        return '?'
    return _KIND_GLYPHS.get(kind, (kind[:1] or '?').upper())


class _NodeItem(QGraphicsItem):
    """Composite node: colored disk + centered glyph + label below."""

    def __init__(self, node: Dict[str, Any], x: float, y: float, radius: float = 22.0):
        super().__init__()
        self.node_data = node
        self._radius = radius
        self._color = _KIND_COLORS.get(node.get('kind'), QColor('#94A3B8'))
        self._glyph = _glyph_for(node.get('kind'))
        self.setPos(x, y)
        self.setFlag(QGraphicsItem.ItemIsSelectable, True)
        self.setAcceptHoverEvents(True)
        tip = node.get('label') or node.get('id') or ''
        self.setToolTip(str(tip))
        self.setZValue(1)

        text = str(node.get('label') or node.get('id') or '')
        self._label = QGraphicsTextItem(text, self)
        self._label.setDefaultTextColor(QColor('#F1F5F9'))
        font = QFont()
        font.setPointSize(9)
        font.setBold(True)
        self._label.setFont(font)
        br = self._label.boundingRect()
        self._label.setPos(-br.width() / 2, radius + 4)
        # Label must not steal selection from the parent disk.
        self._label.setFlag(QGraphicsItem.ItemIsSelectable, False)

    def boundingRect(self) -> QRectF:
        r = self._radius
        lb = self._label.boundingRect()
        label_w = lb.width()
        label_h = lb.height()
        half_w = max(r, label_w / 2) + 4
        return QRectF(-half_w, -r - 2, half_w * 2, r * 2 + 6 + label_h)

    def shape(self) -> QPainterPath:
        path = QPainterPath()
        r = self._radius
        path.addEllipse(QRectF(-r, -r, r * 2, r * 2))
        return path

    def paint(self, painter: QPainter, option, widget=None) -> None:
        del option, widget
        r = self._radius
        painter.setRenderHint(QPainter.Antialiasing, True)

        if self.isSelected():
            painter.setPen(QPen(QColor('#E2E8F0'), 2.5))
            painter.setBrush(Qt.NoBrush)
            painter.drawEllipse(QRectF(-r - 3, -r - 3, (r + 3) * 2, (r + 3) * 2))

        painter.setBrush(QBrush(self._color))
        painter.setPen(QPen(QColor('#0F172A'), 1.5))
        painter.drawEllipse(QRectF(-r, -r, r * 2, r * 2))

        painter.setPen(QColor('#0F172A'))
        font = QFont()
        font.setPointSize(11)
        font.setBold(True)
        painter.setFont(font)
        painter.drawText(QRectF(-r, -r, r * 2, r * 2), Qt.AlignCenter, self._glyph)


class CommandCenterView(QWidget):
    """Graphe topologie + actions vers Automatisation SSH / Latence / Playbooks."""

    open_ssh_requested = Signal(dict)
    open_latency_requested = Signal(str)
    run_playbook_requested = Signal(dict)

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.pool = QThreadPool.globalInstance()
        self._busy = False
        self._graph: Dict[str, Any] = {'nodes': [], 'edges': []}
        self._selected_node: Optional[Dict[str, Any]] = None

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel('<b>Command Center</b>'))

        toolbar = QHBoxLayout()
        self.refresh_btn = QPushButton('Actualiser')
        self.refresh_btn.clicked.connect(self.refresh)
        toolbar.addWidget(self.refresh_btn)
        self.auto_label = QLabel('Auto-rafraîchissement: 30 s')
        self.auto_label.setStyleSheet('color: #94A3B8;')
        toolbar.addWidget(self.auto_label)
        toolbar.addStretch()
        layout.addLayout(toolbar)

        body = QHBoxLayout()
        body.setSpacing(12)

        self.scene = QGraphicsScene(self)
        self.view = QGraphicsView(self.scene)
        self.view.setRenderHints(self.view.renderHints())
        self.view.setDragMode(QGraphicsView.ScrollHandDrag)
        self.view.setStyleSheet('background: #0B1220; border: 1px solid #334155; border-radius: 8px;')
        body.addWidget(self.view, 1)

        self.details_panel = self._build_details_panel()
        body.addWidget(self.details_panel, 0)

        layout.addLayout(body, 1)

        self.status_label = QLabel('Prêt')
        self.status_label.setStyleSheet('color: #94A3B8;')
        layout.addWidget(self.status_label)

        self.scene.selectionChanged.connect(self._on_selection_changed)

        self._timer = QTimer(self)
        self._timer.setInterval(30_000)
        self._timer.timeout.connect(self.refresh)
        self._timer.start()

        self.refresh()

    def _build_details_panel(self) -> QFrame:
        panel = QFrame()
        panel.setFixedWidth(300)
        panel.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Expanding)
        panel.setStyleSheet("""
            QFrame#ccDetailsPanel {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #223049, stop:1 #1A2436);
                border: 1px solid #334155;
                border-radius: 8px;
            }
            QFrame#ccDetailsPanel QLabel {
                border: none;
            }
            QFrame#ccDetailsPanel QPushButton {
                background: #0F172A;
                color: #E2E8F0;
                border: 1px solid #334155;
                border-radius: 6px;
                padding: 6px 8px;
                text-align: left;
            }
            QFrame#ccDetailsPanel QPushButton:hover {
                border-color: #22D3EE;
                color: #F1F5F9;
            }
            QFrame#ccDetailsPanel QPushButton:disabled {
                color: #64748B;
                border-color: #1E293B;
            }
        """)
        panel.setObjectName('ccDetailsPanel')

        pl = QVBoxLayout(panel)
        pl.setContentsMargins(14, 14, 14, 14)
        pl.setSpacing(8)

        title = QLabel('DÉTAILS')
        title.setStyleSheet('color: #94A3B8; font-size: 11px; font-weight: 600;')
        pl.addWidget(title)

        self._detail_placeholder = QLabel('Cliquez un nœud pour afficher les détails.')
        self._detail_placeholder.setWordWrap(True)
        self._detail_placeholder.setStyleSheet('color: #64748B;')
        pl.addWidget(self._detail_placeholder)

        self._detail_fields: Dict[str, QLabel] = {}
        field_keys = (
            ('label', 'Libellé'),
            ('kind', 'Type'),
            ('status', 'Statut'),
            ('ip_host', 'IP / Hôte'),
            ('mac_vendor', 'MAC / Vendor'),
            ('link_metric', 'Métrique lien'),
        )
        for key, caption in field_keys:
            cap = QLabel(caption.upper())
            cap.setStyleSheet('color: #64748B; font-size: 10px; font-weight: 600;')
            cap.setObjectName(f'cap_{key}')
            pl.addWidget(cap)

            val = QLabel('—')
            val.setWordWrap(True)
            val.setTextInteractionFlags(Qt.TextSelectableByMouse)
            val.setStyleSheet('color: #E2E8F0; font-size: 13px;')
            pl.addWidget(val)
            self._detail_fields[key] = val
            setattr(self, f'_cap_{key}', cap)

        actions_cap = QLabel('ACTIONS')
        actions_cap.setStyleSheet('color: #94A3B8; font-size: 11px; font-weight: 600;')
        pl.addWidget(actions_cap)
        self._actions_cap = actions_cap

        self.open_ssh_btn = QPushButton('Ouvrir en Automatisation SSH')
        self.open_ssh_btn.clicked.connect(self._on_open_ssh)
        pl.addWidget(self.open_ssh_btn)

        self.ping_btn = QPushButton('Ping / Latence')
        self.ping_btn.clicked.connect(self._on_open_latency)
        pl.addWidget(self.ping_btn)

        self.playbook_btn = QPushButton('Lancer un playbook…')
        self.playbook_btn.clicked.connect(self._on_run_playbook)
        pl.addWidget(self.playbook_btn)

        self._action_buttons = (self.open_ssh_btn, self.ping_btn, self.playbook_btn)

        self._set_details_visible(False)
        pl.addStretch(1)
        return panel

    def _set_details_visible(self, visible: bool) -> None:
        self._detail_placeholder.setVisible(not visible)
        for key, val in self._detail_fields.items():
            val.setVisible(visible)
            cap = getattr(self, f'_cap_{key}', None)
            if cap is not None:
                cap.setVisible(visible)
        self._actions_cap.setVisible(visible)
        for btn in self._action_buttons:
            btn.setVisible(visible)
            btn.setEnabled(visible and self._selected_node is not None)

    def _node_target_host(self, n: Optional[Dict[str, Any]]) -> str:
        if not n:
            return ''
        return str(n.get('ip') or n.get('host') or '').strip()

    def _node_ssh_payload(self, n: Dict[str, Any]) -> Dict[str, Any]:
        host = self._node_target_host(n)
        user = str(n.get('user') or n.get('username') or '').strip()
        try:
            port = int(n.get('port') or 22)
        except (TypeError, ValueError):
            port = 22
        return {
            'host': host,
            'username': user,
            'port': port,
            'label': n.get('label') or n.get('id'),
            'kind': n.get('kind'),
        }

    def _on_open_ssh(self) -> None:
        n = self._selected_node
        if not n:
            return
        payload = self._node_ssh_payload(n)
        if not payload.get('host'):
            QMessageBox.information(
                self, 'Automatisation SSH',
                "Ce nœud n'a pas d'adresse IP / hôte exploitable.",
            )
            return
        self.open_ssh_requested.emit(payload)

    def _on_open_latency(self) -> None:
        n = self._selected_node
        host = self._node_target_host(n)
        if not host:
            QMessageBox.information(
                self, 'Latence',
                "Ce nœud n'a pas d'adresse IP / hôte à pinger.",
            )
            return
        self.open_latency_requested.emit(host)

    def _on_run_playbook(self) -> None:
        n = self._selected_node
        if not n:
            return
        try:
            from modules.automation.playbooks import load_playbooks
            playbooks = load_playbooks()
        except Exception as exc:
            QMessageBox.warning(self, 'Playbook', f'Impossible de charger les playbooks:\n{exc}')
            return
        names = [str(pb.get('name') or '?') for pb in (playbooks or [])]
        if not names:
            QMessageBox.information(self, 'Playbook', 'Aucun playbook disponible.')
            return
        name, ok = QInputDialog.getItem(
            self, 'Lancer un playbook',
            'Playbook (simulation dry-run avec le contexte du nœud):',
            names, 0, False,
        )
        if not ok or not name:
            return
        payload = self._node_ssh_payload(n)
        payload['playbook'] = name
        payload['ip'] = payload.get('host') or ''
        self.run_playbook_requested.emit(payload)

    @staticmethod
    def _fetch_topology_via_daemon() -> Dict[str, Any]:
        """Call daemon ``network.topology.snapshot``; empty graph if unreachable."""
        from client.ipc_client import (
            DaemonUnavailable,
            DaemonError,
            get_daemon_client,
            is_daemon_reachable,
        )

        empty = {
            'version': 1,
            'nodes': [],
            'edges': [],
            'errors': [_DAEMON_REQUIRED_MSG],
            'local': {'hostname': '', 'ips': []},
        }
        try:
            if not is_daemon_reachable():
                return empty
            raw = get_daemon_client().call('network.topology.snapshot', {})
        except (DaemonUnavailable, DaemonError, OSError, ConnectionError) as exc:
            logger.info('Command Center topology: daemon unavailable (%s)', exc)
            return empty
        except Exception as exc:
            logger.warning('Command Center topology RPC failed: %s', exc, exc_info=True)
            return {
                **empty,
                'errors': [f'Erreur topologie: {exc}'],
            }

        if isinstance(raw, dict) and 'data' in raw and 'ok' in raw:
            data = raw.get('data')
            if isinstance(data, dict):
                return data
            return empty
        if isinstance(raw, dict):
            return raw
        return empty

    def refresh(self) -> None:
        if self._busy:
            return
        self._busy = True
        self.status_label.setText('Construction du graphe…')
        worker = FuncWorker(self._fetch_topology_via_daemon)
        worker.signals.finished.connect(self._on_graph)
        self.pool.start(worker)

    def _on_graph(self, result) -> None:
        self._busy = False
        if isinstance(result, Exception):
            self._graph = {
                'nodes': [],
                'edges': [],
                'errors': [_DAEMON_REQUIRED_MSG, str(result)],
            }
            self._redraw()
            self.status_label.setText(_DAEMON_REQUIRED_MSG)
            return
        self._graph = result or {'nodes': [], 'edges': [], 'errors': []}
        self._redraw()
        n = self._graph.get('node_count', len(self._graph.get('nodes') or []))
        e = self._graph.get('edge_count', len(self._graph.get('edges') or []))
        status = f'{n} nœud(s), {e} lien(s)'
        errors = [str(x) for x in (self._graph.get('errors') or []) if x]
        if errors:
            status = f'{status} — {"; ".join(errors[:3])}'
            if len(errors) > 3:
                status += f' (+{len(errors) - 3})'
        self.status_label.setText(status)

    def _redraw(self) -> None:
        self.scene.clear()
        nodes = self._graph.get('nodes') or []
        edges = self._graph.get('edges') or []
        if not nodes:
            errors = self._graph.get('errors') or []
            msg = _DAEMON_REQUIRED_MSG if any(
                _DAEMON_REQUIRED_MSG in str(e) for e in errors
            ) else 'Aucun nœud'
            text_item = self.scene.addText(msg)
            text_item.setDefaultTextColor(QColor('#94A3B8'))
            self._clear_details()
            return

        # Simple circular layout
        positions: Dict[str, tuple] = {}
        count = len(nodes)
        radius = max(140.0, 40.0 * count)
        for i, node in enumerate(nodes):
            angle = (2 * math.pi * i) / max(count, 1)
            x = radius * math.cos(angle)
            y = radius * math.sin(angle)
            positions[node['id']] = (x, y)

        pen = QPen(QColor('#475569'), 1.5)
        for edge in edges:
            src = positions.get(edge.get('source'))
            dst = positions.get(edge.get('target'))
            if not src or not dst:
                continue
            line = QGraphicsLineItem(src[0], src[1], dst[0], dst[1])
            line.setPen(pen)
            line.setZValue(-1)
            self.scene.addItem(line)

        for node in nodes:
            x, y = positions[node['id']]
            item = _NodeItem(node, x, y)
            self.scene.addItem(item)

        self.scene.setSceneRect(QRectF(-radius - 80, -radius - 80, 2 * radius + 160, 2 * radius + 160))
        self._clear_details()

    def _link_metrics_for(self, node_id: str) -> List[str]:
        parts: List[str] = []
        for edge in self._graph.get('edges') or []:
            if edge.get('source') != node_id and edge.get('target') != node_id:
                continue
            metric = edge.get('metric')
            kind = edge.get('kind') or 'link'
            if metric is None or metric == '':
                continue
            other = edge.get('target') if edge.get('source') == node_id else edge.get('source')
            parts.append(f'{kind}: {metric}' + (f' → {other}' if other else ''))
        return parts

    def _clear_details(self) -> None:
        self._selected_node = None
        for val in self._detail_fields.values():
            val.setText('—')
        self._set_details_visible(False)

    def _fill_details(self, n: Dict[str, Any]) -> None:
        self._selected_node = n
        kind = n.get('kind')
        kind_text = _KIND_LABELS.get(kind, kind or '—')
        ip = n.get('ip') or ''
        host = n.get('host') or ''
        if ip and host and str(ip) != str(host):
            ip_host = f'{ip} / {host}'
        else:
            ip_host = ip or host or '—'

        mac = n.get('mac') or ''
        vendor = n.get('vendor') or ''
        if mac and vendor:
            mac_vendor = f'{mac} / {vendor}'
        elif mac or vendor:
            mac_vendor = mac or vendor
        else:
            mac_vendor = '—'

        metrics = self._link_metrics_for(str(n.get('id') or ''))
        link_metric = '\n'.join(metrics) if metrics else '—'

        self._detail_fields['label'].setText(str(n.get('label') or n.get('id') or '—'))
        self._detail_fields['kind'].setText(str(kind_text))
        self._detail_fields['status'].setText(str(n.get('status') or '—'))
        self._detail_fields['ip_host'].setText(str(ip_host))
        self._detail_fields['mac_vendor'].setText(str(mac_vendor))
        self._detail_fields['link_metric'].setText(str(link_metric))
        self._set_details_visible(True)

    def _on_selection_changed(self) -> None:
        for item in self.scene.selectedItems():
            node_item = item if isinstance(item, _NodeItem) else None
            if node_item is None and isinstance(item, QGraphicsItem):
                parent = item.parentItem()
                if isinstance(parent, _NodeItem):
                    node_item = parent
            if node_item is not None:
                self._fill_details(node_item.node_data)
                return
        self._clear_details()

    def shutdown(self) -> None:
        try:
            self._timer.stop()
        except Exception:
            pass
