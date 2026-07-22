"""Security view: listening-ports audit (with zero-latency category
filtering via QSortFilterProxyModel), local shares, firewall status,
active defense (rogue DHCP/DNS), file integrity monitoring, and threat hunter."""
from datetime import datetime
from typing import Optional

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QTableView, QPushButton, QHeaderView,
    QLabel, QHBoxLayout, QMenu, QMessageBox, QTabWidget, QComboBox, QGroupBox,
    QTableWidget, QTableWidgetItem, QFileDialog, QTextEdit, QAbstractItemView,
)
from PySide6.QtGui import QAction, QStandardItemModel, QStandardItem, QColor, QBrush
from PySide6.QtCore import Qt, QThreadPool, QPoint, QSortFilterProxyModel

import psutil

from core.database import get_database
from core.logging_config import get_logger
from modules.security.ports import list_listening_ports
from modules.security.classification import classify, CATEGORY_LABELS
from modules.security.rogue_detector import detect_rogue_dhcp, detect_dns_spoofing
from modules.security import fim as fim_mod
from modules.security import hunter as hunter_mod
from modules.network.routing import list_routes
from ui.views.shares_view import SharesView
from ui.views.firewall_view import FirewallView
from ui.widgets.badge import make_badge_cell
from ui.widgets.context_actions import (
    add_block_ip_action, add_copy_action, add_ping_action, add_traceroute_action
)
from ui.workers import FuncWorker

logger = get_logger(__name__)

_CATEGORY_COLUMN = 5

_FILTER_CHOICES = [
    ('Tous', 'all'),
    ('Serveurs Web', 'web'),
    ('Bases de données', 'database'),
    ('Tunnels / Accès distant', 'tunnel'),
    ('Inconnus', 'unknown'),
]
_TUNNEL_CATEGORIES = {'remote_access', 'container', 'hypervisor'}

_FIM_STATUS_KIND = {
    fim_mod.STATUS_UNCHANGED: ('OK', 'success'),
    fim_mod.STATUS_MODIFIED: ('Modifié', 'danger'),
    fim_mod.STATUS_MISSING: ('Manquant', 'danger'),
    fim_mod.STATUS_NOT_BASELINED: ('Non suivi', 'warn'),
}

_HUNTER_LEVEL_COLORS = {
    'critical': QColor(255, 205, 205),
    'warning': QColor(255, 240, 200),
    'info': QColor(220, 235, 255),
}

class PortsFilterProxy(QSortFilterProxyModel):
    """Instant, backend-free category filtering: the ports table is only
    ever fetched once per refresh; switching the combo box re-evaluates
    ``filterAcceptsRow`` against already-loaded rows."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._filter_key = 'all'

    def set_filter_key(self, key: str) -> None:
        if key == self._filter_key:
            return
        self._filter_key = key
        self.invalidateFilter()

    def filterAcceptsRow(self, source_row, source_parent) -> bool:
        if self._filter_key == 'all':
            return True
        model = self.sourceModel()
        idx = model.index(source_row, _CATEGORY_COLUMN, source_parent)
        category = idx.data(Qt.UserRole)
        if self._filter_key == 'tunnel':
            return category in _TUNNEL_CATEGORIES
        return category == self._filter_key


def _default_gateway() -> Optional[str]:
    try:
        for route in list_routes():
            dest = (route.destination or '').strip()
            if dest in ('0.0.0.0', '::/0', 'default') and route.gateway:
                return str(route.gateway)
    except Exception:
        logger.debug('Could not resolve default gateway for rogue DHCP', exc_info=True)
    return None


def _run_active_defense() -> dict:
    gw = _default_gateway()
    dhcp = detect_rogue_dhcp(timeout=5.0, expected_gateway=gw)
    dns = detect_dns_spoofing(timeout=5.0)
    return {'dhcp': dhcp, 'dns': dns, 'gateway': gw}


class ActiveDefenseTab(QWidget):
    """Rogue DHCP + DNS spoofing checks via scapy (admin/Npcap required)."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel('<b>Défense Active</b> — détection DHCP pirate & usurpation DNS'))

        info = QLabel(
            'Nécessite des droits administrateur et Npcap (Windows). '
            'Sans cela, le résultat affiche clairement l\'indisponibilité de la capture.'
        )
        info.setWordWrap(True)
        info.setStyleSheet('color: #94A3B8;')
        layout.addWidget(info)

        btn_row = QHBoxLayout()
        self.scan_btn = QPushButton('Lancer le scan')
        self.scan_btn.clicked.connect(self.start_scan)
        btn_row.addWidget(self.scan_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        self.output = QTextEdit()
        self.output.setReadOnly(True)
        layout.addWidget(self.output)

        self.pool = QThreadPool.globalInstance()

    def start_scan(self):
        self.scan_btn.setEnabled(False)
        self.output.setPlainText('Scan en cours (capture réseau)…')
        worker = FuncWorker(_run_active_defense)
        worker.signals.finished.connect(self._on_done)
        self.pool.start(worker)

    def _on_done(self, result):
        self.scan_btn.setEnabled(True)
        if isinstance(result, Exception):
            self.output.setPlainText(f'Erreur: {result}')
            return
        lines = []
        gw = result.get('gateway')
        lines.append(f'Passerelle attendue: {gw or "inconnue"}')
        lines.append('')

        dhcp = result.get('dhcp') or {}
        if dhcp.get('error'):
            lines.append(f'DHCP: {dhcp["error"]}')
        else:
            seen = ', '.join(dhcp.get('all_servers_seen') or []) or '(aucun)'
            lines.append(f'DHCP — serveurs vus: {seen}')
            rogues = dhcp.get('rogue_servers_found') or []
            if rogues:
                lines.append(f'Serveurs DHCP suspects: {", ".join(rogues)}')
            else:
                lines.append('DHCP: aucun serveur pirate détecté.')

        lines.append('')
        dns = result.get('dns') or {}
        if dns.get('error'):
            lines.append(f'DNS: {dns["error"]}')
        else:
            mismatches = dns.get('mismatches') or []
            if mismatches:
                lines.append('Divergences DNS détectées:')
                for m in mismatches:
                    lines.append(
                        f"  - {m.get('domain')}: système={m.get('system_result')} "
                        f"vs public={m.get('public_result')}"
                    )
            else:
                lines.append('DNS: aucune usurpation détectée sur les domaines de test.')

        self.output.setPlainText('\n'.join(lines))


class FileIntegrityTab(QWidget):
    """SHA-256 FIM baselines + drift check."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel('<b>Intégrité des fichiers</b> — baselines SHA-256'))

        btn_row = QHBoxLayout()
        self.refresh_btn = QPushButton('Actualiser')
        self.refresh_btn.clicked.connect(self.reload)
        btn_row.addWidget(self.refresh_btn)
        self.add_btn = QPushButton('Ajouter…')
        self.add_btn.clicked.connect(self._on_add)
        btn_row.addWidget(self.add_btn)
        self.quick_btn = QPushButton('Watchlist par défaut')
        self.quick_btn.clicked.connect(self._on_quick_baseline)
        btn_row.addWidget(self.quick_btn)
        self.check_btn = QPushButton("Vérifier l'intégrité")
        self.check_btn.clicked.connect(self._on_check)
        btn_row.addWidget(self.check_btn)
        self.remove_btn = QPushButton('Retirer')
        self.remove_btn.clicked.connect(self._on_remove)
        btn_row.addWidget(self.remove_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            ['Chemin', 'SHA-256', 'Baseline', 'Dernier contrôle', 'Statut']
        )
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.Stretch)
        for col in range(1, 5):
            header.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        layout.addWidget(self.table)

        self.status_label = QLabel('Prêt')
        layout.addWidget(self.status_label)

        self.pool = QThreadPool.globalInstance()
        self.reload()

    def reload(self):
        worker = FuncWorker(fim_mod.list_baselines)
        worker.signals.finished.connect(self._on_baselines)
        self.pool.start(worker)

    def _on_baselines(self, result):
        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur: {result}')
            return
        rows = result or []
        self.table.setRowCount(len(rows))
        for i, b in enumerate(rows):
            self.table.setItem(i, 0, QTableWidgetItem(b.path))
            sha = (b.sha256 or '')[:16] + ('…' if b.sha256 and len(b.sha256) > 16 else '')
            self.table.setItem(i, 1, QTableWidgetItem(sha))
            self.table.setItem(i, 2, QTableWidgetItem(str(b.baseline_at or '')))
            self.table.setItem(i, 3, QTableWidgetItem(str(b.last_checked or '')))
            label, kind = _FIM_STATUS_KIND.get(b.last_status or '', (b.last_status or '—', 'neutral'))
            self.table.setCellWidget(i, 4, make_badge_cell(label, kind))
        self.status_label.setText(f'{len(rows)} fichier(s) surveillé(s)')

    def _on_add(self):
        path, _ = QFileDialog.getOpenFileName(self, 'Fichier à surveiller')
        if not path:
            return
        worker = FuncWorker(fim_mod.create_baseline, [path])
        worker.signals.finished.connect(self._on_baseline_created)
        self.pool.start(worker)

    def _on_quick_baseline(self):
        worker = FuncWorker(fim_mod.create_baseline, list(fim_mod.DEFAULT_WATCHLIST))
        worker.signals.finished.connect(self._on_baseline_created)
        self.pool.start(worker)

    def _on_baseline_created(self, result):
        if isinstance(result, Exception):
            QMessageBox.warning(self, 'FIM', str(result))
            return
        ok = sum(1 for v in (result or {}).values() if v.get('success'))
        fail = sum(1 for v in (result or {}).values() if not v.get('success'))
        self.status_label.setText(f'Baseline: {ok} OK, {fail} échec(s)')
        self.reload()

    def _on_check(self):
        self.status_label.setText('Vérification en cours…')
        worker = FuncWorker(fim_mod.check_integrity)
        worker.signals.finished.connect(self._on_check_done)
        self.pool.start(worker)

    def _on_check_done(self, result):
        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur: {result}')
            return
        modified = sum(1 for r in (result or []) if r.get('status') == fim_mod.STATUS_MODIFIED)
        missing = sum(1 for r in (result or []) if r.get('status') == fim_mod.STATUS_MISSING)
        self.status_label.setText(
            f'Contrôle terminé — {modified} modifié(s), {missing} manquant(s)'
        )
        self.reload()

    def _on_remove(self):
        row = self.table.currentRow()
        if row < 0:
            return
        item = self.table.item(row, 0)
        if not item:
            return
        path = item.text()
        worker = FuncWorker(fim_mod.remove_baseline, path)
        worker.signals.finished.connect(lambda _r: self.reload())
        self.pool.start(worker)


class HunterTab(QWidget):
    """Threat hunter: baseline ports/processes, scan, and findings list."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._busy = False
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(
            '<b>Chasse aux menaces</b> — ports en écoute et pics de processus vs baseline'
        ))

        info = QLabel(
            'Compare l\'état actuel aux ports/processus de référence. '
            'Le premier scan crée la baseline ; les suivants signalent les anomalies.'
        )
        info.setWordWrap(True)
        info.setStyleSheet('color: #94A3B8;')
        layout.addWidget(info)

        self.meta_label = QLabel('Baseline: —\nDernier scan: —')
        self.meta_label.setWordWrap(True)
        self.meta_label.setStyleSheet('color: #E2E8F0;')
        layout.addWidget(self.meta_label)

        btn_row = QHBoxLayout()
        self.scan_btn = QPushButton('Scanner maintenant')
        self.scan_btn.clicked.connect(self._on_scan)
        btn_row.addWidget(self.scan_btn)
        self.reset_btn = QPushButton('Réinitialiser la baseline')
        self.reset_btn.clicked.connect(self._on_reset_baseline)
        btn_row.addWidget(self.reset_btn)
        self.refresh_btn = QPushButton('Actualiser')
        self.refresh_btn.clicked.connect(self.reload)
        btn_row.addWidget(self.refresh_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        layout.addWidget(QLabel('Détections (incidents hunter)'))
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(
            ['Horodatage', 'Niveau', 'Titre', 'Message']
        )
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.Stretch)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.setSortingEnabled(True)
        layout.addWidget(self.table)

        self.status_label = QLabel('Prêt')
        self.status_label.setStyleSheet('color: #94A3B8;')
        layout.addWidget(self.status_label)

        self.pool = QThreadPool.globalInstance()
        self.reload()

    def reload(self) -> None:
        self._refresh_meta()
        self.status_label.setText('Chargement des détections…')
        worker = FuncWorker(get_database().get_incidents, limit=200, category='hunter')
        worker.signals.finished.connect(self._on_findings)
        self.pool.start(worker)

    def _refresh_meta(self) -> None:
        baseline = hunter_mod.get_baseline_info()
        last = hunter_mod.get_last_hunt()
        if baseline:
            try:
                created = datetime.fromtimestamp(float(baseline.get('created_at') or 0))
                created_s = created.strftime('%Y-%m-%d %H:%M:%S')
            except (TypeError, ValueError, OSError):
                created_s = '—'
            ports = len(baseline.get('ports') or [])
            procs = baseline.get('process_count', '—')
            base_line = f'Baseline: {created_s} — {ports} port(s), {procs} processus'
        else:
            base_line = 'Baseline: aucune (premier scan la créera)'

        if last:
            try:
                ts = datetime.fromtimestamp(float(last.get('ts') or 0)).strftime('%Y-%m-%d %H:%M:%S')
            except (TypeError, ValueError, OSError):
                ts = '—'
            parts = [f'Dernier scan: {ts}']
            if last.get('baseline_created'):
                parts.append('baseline créée')
            new_ports = last.get('new_ports') or []
            parts.append(f'{len(new_ports)} nouveau(x) port(s)')
            if last.get('process_spike'):
                parts.append('pic de processus')
            parts.append(f"{last.get('process_count', '—')} processus")
            scan_line = ' — '.join(parts)
        else:
            scan_line = 'Dernier scan: aucun dans cette session'
        self.meta_label.setText(f'{base_line}\n{scan_line}')

    def _on_findings(self, result) -> None:
        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur: {result}')
            return
        records = result or []
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(records))
        for row, rec in enumerate(records):
            try:
                dt_str = datetime.fromtimestamp(rec.timestamp).strftime('%Y-%m-%d %H:%M:%S')
            except (TypeError, ValueError, OSError):
                dt_str = '—'
            items = [
                QTableWidgetItem(dt_str),
                QTableWidgetItem(str(rec.level or '')),
                QTableWidgetItem(str(rec.title or '')),
                QTableWidgetItem(str(rec.message or '')),
            ]
            color = _HUNTER_LEVEL_COLORS.get((rec.level or '').lower())
            for col, item in enumerate(items):
                if color is not None:
                    item.setBackground(QBrush(color))
                    item.setForeground(QBrush(QColor(0, 0, 0)))
                self.table.setItem(row, col, item)
        self.table.setSortingEnabled(True)
        self.status_label.setText(f'{len(records)} détection(s)')

    def _on_scan(self) -> None:
        if self._busy:
            return
        self._busy = True
        self.scan_btn.setEnabled(False)
        self.status_label.setText('Scan en cours…')
        worker = FuncWorker(hunter_mod.hunt_once)
        worker.signals.finished.connect(self._on_scan_done)
        self.pool.start(worker)

    def _on_scan_done(self, result) -> None:
        self._busy = False
        self.scan_btn.setEnabled(True)
        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur: {result}')
            return
        summary = result or {}
        if summary.get('baseline_created'):
            msg = 'Baseline créée.'
        else:
            n = len(summary.get('new_ports') or [])
            spike = ' + pic de processus' if summary.get('process_spike') else ''
            msg = f'Scan terminé — {n} nouveau(x) port(s){spike}.'
        self.status_label.setText(msg)
        self.reload()

    def _on_reset_baseline(self) -> None:
        reply = QMessageBox.question(
            self, 'Réinitialiser la baseline',
            'Supprimer la baseline actuelle et en créer une nouvelle '
            'à partir de l\'état présent ?',
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return
        if self._busy:
            return
        self._busy = True
        self.reset_btn.setEnabled(False)
        self.status_label.setText('Réinitialisation…')
        worker = FuncWorker(hunter_mod.reset_baseline, recreate=True)
        worker.signals.finished.connect(self._on_reset_done)
        self.pool.start(worker)

    def _on_reset_done(self, result) -> None:
        self._busy = False
        self.reset_btn.setEnabled(True)
        if isinstance(result, Exception):
            QMessageBox.warning(self, 'Chasse', str(result))
            self.status_label.setText(f'Erreur: {result}')
            return
        self.status_label.setText('Baseline réinitialisée.')
        self.reload()


class SecurityView(QWidget):
    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        main_layout = QVBoxLayout(self)

        self.tabs = QTabWidget()
        main_layout.addWidget(self.tabs)

        # --- Ports tab -------------------------------------------------
        ports_tab = QWidget()
        ports_layout = QVBoxLayout(ports_tab)
        header = QLabel('<b>Audit des ports en écoute</b>')
        ports_layout.addWidget(header)

        btn_row = QHBoxLayout()
        self.refresh_btn = QPushButton('Refresh')
        self.refresh_btn.clicked.connect(lambda: self.load_ports(refresh=True))
        btn_row.addWidget(self.refresh_btn)
        btn_row.addStretch()
        ports_layout.addLayout(btn_row)

        # Zero-latency category filter panel
        filter_box = QGroupBox('Filtres')
        filter_layout = QHBoxLayout(filter_box)
        filter_layout.addWidget(QLabel('Catégorie:'))
        self.category_filter = QComboBox()
        for label, key in _FILTER_CHOICES:
            self.category_filter.addItem(label, key)
        self.category_filter.currentIndexChanged.connect(self._on_category_filter_changed)
        filter_layout.addWidget(self.category_filter)
        self.filter_count_label = QLabel('')
        self.filter_count_label.setStyleSheet('color: #94A3B8;')
        filter_layout.addWidget(self.filter_count_label)
        filter_layout.addStretch()
        ports_layout.addWidget(filter_box)

        # Model: Protocole, Adresse locale, Port, PID, Processus, Catégorie
        self.ports_model = QStandardItemModel(0, 6, self)
        self.ports_model.setHorizontalHeaderLabels(
            ['Protocole', 'Adresse locale', 'Port', 'PID', 'Processus', 'Catégorie']
        )
        self.ports_proxy = PortsFilterProxy(self)
        self.ports_proxy.setSourceModel(self.ports_model)
        self.ports_proxy.rowsInserted.connect(self._update_filter_count)
        self.ports_proxy.rowsRemoved.connect(self._update_filter_count)
        self.ports_proxy.layoutChanged.connect(self._update_filter_count)

        self.table = QTableView()
        self.table.setModel(self.ports_proxy)
        header_h = self.table.horizontalHeader()
        for col in range(self.ports_model.columnCount() - 1):
            header_h.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        header_h.setSectionResizeMode(self.ports_model.columnCount() - 1, QHeaderView.Stretch)
        self.table.setSortingEnabled(True)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QTableView.SelectRows)
        self.table.setEditTriggers(QTableView.NoEditTriggers)
        ports_layout.addWidget(self.table)

        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._on_context_menu)

        self.tabs.addTab(ports_tab, 'Ports en écoute')

        # --- Shares tab --------------------------------------------------
        self.shares_view = SharesView()
        self.tabs.addTab(self.shares_view, 'Partages locaux')

        # --- Firewall tab -------------------------------------------------
        self.firewall_view = FirewallView()
        self.tabs.addTab(self.firewall_view, 'Pare-feu')

        # --- Active defense + FIM ----------------------------------------
        self.active_defense_tab = ActiveDefenseTab()
        self.tabs.addTab(self.active_defense_tab, 'Défense Active')
        self.fim_tab = FileIntegrityTab()
        self.tabs.addTab(self.fim_tab, 'Intégrité des fichiers')
        self.hunter_tab = HunterTab()
        self.tabs.addTab(self.hunter_tab, 'Chasse aux menaces')

        self.pool = QThreadPool.globalInstance()
        self.load_ports()

    def _on_category_filter_changed(self, _index: int) -> None:
        key = self.category_filter.currentData()
        self.ports_proxy.set_filter_key(key)
        self._update_filter_count()

    def _update_filter_count(self, *_args) -> None:
        total = self.ports_model.rowCount()
        visible = self.ports_proxy.rowCount()
        self.filter_count_label.setText(f'{visible} / {total} affichés')

    def load_ports(self, refresh: bool = False):
        worker = FuncWorker(list_listening_ports)
        worker.signals.finished.connect(self.on_ports_loaded)
        self.pool.start(worker)

    def on_ports_loaded(self, result):
        if isinstance(result, Exception):
            header = self.findChild(QLabel)
            if header:
                header.setText(f"<b>Audit des ports en écoute</b> — Error: {result}")
            return
        ports = result
        self.ports_model.removeRows(0, self.ports_model.rowCount())
        for p in ports:
            category, _label = classify(p.process_name, p.local_port)
            category_item = QStandardItem(CATEGORY_LABELS.get(category, category))
            category_item.setData(category, Qt.UserRole)
            row = [
                QStandardItem(p.protocol),
                QStandardItem(str(p.local_address or '')),
                QStandardItem(str(p.local_port or '')),
                QStandardItem(str(p.pid or '')),
                QStandardItem(str(p.process_name or '')),
                category_item,
            ]
            self.ports_model.appendRow(row)
        self.table.resizeRowsToContents()
        self._update_filter_count()

    def _on_context_menu(self, point: QPoint):
        index = self.table.indexAt(point)
        if not index.isValid():
            return
        src_index = self.ports_proxy.mapToSource(index)
        row = src_index.row()
        address_item = self.ports_model.item(row, 1)
        pid_item = self.ports_model.item(row, 3)
        proc_item = self.ports_model.item(row, 4)
        if not pid_item:
            return
        try:
            pid = int(pid_item.text())
        except (TypeError, ValueError):
            QMessageBox.information(self, 'Information', 'PID invalide.')
            return
        proc_name = proc_item.text() if proc_item else ''

        menu = QMenu(self)

        def do_kill(mode: str = 'kill'):
            reply = QMessageBox.question(
                self,
                'Confirmation',
                f"Êtes-vous sûr de vouloir {'forcer l\'arrêt' if mode=='kill' else 'arrêter'} le processus {proc_name} (PID: {pid}) ?",
                QMessageBox.Yes | QMessageBox.No
            )
            if reply != QMessageBox.Yes:
                return
            try:
                p = psutil.Process(pid)
                if mode == 'terminate':
                    p.terminate()
                else:
                    p.kill()
                p.wait(timeout=3)
                QMessageBox.information(self, 'Succès', f'Processus {proc_name} (PID: {pid}) arrêté avec succès ({"KILL" if mode=="kill" else "TERM"}).')
                try:
                    w = self.window()
                    if w and hasattr(w, 'statusBar'):
                        w.statusBar().showMessage(f'Processus {proc_name} (PID: {pid}) arrêté.', 5000)
                except (AttributeError, RuntimeError):
                    logger.debug('Could not update status bar after killing process', exc_info=True)
                self.load_ports(refresh=True)
            except psutil.AccessDenied:
                QMessageBox.critical(self, 'Accès refusé', 'Action interdite : élevez les privilèges et relancez l\'application en tant qu\'Administrateur.')
            except psutil.NoSuchProcess:
                QMessageBox.information(self, 'Info', 'Le processus n\'existe plus.')
                self.load_ports(refresh=True)
            except (psutil.Error, OSError) as exc:
                QMessageBox.critical(self, 'Erreur', f'Impossible de tuer le processus: {exc}')

        term_action = QAction('Arrêter (TERM)', self)
        force_action = QAction('Forcer (KILL)', self)
        term_action.triggered.connect(lambda: do_kill('terminate'))
        force_action.triggered.connect(lambda: do_kill('kill'))
        menu.addAction(term_action)
        menu.addAction(force_action)

        # Address-based diagnostics/actions, reusing the shared context
        # menu helpers. "Adresse locale" is the bound/listening address for
        # this port (may be a wildcard like 0.0.0.0), not a remote peer,
        # but it's the only address available in this table.
        address = address_item.text().strip() if address_item else ''
        if address and address not in ('0.0.0.0', '::', '*'):
            menu.addSeparator()
            add_copy_action(menu, address, "Copier l'adresse", self)
            add_ping_action(menu, address, self.pool, self)
            add_traceroute_action(menu, address, self.pool, self)
            add_block_ip_action(menu, address, self.pool, self)

        menu.exec_(self.table.viewport().mapToGlobal(point))
