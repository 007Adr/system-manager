"""Infrastructure view: critical local services + LAN hypervisor scan + cleanup."""
from typing import Optional

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QTableWidget,
    QTableWidgetItem, QHeaderView, QTabWidget, QProgressBar, QTextEdit,
    QMessageBox, QGroupBox,
)
from PySide6.QtCore import QThreadPool

from core.logging_config import get_logger
from modules.system.hypervisor import detect_local_services, scan_lan_for_hypervisors
from client.privileged import cleaner_clean_temp_files, cleaner_run_full_cleanup
from ui.services.daemon_status import degraded_message, privileged_actions_allowed
from ui.workers import FuncWorker

logger = get_logger(__name__)


_CATEGORY_LABELS = {
    'web': 'Serveur Web',
    'database': 'Base de données',
    'remote_access': 'Accès distant',
    'container': 'Conteneurs',
    'hypervisor': 'Hyperviseur',
}


class ServicesTab(QWidget):
    """Critical local services (web/db/remote-access/hypervisor/containers)."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        header = QLabel('<b>Services locaux critiques</b>')
        layout.addWidget(header)

        btn_row = QHBoxLayout()
        self.refresh_btn = QPushButton('Analyser')
        self.refresh_btn.clicked.connect(self.load)
        btn_row.addWidget(self.refresh_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(['Catégorie', 'Service', 'Processus', 'PID', 'Port'])
        header_h = self.table.horizontalHeader()
        header_h.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        header_h.setSectionResizeMode(1, QHeaderView.Stretch)
        header_h.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        header_h.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        header_h.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        self.table.setSortingEnabled(True)
        self.table.setAlternatingRowColors(True)
        layout.addWidget(self.table)

        self.status_label = QLabel('Prêt')
        layout.addWidget(self.status_label)

        self.pool = QThreadPool.globalInstance()
        self.load()

    def load(self):
        self.status_label.setText('Analyse en cours...')
        worker = FuncWorker(detect_local_services)
        worker.signals.finished.connect(self._on_loaded)
        self.pool.start(worker)

    def _on_loaded(self, result):
        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur: {result}')
            return
        services = result or []
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(services))
        for row, svc in enumerate(services):
            self.table.setItem(row, 0, QTableWidgetItem(_CATEGORY_LABELS.get(svc.category, svc.category)))
            self.table.setItem(row, 1, QTableWidgetItem(svc.name))
            self.table.setItem(row, 2, QTableWidgetItem(svc.process_name))
            self.table.setItem(row, 3, QTableWidgetItem(str(svc.pid) if svc.pid is not None else ''))
            self.table.setItem(row, 4, QTableWidgetItem(str(svc.port) if svc.port is not None else ''))
        self.table.setSortingEnabled(True)
        self.status_label.setText(f'{len(services)} service(s) critique(s) détecté(s)')


class LanScanTab(QWidget):
    """LAN scan for hypervisor / virtual-machine host fingerprints."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        header = QLabel('<b>Scan LAN — Hyperviseurs & nœuds virtuels</b>')
        layout.addWidget(header)

        info = QLabel(
            "Analyse la table ARP locale et confronte les adresses MAC aux préfixes OUI connus "
            "(VMware, VirtualBox, Xen, QEMU/KVM, Hyper-V), puis teste les ports de management "
            "usuels (Proxmox 8006, ESXi 902, etc.)."
        )
        info.setWordWrap(True)
        layout.addWidget(info)

        btn_row = QHBoxLayout()
        self.scan_btn = QPushButton('Lancer le scan')
        self.scan_btn.clicked.connect(self.start_scan)
        btn_row.addWidget(self.scan_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        self.progress_bar.setMaximum(0)
        layout.addWidget(self.progress_bar)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(['IP', 'MAC', 'Fournisseur (OUI)', 'Indice Hyperviseur', 'Ports de management'])
        header_h = self.table.horizontalHeader()
        header_h.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        header_h.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        header_h.setSectionResizeMode(2, QHeaderView.Stretch)
        header_h.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        header_h.setSectionResizeMode(4, QHeaderView.Stretch)
        self.table.setSortingEnabled(True)
        self.table.setAlternatingRowColors(True)
        layout.addWidget(self.table)

        self.status_label = QLabel('Prêt')
        layout.addWidget(self.status_label)

        self.pool = QThreadPool.globalInstance()
        self._scanning = False

    def start_scan(self):
        if self._scanning:
            return
        self._scanning = True
        self.scan_btn.setEnabled(False)
        self.progress_bar.setVisible(True)
        self.status_label.setText('Scan en cours (table ARP + sondage ports)...')

        worker = FuncWorker(scan_lan_for_hypervisors)
        worker.signals.finished.connect(self._on_scan_done)
        self.pool.start(worker)

    def _on_scan_done(self, result):
        self._scanning = False
        self.scan_btn.setEnabled(True)
        self.progress_bar.setVisible(False)

        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur: {result}')
            return

        hosts = result or []
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(hosts))
        for row, host in enumerate(hosts):
            self.table.setItem(row, 0, QTableWidgetItem(host.ip))
            self.table.setItem(row, 1, QTableWidgetItem(host.mac or ''))
            self.table.setItem(row, 2, QTableWidgetItem(host.vendor_hint or '—'))
            hint_item = QTableWidgetItem('Oui' if host.is_hypervisor_hint else 'Non')
            self.table.setItem(row, 3, hint_item)
            ports_str = ', '.join(str(p) for p in host.open_mgmt_ports) if host.open_mgmt_ports else ''
            self.table.setItem(row, 4, QTableWidgetItem(ports_str))
        self.table.setSortingEnabled(True)

        flagged = sum(1 for h in hosts if h.is_hypervisor_hint)
        self.status_label.setText(f'{len(hosts)} hôte(s) analysé(s), {flagged} indice(s) d\'hyperviseur/VM')


class CleanupTab(QWidget):
    """One-click system cleanup: DNS cache, standby RAM, temp files."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)

        box = QGroupBox('Nettoyage système')
        box_layout = QVBoxLayout(box)
        info = QLabel(
            'Vide le cache DNS, tente de libérer la RAM standby (non supporté '
            'nativement sur Windows), et nettoie les fichiers temporaires anciens. '
            'Utilisez d\'abord l\'aperçu (dry-run) avant toute suppression réelle.'
        )
        info.setWordWrap(True)
        box_layout.addWidget(info)

        btn_row = QHBoxLayout()
        self.preview_btn = QPushButton('Aperçu (dry-run)')
        self.preview_btn.clicked.connect(self._on_preview)
        btn_row.addWidget(self.preview_btn)
        self.run_btn = QPushButton('Exécuter le nettoyage')
        self.run_btn.clicked.connect(self._on_run)
        btn_row.addWidget(self.run_btn)
        btn_row.addStretch()
        box_layout.addLayout(btn_row)

        self.output = QTextEdit()
        self.output.setReadOnly(True)
        self.output.setMinimumHeight(180)
        box_layout.addWidget(self.output)

        self.status_label = QLabel('Prêt')
        box_layout.addWidget(self.status_label)
        layout.addWidget(box)
        layout.addStretch()

        self.pool = QThreadPool.globalInstance()

    def _on_preview(self):
        self.status_label.setText('Aperçu en cours…')
        self.preview_btn.setEnabled(False)
        worker = FuncWorker(cleaner_clean_temp_files, True)
        worker.signals.finished.connect(self._on_preview_done)
        self.pool.start(worker)

    def _on_preview_done(self, result):
        self.preview_btn.setEnabled(True)
        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur: {result}')
            return
        lines = [result.get('message', '')]
        for item in (result.get('files') or [])[:50]:
            size = item.get('size', 0)
            lines.append(f"  - {item.get('path')} ({size} o)")
        if len(result.get('files') or []) > 50:
            lines.append(f"  … et {len(result['files']) - 50} autre(s)")
        self.output.setPlainText('\n'.join(lines))
        self.status_label.setText(result.get('message', 'Aperçu terminé'))

    def _on_run(self):
        reply = QMessageBox.question(
            self,
            'Confirmation',
            'Exécuter le nettoyage complet (DNS + temp) ?\n'
            'Les fichiers temporaires anciens seront supprimés.',
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return
        if not privileged_actions_allowed():
            QMessageBox.warning(self, 'Nettoyage', degraded_message())
            return
        self.status_label.setText('Nettoyage en cours…')
        self.run_btn.setEnabled(False)
        worker = FuncWorker(cleaner_run_full_cleanup, False)
        worker.signals.finished.connect(self._on_run_done)
        self.pool.start(worker)

    def _on_run_done(self, result):
        self.run_btn.setEnabled(True)
        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur: {result}')
            QMessageBox.warning(self, 'Nettoyage', str(result))
            return
        steps = result.get('steps') or {}
        lines = [result.get('message', '')]
        for key, step in steps.items():
            if isinstance(step, dict):
                lines.append(f"[{key}] {step.get('message', '')}")
        self.output.setPlainText('\n'.join(lines))
        self.status_label.setText(result.get('message', 'Terminé'))
        if not result.get('success'):
            QMessageBox.information(self, 'Nettoyage', result.get('message', 'Terminé avec des erreurs.'))


class InfrastructureView(QWidget):
    """Infrastructure view: local critical services + LAN scan + cleanup."""

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)

        self.tabs = QTabWidget()
        self.services_tab = ServicesTab()
        self.lan_scan_tab = LanScanTab()
        self.cleanup_tab = CleanupTab()
        self.tabs.addTab(self.services_tab, 'Services locaux')
        self.tabs.addTab(self.lan_scan_tab, 'Scan LAN')
        self.tabs.addTab(self.cleanup_tab, 'Nettoyage système')
        layout.addWidget(self.tabs)

    def shutdown(self):
        # Tabs only fire single-shot QRunnables (no persistent timers),
        # so there is nothing to explicitly cancel here; the global
        # QThreadPool.waitForDone() in MainWindow._shutdown_all handles
        # draining any in-flight worker.
        pass
