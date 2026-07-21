"""Hypervisor view: active Proxmox VE API control — configure a
connection (host/user/API token), then browse cluster nodes and manage
VMs/LXC containers (start/stop/reboot) directly from the app.

Complementary to the Infrastructure view's passive LAN hypervisor scan
(``ui/views/infrastructure_view.py``): this view actively authenticates
against a real Proxmox VE cluster the user has explicitly configured,
via ``modules/system/proxmox.py``.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from PySide6.QtCore import Qt, QThreadPool
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QTableWidget,
    QTableWidgetItem, QHeaderView, QDialog, QFormLayout, QLineEdit,
    QCheckBox, QDialogButtonBox, QMessageBox,
)

from core.credential_vault import get_credential, is_backend_available, set_credential
from core.logging_config import get_logger
from core.paths import get_config_path
from modules.system.proxmox import list_nodes, list_vms, test_connection, vm_action
from ui.workers import FuncWorker

logger = get_logger(__name__)

_CONFIG_FILENAME = 'proxmox_connections.json'


def _account_id(host: str, user: str) -> str:
    return f'{host}:{user}'


def _load_config() -> Dict[str, Any]:
    """Load the non-secret connection config (host/user/token_name per
    account id, plus the last-used account id). A missing/corrupt file
    is treated as empty rather than raising, since this is only a UI
    convenience — the token itself always lives in the credential
    vault, never here."""
    path = get_config_path(_CONFIG_FILENAME)
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        logger.warning('Proxmox connection config at %s missing or corrupt; treating as empty.', path)
    return {}


def _save_config(config: Dict[str, Any]) -> None:
    """Best-effort persist; failing to remember the (non-secret) last
    connection is never fatal to the feature."""
    path = get_config_path(_CONFIG_FILENAME)
    try:
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(config, f, indent=2, sort_keys=True)
    except OSError:
        logger.warning('Failed to persist Proxmox connection config at %s', path)


class ProxmoxConfigDialog(QDialog):
    """Settings dialog: enter host/user/token_name/token_value, test the
    connection via a background worker, then save — the token goes to
    the OS credential vault, the rest (host/user/token_name) to a small
    local JSON config, since only the token itself is secret."""

    def __init__(self, parent: Optional[QWidget] = None, initial: Optional[Dict[str, Any]] = None):
        super().__init__(parent)
        self.setWindowTitle('Configurer la connexion Proxmox VE')
        self.setMinimumWidth(440)
        self._result_connection: Optional[Dict[str, Any]] = None
        self.pool = QThreadPool.globalInstance()

        layout = QVBoxLayout(self)

        if not is_backend_available():
            warning = QLabel(
                'Stockage sécurisé indisponible sur ce système — les identifiants ne '
                'seront pas mémorisés (la connexion reste utilisable pour cette session).'
            )
            warning.setWordWrap(True)
            warning.setStyleSheet('color: #FBBF24; font-weight: 600;')
            layout.addWidget(warning)

        form = QFormLayout()
        self.host_edit = QLineEdit()
        self.host_edit.setPlaceholderText('192.168.1.10:8006 ou pve.example.com')
        self.user_edit = QLineEdit()
        self.user_edit.setPlaceholderText('root@pam')
        self.token_name_edit = QLineEdit()
        self.token_name_edit.setPlaceholderText('mytoken')
        self.token_value_edit = QLineEdit()
        self.token_value_edit.setEchoMode(QLineEdit.Password)
        self.verify_ssl_cb = QCheckBox('Vérifier le certificat SSL (déconseillé avec un certificat auto-signé)')

        form.addRow('Hôte:', self.host_edit)
        form.addRow('Utilisateur:', self.user_edit)
        form.addRow('Nom du token:', self.token_name_edit)
        form.addRow('Valeur du token:', self.token_value_edit)
        form.addRow('', self.verify_ssl_cb)
        layout.addLayout(form)

        if initial:
            self.host_edit.setText(initial.get('host', ''))
            self.user_edit.setText(initial.get('user', ''))
            self.token_name_edit.setText(initial.get('token_name', ''))
            self.verify_ssl_cb.setChecked(bool(initial.get('verify_ssl', False)))

        self.status_label = QLabel('')
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        btn_row = QHBoxLayout()
        self.test_btn = QPushButton('Tester la connexion')
        self.test_btn.clicked.connect(self._on_test)
        btn_row.addWidget(self.test_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        buttons.button(QDialogButtonBox.Save).setText('Enregistrer')
        buttons.button(QDialogButtonBox.Cancel).setText('Annuler')
        buttons.accepted.connect(self._on_save)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _current_fields(self) -> Dict[str, Any]:
        return {
            'host': self.host_edit.text().strip(),
            'user': self.user_edit.text().strip(),
            'token_name': self.token_name_edit.text().strip(),
            'token_value': self.token_value_edit.text(),
            'verify_ssl': self.verify_ssl_cb.isChecked(),
        }

    def _on_test(self):
        fields = self._current_fields()
        if not all([fields['host'], fields['user'], fields['token_name'], fields['token_value']]):
            self.status_label.setText('Veuillez renseigner tous les champs avant de tester.')
            self.status_label.setStyleSheet('color: #FBBF24;')
            return
        self.test_btn.setEnabled(False)
        self.status_label.setText('Test de connexion en cours...')
        self.status_label.setStyleSheet('color: #94A3B8;')
        worker = FuncWorker(
            test_connection, fields['host'], fields['user'],
            fields['token_name'], fields['token_value'], fields['verify_ssl'],
        )
        worker.signals.finished.connect(self._on_test_done)
        self.pool.start(worker)

    def _on_test_done(self, result):
        self.test_btn.setEnabled(True)
        if isinstance(result, Exception) or result is not True:
            self.status_label.setText('Échec de la connexion. Vérifiez les identifiants et le réseau.')
            self.status_label.setStyleSheet('color: #F87171;')
            return
        self.status_label.setText('Connexion réussie !')
        self.status_label.setStyleSheet('color: #34D399;')

    def _on_save(self):
        fields = self._current_fields()
        if not all([fields['host'], fields['user'], fields['token_name'], fields['token_value']]):
            QMessageBox.warning(self, 'Champs manquants', 'Veuillez renseigner tous les champs.')
            return

        account_id = _account_id(fields['host'], fields['user'])
        if is_backend_available():
            try:
                set_credential('proxmox', account_id, fields['token_value'])
            except Exception as e:
                QMessageBox.warning(
                    self, 'Stockage sécurisé',
                    f"Impossible d'enregistrer le token de manière sécurisée : {e}\n"
                    "La connexion reste utilisable pour cette session uniquement.",
                )

        config = _load_config()
        config['last_account_id'] = account_id
        accounts = config.setdefault('accounts', {})
        accounts[account_id] = {
            'host': fields['host'],
            'user': fields['user'],
            'token_name': fields['token_name'],
            'verify_ssl': fields['verify_ssl'],
        }
        _save_config(config)

        self._result_connection = fields
        self.accept()

    def result_connection(self) -> Optional[Dict[str, Any]]:
        return self._result_connection


_STATUS_COLORS = {
    'running': QColor('#34D399'),
    'online': QColor('#34D399'),
    'stopped': QColor('#94A3B8'),
    'offline': QColor('#F87171'),
}


class HypervisorView(QWidget):
    """Proxmox VE supervision: configure once, then browse nodes and
    manage VMs/LXC containers (start/stop/reboot)."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.pool = QThreadPool.globalInstance()
        self.connection: Optional[Dict[str, Any]] = None
        self._current_node: Optional[str] = None
        self._loading = False

        root = QVBoxLayout(self)

        header_row = QHBoxLayout()
        header = QLabel('<b>Hyperviseur (Proxmox VE)</b>')
        header_row.addWidget(header)
        header_row.addStretch()
        self.configure_btn = QPushButton('Configurer')
        self.configure_btn.clicked.connect(self._on_configure)
        header_row.addWidget(self.configure_btn)
        root.addLayout(header_row)

        self.vault_warning = QLabel(
            'Stockage sécurisé indisponible sur ce système — les identifiants ne seront '
            'pas mémorisés.'
        )
        self.vault_warning.setWordWrap(True)
        self.vault_warning.setStyleSheet(
            'color: #FBBF24; background: rgba(251, 191, 36, 0.12); border-radius: 6px; padding: 6px 10px;'
        )
        self.vault_warning.setVisible(not is_backend_available())
        root.addWidget(self.vault_warning)

        self.status_label = QLabel('Non configuré — cliquez sur « Configurer » pour définir une connexion.')
        self.status_label.setWordWrap(True)
        root.addWidget(self.status_label)

        # --- Nodes table -----------------------------------------------
        nodes_row = QHBoxLayout()
        nodes_row.addWidget(QLabel('<b>Nœuds</b>'))
        nodes_row.addStretch()
        self.refresh_nodes_btn = QPushButton('Actualiser')
        self.refresh_nodes_btn.clicked.connect(self.refresh_nodes)
        self.refresh_nodes_btn.setEnabled(False)
        nodes_row.addWidget(self.refresh_nodes_btn)
        root.addLayout(nodes_row)

        self.nodes_table = QTableWidget(0, 5)
        self.nodes_table.setHorizontalHeaderLabels(['Nœud', 'Statut', 'CPU %', 'RAM %', 'Disque %'])
        nh = self.nodes_table.horizontalHeader()
        nh.setSectionResizeMode(0, QHeaderView.Stretch)
        for col in range(1, 5):
            nh.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        self.nodes_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.nodes_table.setSelectionMode(QTableWidget.SingleSelection)
        self.nodes_table.setAlternatingRowColors(True)
        self.nodes_table.setMaximumHeight(160)
        self.nodes_table.itemSelectionChanged.connect(self._on_node_selected)
        root.addWidget(self.nodes_table)

        # --- VMs / containers table --------------------------------------
        vms_row = QHBoxLayout()
        self.vms_header_label = QLabel('<b>VMs / Conteneurs</b>')
        vms_row.addWidget(self.vms_header_label)
        vms_row.addStretch()
        self.refresh_vms_btn = QPushButton('Actualiser')
        self.refresh_vms_btn.clicked.connect(self.refresh_vms)
        self.refresh_vms_btn.setEnabled(False)
        vms_row.addWidget(self.refresh_vms_btn)
        root.addLayout(vms_row)

        self.vms_table = QTableWidget(0, 7)
        self.vms_table.setHorizontalHeaderLabels(
            ['VMID', 'Nom', 'Type', 'Statut', 'CPU %', 'RAM %', 'Actions']
        )
        vh = self.vms_table.horizontalHeader()
        vh.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        vh.setSectionResizeMode(1, QHeaderView.Stretch)
        for col in (2, 3, 4, 5):
            vh.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        vh.setSectionResizeMode(6, QHeaderView.ResizeToContents)
        self.vms_table.setAlternatingRowColors(True)
        root.addWidget(self.vms_table, stretch=1)

        self._try_auto_connect()

    @staticmethod
    def _style_status_item(item: QTableWidgetItem, status: str) -> None:
        color = _STATUS_COLORS.get((status or '').lower())
        if color is not None:
            item.setForeground(color)

    # --- configuration -------------------------------------------------

    def _try_auto_connect(self) -> None:
        """On first show, silently try to reuse a previously saved
        connection (non-secret fields from the local JSON config + the
        token from the credential vault). Shows the plain 'not
        configured' empty state if nothing is saved or the vault has no
        matching token — never crashes on a missing/corrupt config."""
        config = _load_config()
        account_id = config.get('last_account_id')
        accounts = config.get('accounts', {})
        if not account_id or account_id not in accounts:
            return
        saved = accounts[account_id]
        token_value = get_credential('proxmox', account_id)
        if not token_value:
            self.status_label.setText(
                "Connexion précédemment configurée, mais le token n'est plus disponible dans "
                "le stockage sécurisé — merci de reconfigurer."
            )
            return
        self.connection = {
            'host': saved.get('host', ''),
            'user': saved.get('user', ''),
            'token_name': saved.get('token_name', ''),
            'token_value': token_value,
            'verify_ssl': bool(saved.get('verify_ssl', False)),
        }
        self.refresh_nodes_btn.setEnabled(True)
        self.refresh_vms_btn.setEnabled(True)
        self.refresh_nodes()

    def _on_configure(self) -> None:
        initial = self.connection
        if initial is None:
            config = _load_config()
            account_id = config.get('last_account_id')
            accounts = config.get('accounts', {})
            if account_id and account_id in accounts:
                initial = accounts[account_id]
        dialog = ProxmoxConfigDialog(self, initial=initial)
        if dialog.exec() == QDialog.Accepted:
            fields = dialog.result_connection()
            if fields:
                self.connection = fields
                self.refresh_nodes_btn.setEnabled(True)
                self.refresh_vms_btn.setEnabled(True)
                self.vault_warning.setVisible(not is_backend_available())
                self.refresh_nodes()

    # --- nodes -----------------------------------------------------------

    def refresh_nodes(self) -> None:
        if self.connection is None or self._loading:
            return
        self._loading = True
        self.status_label.setText('Connexion et récupération des nœuds en cours...')
        c = self.connection
        worker = FuncWorker(list_nodes, c['host'], c['user'], c['token_name'], c['token_value'], c['verify_ssl'])
        worker.signals.finished.connect(self._on_nodes_loaded)
        self.pool.start(worker)

    def _on_nodes_loaded(self, result) -> None:
        self._loading = False
        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur: {result}')
            self.nodes_table.setRowCount(0)
            self.vms_table.setRowCount(0)
            return

        nodes: List[Dict[str, Any]] = result or []
        if nodes and 'error' in nodes[0]:
            self.status_label.setText(f"Échec de la connexion : {nodes[0]['error']}")
            self.nodes_table.setRowCount(0)
            self.vms_table.setRowCount(0)
            return

        self.nodes_table.setRowCount(len(nodes))
        for row, node in enumerate(nodes):
            self.nodes_table.setItem(row, 0, QTableWidgetItem(node.get('node', '')))
            status_item = QTableWidgetItem(node.get('status', 'unknown'))
            self._style_status_item(status_item, node.get('status', ''))
            self.nodes_table.setItem(row, 1, status_item)
            cpu = node.get('cpu_percent')
            self.nodes_table.setItem(row, 2, QTableWidgetItem(f'{cpu:.1f}' if cpu is not None else '—'))
            mem = node.get('mem_percent')
            self.nodes_table.setItem(row, 3, QTableWidgetItem(f'{mem:.1f}' if mem is not None else '—'))
            disk = node.get('disk_percent')
            self.nodes_table.setItem(row, 4, QTableWidgetItem(f'{disk:.1f}' if disk is not None else '—'))

        if not nodes:
            self.status_label.setText('Connecté, mais aucun nœud retourné par le cluster.')
        else:
            self.status_label.setText(f'{len(nodes)} nœud(s) — sélectionnez-en un pour voir ses VMs/conteneurs.')
            self.nodes_table.selectRow(0)

    def _on_node_selected(self) -> None:
        rows = self.nodes_table.selectionModel().selectedRows()
        if not rows:
            self._current_node = None
            return
        item = self.nodes_table.item(rows[0].row(), 0)
        self._current_node = item.text() if item else None
        self.vms_header_label.setText(f"<b>VMs / Conteneurs — {self._current_node}</b>")
        self.refresh_vms()

    # --- VMs / containers -------------------------------------------------

    def refresh_vms(self) -> None:
        if self.connection is None or not self._current_node:
            return
        c = self.connection
        worker = FuncWorker(
            list_vms, c['host'], c['user'], c['token_name'], c['token_value'],
            self._current_node, c['verify_ssl'],
        )
        worker.signals.finished.connect(self._on_vms_loaded)
        self.pool.start(worker)

    def _on_vms_loaded(self, result) -> None:
        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur lors de la récupération des VMs: {result}')
            self.vms_table.setRowCount(0)
            return

        vms: List[Dict[str, Any]] = result or []
        if vms and 'error' in vms[0]:
            self.status_label.setText(f"Échec de la récupération des VMs : {vms[0]['error']}")
            self.vms_table.setRowCount(0)
            return

        self.vms_table.setRowCount(len(vms))
        for row, vm in enumerate(vms):
            self.vms_table.setItem(row, 0, QTableWidgetItem(str(vm.get('vmid', ''))))
            self.vms_table.setItem(row, 1, QTableWidgetItem(vm.get('name', '')))
            self.vms_table.setItem(row, 2, QTableWidgetItem('LXC' if vm.get('vm_type') == 'lxc' else 'VM (QEMU)'))
            status = vm.get('status', 'unknown')
            status_item = QTableWidgetItem(status)
            self._style_status_item(status_item, status)
            self.vms_table.setItem(row, 3, status_item)
            cpu = vm.get('cpu_percent')
            self.vms_table.setItem(row, 4, QTableWidgetItem(f'{cpu:.1f}' if cpu is not None else '—'))
            mem = vm.get('mem_percent')
            self.vms_table.setItem(row, 5, QTableWidgetItem(f'{mem:.1f}' if mem is not None else '—'))
            self.vms_table.setCellWidget(row, 6, self._make_action_cell(vm))

    def _make_action_cell(self, vm: Dict[str, Any]) -> QWidget:
        container = QWidget()
        layout = QHBoxLayout(container)
        layout.setContentsMargins(2, 2, 2, 2)
        layout.setSpacing(4)

        status = vm.get('status', 'unknown')
        vmid = vm.get('vmid')
        vm_type = vm.get('vm_type')
        name = vm.get('name') or str(vmid)

        start_btn = QPushButton('Démarrer')
        stop_btn = QPushButton('Arrêter')
        reboot_btn = QPushButton('Redémarrer')
        start_btn.setEnabled(status != 'running')
        stop_btn.setEnabled(status == 'running')
        reboot_btn.setEnabled(status == 'running')

        start_btn.clicked.connect(lambda: self._on_vm_action(vmid, vm_type, 'start', name, confirm=False))
        stop_btn.clicked.connect(lambda: self._on_vm_action(vmid, vm_type, 'stop', name, confirm=True))
        reboot_btn.clicked.connect(lambda: self._on_vm_action(vmid, vm_type, 'reboot', name, confirm=True))

        for btn in (start_btn, stop_btn, reboot_btn):
            layout.addWidget(btn)
        return container

    def _on_vm_action(self, vmid: int, vm_type: str, action: str, name: str, confirm: bool) -> None:
        if self.connection is None or not self._current_node:
            return

        if confirm:
            action_label = {'stop': 'arrêter', 'reboot': 'redémarrer'}.get(action, action)
            reply = QMessageBox.question(
                self, 'Confirmation',
                f"Voulez-vous vraiment {action_label} « {name} » ({vm_type}, VMID {vmid}) ?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
            )
            if reply != QMessageBox.Yes:
                return

        c = self.connection
        self.status_label.setText(f"Action « {action} » en cours sur {name} (VMID {vmid})...")
        worker = FuncWorker(
            vm_action, c['host'], c['user'], c['token_name'], c['token_value'],
            self._current_node, vmid, vm_type, action, c['verify_ssl'],
        )
        worker.signals.finished.connect(lambda result: self._on_vm_action_done(result, name))
        self.pool.start(worker)

    def _on_vm_action_done(self, result: Any, name: str) -> None:
        if isinstance(result, Exception):
            QMessageBox.warning(self, 'Erreur', f'Erreur inattendue: {result}')
            self.status_label.setText(f'Erreur lors de l\'action sur {name}.')
            self.refresh_vms()
            return
        if result.get('success'):
            self.status_label.setText(result.get('message', 'Action effectuée avec succès.'))
        else:
            QMessageBox.warning(self, 'Action échouée', result.get('error', 'Erreur inconnue.'))
            self.status_label.setText(f"Échec de l'action sur {name}.")
        self.refresh_vms()

    def shutdown(self) -> None:
        # Only single-shot QRunnables are used here (no persistent
        # timers), so the global QThreadPool.waitForDone() in
        # MainWindow._shutdown_all handles draining any in-flight worker.
        pass
