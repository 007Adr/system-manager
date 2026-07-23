"""Hypervisor view: agnostic multi-hypervisor manager.

Auto-detects the hypervisors usable from this machine (Hyper-V,
VirtualBox, VMware Workstation, KVM/libvirt — via the daemon's
``system.hv.*`` RPCs) and shows one tab per available provider, plus a
Proxmox VE tab (remote provider, kept with its config dialog +
credential-vault flow).

Complementary to the Infrastructure view's passive LAN hypervisor scan
(``ui/views/infrastructure_view.py``): this view actively inventories
and controls (start/stop/reboot) VMs on providers explicitly detected
or configured.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from PySide6.QtCore import Qt, QThreadPool
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QTableWidget,
    QTableWidgetItem, QHeaderView, QDialog, QFormLayout, QLineEdit,
    QCheckBox, QDialogButtonBox, QMessageBox, QTabWidget,
)

from core.credential_vault import get_credential, is_backend_available, set_credential
from core.logging_config import get_logger
from core.paths import get_config_path
from modules.system.proxmox import test_connection
from client.privileged import hv_detect, hv_list_targets, hv_list_vms, hv_vm_action
from ui.services.daemon_status import degraded_message, privileged_actions_allowed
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
    'paused': QColor('#FBBF24'),
    'stopped': QColor('#94A3B8'),
    'offline': QColor('#F87171'),
}

_STATUS_LABELS_FR = {
    'running': 'En cours',
    'stopped': 'Arrêtée',
    'paused': 'En pause',
    'online': 'En ligne',
    'offline': 'Hors ligne',
    'unknown': 'Inconnu',
}

_VM_TYPE_LABELS = {
    'qemu': 'VM (QEMU)',
    'lxc': 'LXC',
    'hyperv': 'Hyper-V',
    'vbox': 'VirtualBox',
    'vmware': 'VMware',
    'kvm': 'KVM',
}


def _fmt_metric(value: Any) -> str:
    """Metric cell text: '—' when the provider doesn't supply it."""
    if value is None:
        return '—'
    try:
        return f'{float(value):.1f}'
    except (TypeError, ValueError):
        return '—'


def _style_status_item(item: QTableWidgetItem, status: str) -> None:
    color = _STATUS_COLORS.get((status or '').lower())
    if color is not None:
        item.setForeground(color)


class ProviderTab(QWidget):
    """Generic per-provider tab: targets table + VMs table + lifecycle
    buttons, fed by the generic ``system.hv.*`` RPCs. Local providers
    (Hyper-V/VirtualBox/VMware/libvirt) have a single 'local' target;
    the Proxmox subclass adds config + multi-node support."""

    def __init__(self, provider: Dict[str, Any], parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.pool = QThreadPool.globalInstance()
        self.provider_id = str(provider.get('provider_id') or '')
        self.display_name = str(provider.get('display_name') or self.provider_id)
        self._current_target: Optional[str] = None
        self._loading = False

        root = QVBoxLayout(self)

        self._build_header(root, provider)

        self.status_label = QLabel('')
        self.status_label.setWordWrap(True)
        root.addWidget(self.status_label)

        # --- Targets table -----------------------------------------------
        targets_row = QHBoxLayout()
        targets_row.addWidget(QLabel('<b>Cibles / Nœuds</b>'))
        targets_row.addStretch()
        self.refresh_targets_btn = QPushButton('Actualiser')
        self.refresh_targets_btn.clicked.connect(self.refresh_targets)
        targets_row.addWidget(self.refresh_targets_btn)
        root.addLayout(targets_row)

        self.targets_table = QTableWidget(0, 5)
        self.targets_table.setHorizontalHeaderLabels(['Cible', 'Statut', 'CPU %', 'RAM %', 'Disque %'])
        th = self.targets_table.horizontalHeader()
        th.setSectionResizeMode(0, QHeaderView.Stretch)
        for col in range(1, 5):
            th.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        self.targets_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.targets_table.setSelectionMode(QTableWidget.SingleSelection)
        self.targets_table.setAlternatingRowColors(True)
        self.targets_table.setMaximumHeight(140)
        self.targets_table.itemSelectionChanged.connect(self._on_target_selected)
        root.addWidget(self.targets_table)

        # --- VMs table -----------------------------------------------------
        vms_row = QHBoxLayout()
        self.vms_header_label = QLabel('<b>VMs / Conteneurs</b>')
        vms_row.addWidget(self.vms_header_label)
        vms_row.addStretch()
        self.refresh_vms_btn = QPushButton('Actualiser')
        self.refresh_vms_btn.clicked.connect(self.refresh_vms)
        vms_row.addWidget(self.refresh_vms_btn)
        root.addLayout(vms_row)

        self.vms_table = QTableWidget(0, 7)
        self.vms_table.setHorizontalHeaderLabels(
            ['ID', 'Nom', 'Type', 'Statut', 'CPU %', 'RAM %', 'Actions']
        )
        vh = self.vms_table.horizontalHeader()
        vh.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        vh.setSectionResizeMode(1, QHeaderView.Stretch)
        for col in (2, 3, 4, 5, 6):
            vh.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        self.vms_table.setAlternatingRowColors(True)
        root.addWidget(self.vms_table, stretch=1)

        self._post_init(provider)

    # --- hooks the Proxmox subclass overrides ---------------------------

    def _build_header(self, root: QVBoxLayout, provider: Dict[str, Any]) -> None:
        detail = str(provider.get('detail') or '')
        version = provider.get('version')
        parts = [f'<b>{self.display_name}</b>']
        if version:
            parts.append(f'version {version}')
        header = QLabel(' — '.join(parts))
        root.addWidget(header)
        if detail:
            detail_label = QLabel(detail)
            detail_label.setWordWrap(True)
            detail_label.setStyleSheet('color: #94A3B8;')
            root.addWidget(detail_label)

    def connection(self) -> Optional[Dict[str, Any]]:
        """Remote credentials for the RPC ``connection`` param; local
        providers need none."""
        return None

    def can_query(self) -> bool:
        return True

    def _post_init(self, provider: Dict[str, Any]) -> None:
        self.refresh_targets()

    # --- targets -----------------------------------------------------------

    def refresh_targets(self) -> None:
        if self._loading or not self.can_query():
            return
        self._loading = True
        self.status_label.setText('Récupération des cibles en cours...')
        worker = FuncWorker(hv_list_targets, self.provider_id, self.connection())
        worker.signals.finished.connect(self._on_targets_loaded)
        self.pool.start(worker)

    def _on_targets_loaded(self, result) -> None:
        self._loading = False
        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur : {result}')
            self.targets_table.setRowCount(0)
            self.vms_table.setRowCount(0)
            return

        targets: List[Dict[str, Any]] = result or []
        if targets and 'error' in targets[0]:
            self.status_label.setText(f"Échec de la récupération des cibles : {targets[0]['error']}")
            self.targets_table.setRowCount(0)
            self.vms_table.setRowCount(0)
            return

        self.targets_table.setRowCount(len(targets))
        for row, target in enumerate(targets):
            name_item = QTableWidgetItem(str(target.get('name') or target.get('id') or ''))
            name_item.setData(Qt.UserRole, str(target.get('id') or ''))
            self.targets_table.setItem(row, 0, name_item)
            status = str(target.get('status') or 'unknown')
            status_item = QTableWidgetItem(_STATUS_LABELS_FR.get(status, status))
            _style_status_item(status_item, status)
            self.targets_table.setItem(row, 1, status_item)
            self.targets_table.setItem(row, 2, QTableWidgetItem(_fmt_metric(target.get('cpu_percent'))))
            self.targets_table.setItem(row, 3, QTableWidgetItem(_fmt_metric(target.get('mem_percent'))))
            self.targets_table.setItem(row, 4, QTableWidgetItem(_fmt_metric(target.get('disk_percent'))))

        if not targets:
            self.status_label.setText('Aucune cible retournée par cet hyperviseur.')
            self.vms_table.setRowCount(0)
        else:
            self.status_label.setText(
                f'{len(targets)} cible(s) — sélectionnez-en une pour voir ses VMs.'
            )
            self.targets_table.selectRow(0)

    def _on_target_selected(self) -> None:
        rows = self.targets_table.selectionModel().selectedRows()
        if not rows:
            self._current_target = None
            return
        item = self.targets_table.item(rows[0].row(), 0)
        self._current_target = item.data(Qt.UserRole) if item else None
        label = item.text() if item else ''
        self.vms_header_label.setText(f'<b>VMs / Conteneurs — {label}</b>')
        self.refresh_vms()

    # --- VMs -----------------------------------------------------------------

    def refresh_vms(self) -> None:
        if not self._current_target or not self.can_query():
            return
        worker = FuncWorker(hv_list_vms, self.provider_id, self._current_target, self.connection())
        worker.signals.finished.connect(self._on_vms_loaded)
        self.pool.start(worker)

    def _on_vms_loaded(self, result) -> None:
        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur lors de la récupération des VMs : {result}')
            self.vms_table.setRowCount(0)
            return

        vms: List[Dict[str, Any]] = result or []
        if vms and 'error' in vms[0]:
            self.status_label.setText(f"Échec de la récupération des VMs : {vms[0]['error']}")
            self.vms_table.setRowCount(0)
            return

        self.vms_table.setRowCount(len(vms))
        for row, vm in enumerate(vms):
            self.vms_table.setItem(row, 0, QTableWidgetItem(str(vm.get('id') or '')))
            self.vms_table.setItem(row, 1, QTableWidgetItem(str(vm.get('name') or '')))
            vm_type = str(vm.get('vm_type') or '')
            self.vms_table.setItem(row, 2, QTableWidgetItem(_VM_TYPE_LABELS.get(vm_type, vm_type)))
            status = str(vm.get('status') or 'unknown')
            status_item = QTableWidgetItem(_STATUS_LABELS_FR.get(status, status))
            _style_status_item(status_item, status)
            self.vms_table.setItem(row, 3, status_item)
            self.vms_table.setItem(row, 4, QTableWidgetItem(_fmt_metric(vm.get('cpu_percent'))))
            self.vms_table.setItem(row, 5, QTableWidgetItem(_fmt_metric(vm.get('mem_percent'))))
            self.vms_table.setCellWidget(row, 6, self._make_action_cell(vm))

        if not vms:
            self.status_label.setText('Aucune VM trouvée sur cette cible.')

    def _make_action_cell(self, vm: Dict[str, Any]) -> QWidget:
        container = QWidget()
        layout = QHBoxLayout(container)
        layout.setContentsMargins(2, 2, 2, 2)
        layout.setSpacing(4)

        status = str(vm.get('status') or 'unknown')
        vm_id = str(vm.get('id') or '')
        vm_type = str(vm.get('vm_type') or '')
        name = str(vm.get('name') or vm_id)

        start_btn = QPushButton('Démarrer')
        stop_btn = QPushButton('Arrêter')
        reboot_btn = QPushButton('Redémarrer')
        start_btn.setEnabled(status != 'running')
        stop_btn.setEnabled(status == 'running')
        reboot_btn.setEnabled(status == 'running')

        start_btn.clicked.connect(lambda: self._on_vm_action(vm_id, vm_type, 'start', name, confirm=False))
        stop_btn.clicked.connect(lambda: self._on_vm_action(vm_id, vm_type, 'stop', name, confirm=True))
        reboot_btn.clicked.connect(lambda: self._on_vm_action(vm_id, vm_type, 'reboot', name, confirm=True))

        for btn in (start_btn, stop_btn, reboot_btn):
            layout.addWidget(btn)
        return container

    def _on_vm_action(self, vm_id: str, vm_type: str, action: str, name: str, confirm: bool) -> None:
        if not self._current_target or not self.can_query():
            return

        if confirm:
            action_label = {'stop': 'arrêter', 'reboot': 'redémarrer'}.get(action, action)
            reply = QMessageBox.question(
                self, 'Confirmation',
                f"Voulez-vous vraiment {action_label} « {name} » ({self.display_name}) ?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
            )
            if reply != QMessageBox.Yes:
                return

        if not privileged_actions_allowed():
            QMessageBox.warning(self, 'Hyperviseur', degraded_message())
            return

        self.status_label.setText(f"Action « {action} » en cours sur {name}...")
        worker = FuncWorker(
            hv_vm_action, self.provider_id, self._current_target, vm_id, action,
            vm_type, self.connection(),
        )
        worker.signals.finished.connect(lambda result: self._on_vm_action_done(result, name))
        self.pool.start(worker)

    def _on_vm_action_done(self, result: Any, name: str) -> None:
        if isinstance(result, Exception):
            QMessageBox.warning(self, 'Erreur', f'Erreur inattendue : {result}')
            self.status_label.setText(f"Erreur lors de l'action sur {name}.")
            self.refresh_vms()
            return
        if isinstance(result, dict) and result.get('success'):
            self.status_label.setText(result.get('message', 'Action effectuée avec succès.'))
        else:
            error = result.get('error', 'Erreur inconnue.') if isinstance(result, dict) else 'Erreur inconnue.'
            QMessageBox.warning(self, 'Action échouée', error)
            self.status_label.setText(f"Échec de l'action sur {name}.")
        self.refresh_vms()


class ProxmoxTab(ProviderTab):
    """Proxmox VE tab: same tables as the generic tab, plus the existing
    connection dialog + credential-vault flow. The connection (host,
    user, token) is passed to every ``system.hv.*`` call and never
    stored daemon-side."""

    def __init__(self, provider: Dict[str, Any], parent: Optional[QWidget] = None):
        self._connection: Optional[Dict[str, Any]] = None
        super().__init__(provider, parent)

    def _build_header(self, root: QVBoxLayout, provider: Dict[str, Any]) -> None:
        header_row = QHBoxLayout()
        header_row.addWidget(QLabel(f'<b>{self.display_name}</b>'))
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

    def connection(self) -> Optional[Dict[str, Any]]:
        return self._connection

    def can_query(self) -> bool:
        return self._connection is not None

    def _post_init(self, provider: Dict[str, Any]) -> None:
        self.status_label.setText(
            'Non configuré — cliquez sur « Configurer » pour définir une connexion Proxmox VE.'
        )
        self._try_auto_connect()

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
        self._connection = {
            'host': saved.get('host', ''),
            'user': saved.get('user', ''),
            'token_name': saved.get('token_name', ''),
            'token_value': token_value,
            'verify_ssl': bool(saved.get('verify_ssl', False)),
        }
        self.refresh_targets()

    def _on_configure(self) -> None:
        initial = self._connection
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
                self._connection = fields
                self.vault_warning.setVisible(not is_backend_available())
                self.refresh_targets()


class HypervisorView(QWidget):
    """Multi-hypervisor supervision: auto-detects the providers usable
    from this machine and shows one tab per provider (Proxmox VE always
    present as a configurable remote provider)."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.pool = QThreadPool.globalInstance()
        self._detecting = False

        root = QVBoxLayout(self)

        header_row = QHBoxLayout()
        header_row.addWidget(QLabel('<b>Hyperviseurs</b>'))
        header_row.addStretch()
        self.redetect_btn = QPushButton('Redétecter')
        self.redetect_btn.clicked.connect(self._start_detection)
        header_row.addWidget(self.redetect_btn)
        root.addLayout(header_row)

        self.banner_label = QLabel('Détection des hyperviseurs en cours...')
        self.banner_label.setWordWrap(True)
        root.addWidget(self.banner_label)

        self.tabs = QTabWidget()
        root.addWidget(self.tabs, stretch=1)

        self._start_detection()

    def _start_detection(self) -> None:
        if self._detecting:
            return
        self._detecting = True
        self.redetect_btn.setEnabled(False)
        self.banner_label.setText('Détection des hyperviseurs en cours...')
        worker = FuncWorker(hv_detect)
        worker.signals.finished.connect(self._on_detected)
        self.pool.start(worker)

    def _on_detected(self, result) -> None:
        self._detecting = False
        self.redetect_btn.setEnabled(True)
        if isinstance(result, Exception):
            self.banner_label.setText(
                f'Échec de la détection des hyperviseurs : {result}'
            )
            return

        providers: List[Dict[str, Any]] = result or []
        self.tabs.clear()

        available_names: List[str] = []
        for provider in providers:
            provider_id = str(provider.get('provider_id') or '')
            display_name = str(provider.get('display_name') or provider_id)
            available = bool(provider.get('available'))
            requires_config = bool(provider.get('requires_config'))
            if provider_id == 'proxmox':
                # Remote provider: always shown, config dialog + vault flow.
                self.tabs.addTab(ProxmoxTab(provider), display_name)
                continue
            if not available and not requires_config:
                continue
            available_names.append(display_name)
            self.tabs.addTab(ProviderTab(provider), display_name)

        if available_names:
            self.banner_label.setText(
                'Hyperviseurs détectés sur cette machine : '
                + ', '.join(available_names)
                + ' — Proxmox VE disponible via configuration.'
            )
        else:
            self.banner_label.setText(
                'Aucun hyperviseur détecté sur cette machine — configurez Proxmox VE '
                'dans son onglet, ou installez Hyper-V, VirtualBox, VMware Workstation '
                'ou KVM/libvirt puis cliquez sur « Redétecter ».'
            )

    def shutdown(self) -> None:
        # Only single-shot QRunnables are used here (no persistent
        # timers), so the global QThreadPool.waitForDone() in
        # MainWindow._shutdown_all handles draining any in-flight worker.
        pass
