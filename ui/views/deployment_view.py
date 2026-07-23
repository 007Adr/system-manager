"""Déploiement SSH view ("Terminal SSH & Déploiement", Phase 2 of the God
Mode plan): connect to a device over SSH, test the connection, save
non-secret connection metadata + optionally the secret (password/key
passphrase) in the OS credential vault, and run a pasted list of CLI
commands sequentially over one session with streamed output.

Supports mono-hôte (formulaire) or multi-hôte fan-out against selected
saved accounts (sequential or bounded parallel via ``FuncWorker``).

Deliberately NOT vendor-aware: this is a generic "connect once, run N
commands in order, stream results" tool (see
``modules/network/ssh_client.py`` docstring), so the button is labeled
"Exécuter les commandes" rather than promising Cisco/OpenWrt-specific
provisioning.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Qt, Signal, Slot
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QFormLayout, QGroupBox, QLabel,
    QLineEdit, QSpinBox, QPushButton, QComboBox, QFileDialog, QMessageBox,
    QPlainTextEdit, QRadioButton, QButtonGroup, QSplitter, QListWidget,
    QListWidgetItem, QAbstractItemView,
)

from core.credential_vault import (
    set_credential, get_credential, delete_credential, list_known_account_ids,
    is_backend_available,
)
from core.exceptions import CredentialVaultError
from core.logging_config import get_logger
from core.paths import get_config_path
from modules.network.ssh_client import test_connection
from client.privileged import ssh_run_commands
from ui.services.daemon_status import degraded_message, privileged_actions_allowed
from ui.workers import FuncWorker

logger = get_logger(__name__)

_NAMESPACE = 'ssh'
_CONNECTIONS_FILE = get_config_path('ssh_connections.json')
_MAX_PARALLEL_HOSTS = 3


def _account_id(host: str, username: str, port: int) -> str:
    return f'{username}@{host}:{port}'


def _load_saved_connections() -> Dict[str, dict]:
    """Load the non-secret connection metadata index (host/port/username/
    key path per saved account id). Missing/corrupt file is treated as
    empty, never raises."""
    try:
        with open(_CONNECTIONS_FILE, 'r', encoding='utf-8') as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        logger.warning('Connection index at %s missing or corrupt; treating as empty.', _CONNECTIONS_FILE)
    return {}


def _save_connections(connections: Dict[str, dict]) -> None:
    """Best-effort persist; never raises — losing this UI-convenience
    index is not fatal."""
    try:
        with open(_CONNECTIONS_FILE, 'w', encoding='utf-8') as f:
            json.dump(connections, f, indent=2, sort_keys=True)
    except OSError:
        logger.warning('Failed to persist connection index at %s', _CONNECTIONS_FILE)


def _run_commands_on_host(
    account_id: str,
    host: str,
    port: int,
    username: str,
    password: Optional[str],
    commands: List[str],
    key_filename: Optional[str],
    stop_flag,
) -> Dict[str, Any]:
    """Execute ``commands`` on one host; return a report dict for the UI.

    Designed to run inside a ``FuncWorker`` (Qt-free body).
    """
    blocks: List[str] = []
    ran = 0
    failed = 0
    label = account_id or f'{username}@{host}:{port}'
    blocks.append(f'======== {label} ========\n')
    try:
        for command, output_text, exit_status in ssh_run_commands(
            host, port, username, password, commands,
            key_filename=key_filename,
            stop_flag=stop_flag,
        ):
            if exit_status is None:
                block = f'--- {command} ---\n{output_text}\n'
                if command != '<connexion>':
                    failed += 1
            else:
                ran += 1
                if exit_status != 0:
                    failed += 1
                block = f'--- {command} (code {exit_status}) ---\n{output_text}\n'
            blocks.append(block)
            if stop_flag():
                blocks.append('(arrêt demandé)\n')
                break
    except Exception as e:  # defensive: never crash the pool thread
        logger.exception('Unexpected error while running SSH commands on %s', label)
        failed += 1
        blocks.append(f'Erreur inattendue: {e}\n')
    blocks.append(f'-- résumé {label}: {ran} ok, {failed} échec(s) --\n\n')
    return {
        'account_id': label,
        'text': ''.join(blocks),
        'ran': ran,
        'failed': failed,
    }


class _RunCommandsSignals(QObject):
    """``progress`` fires once per completed command (formatted text
    block); ``finished`` fires once with a ``(ran, failed)`` summary
    tuple after every command (or the initial connection) has resolved.
    """
    progress = Signal(str)
    finished = Signal(object)


class RunCommandsWorker(QRunnable):
    """Runs :func:`ssh_client.run_commands` on a pool thread, streaming a
    formatted progress line per command back to the UI thread."""

    def __init__(self, host, port, username, password, commands, key_filename=None):
        super().__init__()
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.commands = commands
        self.key_filename = key_filename
        self.signals = _RunCommandsSignals()
        self._stop_requested = False

    def stop(self):
        self._stop_requested = True

    @Slot()
    def run(self):
        ran = 0
        failed = 0
        try:
            for command, output_text, exit_status in ssh_run_commands(
                self.host, self.port, self.username, self.password, self.commands,
                key_filename=self.key_filename,
                stop_flag=lambda: self._stop_requested,
            ):
                if exit_status is None:
                    # Either a connection-level message, or an aborted/errored command.
                    block = f'--- {command} ---\n{output_text}\n'
                    if command != '<connexion>':
                        failed += 1
                else:
                    ran += 1
                    if exit_status != 0:
                        failed += 1
                    block = f'--- {command} (code {exit_status}) ---\n{output_text}\n'
                try:
                    self.signals.progress.emit(block)
                except RuntimeError:
                    return
            result = (ran, failed, None)
        except Exception as e:  # defensive: never crash the pool thread
            logger.exception('Unexpected error while running SSH commands')
            result = (ran, failed, str(e))
        try:
            self.signals.finished.emit(result)
        except RuntimeError:
            logger.debug('Dropping RunCommandsWorker result: receiving widget already deleted')


class DeploymentView(QWidget):
    """Connection form + command runner for generic SSH deployment/admin
    tasks against network gear or servers."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.pool = QThreadPool.globalInstance()
        self._test_worker: Optional[FuncWorker] = None
        self._run_worker: Optional[RunCommandsWorker] = None
        self._batch_workers: List[FuncWorker] = []
        self._batch_queue: List[dict] = []
        self._batch_inflight = 0
        self._batch_max_parallel = 1
        self._batch_commands: List[str] = []
        self._batch_stop = False
        self._batch_total_ran = 0
        self._batch_total_failed = 0
        self._batch_hosts_done = 0
        self._batch_hosts_total = 0
        self._saved_connections: Dict[str, dict] = _load_saved_connections()

        layout = QVBoxLayout(self)

        header = QLabel('<b>Automatisation SSH (Batch)</b>')
        layout.addWidget(header)

        info = QLabel(
            "Exécutez une liste de commandes sur un ou plusieurs hôtes "
            "(comptes enregistrés, sélection multiple) — séquentiel ou parallèle borné."
        )
        info.setWordWrap(True)
        info.setStyleSheet('color: #94A3B8;')
        layout.addWidget(info)

        self._vault_available = is_backend_available()
        if not self._vault_available:
            warning = QLabel(
                "⚠ Stockage sécurisé des identifiants indisponible sur ce système (aucun backend "
                "keyring détecté). Les mots de passe/passphrases ne pourront pas être enregistrés ; "
                "vous pouvez toujours vous connecter pour la session en cours."
            )
            warning.setWordWrap(True)
            warning.setStyleSheet('color: #FBBF24; font-weight: bold;')
            layout.addWidget(warning)

        # --- Connection form -------------------------------------------------
        conn_box = QGroupBox('Connexion')
        conn_layout = QVBoxLayout(conn_box)

        saved_row = QHBoxLayout()
        saved_row.addWidget(QLabel('Connexions enregistrées:'))
        self.saved_combo = QComboBox()
        self.saved_combo.setMinimumWidth(220)
        self.saved_combo.currentIndexChanged.connect(self._on_saved_connection_selected)
        saved_row.addWidget(self.saved_combo)
        self.delete_saved_btn = QPushButton('Supprimer')
        self.delete_saved_btn.clicked.connect(self._on_delete_saved_clicked)
        saved_row.addWidget(self.delete_saved_btn)
        saved_row.addStretch()
        conn_layout.addLayout(saved_row)

        targets_label = QLabel(
            'Cibles multi-hôte (Ctrl+clic pour sélection multiple ; '
            'vide = formulaire ci-dessous) :'
        )
        targets_label.setWordWrap(True)
        targets_label.setStyleSheet('color: #94A3B8;')
        conn_layout.addWidget(targets_label)

        self.targets_list = QListWidget()
        self.targets_list.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.targets_list.setMinimumHeight(88)
        self.targets_list.setMaximumHeight(140)
        conn_layout.addWidget(self.targets_list)

        mode_row = QHBoxLayout()
        mode_row.addWidget(QLabel("Mode d'exécution:"))
        self.mode_sequential_radio = QRadioButton('Séquentiel')
        self.mode_parallel_radio = QRadioButton(f'Parallèle (max {_MAX_PARALLEL_HOSTS})')
        self.mode_sequential_radio.setChecked(True)
        self.mode_group = QButtonGroup(self)
        self.mode_group.addButton(self.mode_sequential_radio)
        self.mode_group.addButton(self.mode_parallel_radio)
        mode_row.addWidget(self.mode_sequential_radio)
        mode_row.addWidget(self.mode_parallel_radio)
        mode_row.addStretch()
        conn_layout.addLayout(mode_row)

        form = QFormLayout()
        self.host_input = QLineEdit()
        self.host_input.setPlaceholderText('192.168.1.1 ou switch.lan')
        form.addRow('Hôte:', self.host_input)

        self.port_input = QSpinBox()
        self.port_input.setMinimum(1)
        self.port_input.setMaximum(65535)
        self.port_input.setValue(22)
        form.addRow('Port:', self.port_input)

        self.username_input = QLineEdit()
        form.addRow("Nom d'utilisateur:", self.username_input)

        auth_row = QHBoxLayout()
        self.auth_password_radio = QRadioButton('Mot de passe')
        self.auth_key_radio = QRadioButton('Clé privée')
        self.auth_password_radio.setChecked(True)
        self.auth_group = QButtonGroup(self)
        self.auth_group.addButton(self.auth_password_radio)
        self.auth_group.addButton(self.auth_key_radio)
        self.auth_password_radio.toggled.connect(self._on_auth_method_changed)
        auth_row.addWidget(self.auth_password_radio)
        auth_row.addWidget(self.auth_key_radio)
        auth_row.addStretch()
        form.addRow('Authentification:', auth_row)

        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.Password)
        self.password_input.setPlaceholderText('Mot de passe (ou passphrase de la clé)')
        form.addRow('Mot de passe:', self.password_input)

        key_row = QHBoxLayout()
        self.key_path_input = QLineEdit()
        self.key_path_input.setPlaceholderText('Chemin vers la clé privée (id_rsa, id_ed25519, ...)')
        self.key_browse_btn = QPushButton('Parcourir...')
        self.key_browse_btn.clicked.connect(self._on_browse_key_clicked)
        key_row.addWidget(self.key_path_input)
        key_row.addWidget(self.key_browse_btn)
        form.addRow('Clé privée:', key_row)

        conn_layout.addLayout(form)

        btn_row = QHBoxLayout()
        self.test_btn = QPushButton('Tester la connexion')
        self.test_btn.clicked.connect(self._on_test_connection_clicked)
        btn_row.addWidget(self.test_btn)

        self.save_btn = QPushButton('Enregistrer les identifiants')
        self.save_btn.clicked.connect(self._on_save_credentials_clicked)
        self.save_btn.setEnabled(self._vault_available)
        btn_row.addWidget(self.save_btn)
        btn_row.addStretch()
        conn_layout.addLayout(btn_row)

        self.connection_status_label = QLabel('Non connecté.')
        self.connection_status_label.setWordWrap(True)
        conn_layout.addWidget(self.connection_status_label)

        layout.addWidget(conn_box)

        # --- Commands + output ------------------------------------------------
        splitter = QSplitter(Qt.Vertical)

        commands_box = QGroupBox('Commandes à exécuter (une par ligne)')
        commands_layout = QVBoxLayout(commands_box)
        self.commands_edit = QPlainTextEdit()
        self.commands_edit.setPlaceholderText(
            'show running-config\nshow version\n# Les lignes vides sont ignorées'
        )
        commands_layout.addWidget(self.commands_edit)

        run_row = QHBoxLayout()
        self.run_btn = QPushButton('Exécuter les commandes')
        self.run_btn.clicked.connect(self._on_run_commands_clicked)
        run_row.addWidget(self.run_btn)
        self.stop_btn = QPushButton('Arrêter')
        self.stop_btn.clicked.connect(self._on_stop_clicked)
        self.stop_btn.setEnabled(False)
        run_row.addWidget(self.stop_btn)
        run_row.addStretch()
        commands_layout.addLayout(run_row)
        splitter.addWidget(commands_box)

        output_box = QGroupBox('Sortie')
        output_layout = QVBoxLayout(output_box)
        self.output_log = QPlainTextEdit()
        self.output_log.setReadOnly(True)
        self.output_log.setPlaceholderText(
            "Aucune commande exécutée pour l'instant. Connectez-vous, saisissez des commandes "
            "puis cliquez sur « Exécuter les commandes »."
        )
        output_layout.addWidget(self.output_log)
        splitter.addWidget(output_box)

        layout.addWidget(splitter, 1)

        self._refresh_saved_combo()

    def apply_connection_context(
        self,
        host: str,
        username: str = '',
        port: int = 22,
    ) -> None:
        """Prefill the connection form (e.g. from Command Center)."""
        host = (host or '').strip()
        if not host:
            return
        self.saved_combo.setCurrentIndex(0)
        self.host_input.setText(host)
        if username:
            self.username_input.setText(str(username).strip())
        try:
            self.port_input.setValue(int(port or 22))
        except (TypeError, ValueError):
            self.port_input.setValue(22)
        user_bit = f'{username}@' if username else ''
        self.connection_status_label.setText(
            f'Contexte importé : {user_bit}{host}:{int(port or 22)}'
        )
        self.connection_status_label.setStyleSheet('color: #94A3B8;')

    # --- saved connections -----------------------------------------------------------

    def _known_account_ids(self) -> List[str]:
        return sorted(set(list_known_account_ids(_NAMESPACE)) | set(self._saved_connections.keys()))

    def _refresh_saved_combo(self):
        self.saved_combo.blockSignals(True)
        self.saved_combo.clear()
        self.saved_combo.addItem('— Nouvelle connexion —', None)
        known_ids = self._known_account_ids()
        for account_id in known_ids:
            self.saved_combo.addItem(account_id, account_id)
        self.saved_combo.blockSignals(False)

        selected = {
            item.data(Qt.UserRole)
            for item in self.targets_list.selectedItems()
            if item.data(Qt.UserRole)
        }
        self.targets_list.clear()
        for account_id in known_ids:
            item = QListWidgetItem(account_id)
            item.setData(Qt.UserRole, account_id)
            self.targets_list.addItem(item)
            if account_id in selected:
                item.setSelected(True)

    def _on_saved_connection_selected(self, _index: int):
        account_id = self.saved_combo.currentData()
        if not account_id:
            return
        meta = self._saved_connections.get(account_id)
        if not meta:
            # Known to the vault (secret exists) but no local metadata
            # (e.g. index survived a metadata-file loss); fall back to
            # parsing the account id itself.
            self.connection_status_label.setText(
                f"Métadonnées locales introuvables pour '{account_id}'; identifiants non chargés."
            )
            return

        self.host_input.setText(meta.get('host', ''))
        self.port_input.setValue(int(meta.get('port', 22) or 22))
        self.username_input.setText(meta.get('username', ''))
        auth_method = meta.get('auth_method', 'password')
        if auth_method == 'key':
            self.auth_key_radio.setChecked(True)
        else:
            self.auth_password_radio.setChecked(True)
        self.key_path_input.setText(meta.get('key_filename', ''))

        secret = get_credential(_NAMESPACE, account_id)
        if secret is not None:
            self.password_input.setText(secret)
            self.connection_status_label.setText(f"Identifiants chargés pour '{account_id}'.")
        else:
            self.password_input.clear()
            self.connection_status_label.setText(
                f"Connexion '{account_id}' chargée (mot de passe/passphrase non enregistré ou indisponible)."
            )

    def _on_delete_saved_clicked(self):
        account_id = self.saved_combo.currentData()
        if not account_id:
            QMessageBox.information(self, 'Information', 'Sélectionnez une connexion enregistrée à supprimer.')
            return
        reply = QMessageBox.question(
            self, 'Confirmation', f"Supprimer la connexion enregistrée '{account_id}' ?",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return
        delete_credential(_NAMESPACE, account_id)
        self._saved_connections.pop(account_id, None)
        _save_connections(self._saved_connections)
        self._refresh_saved_combo()
        self.connection_status_label.setText(f"Connexion '{account_id}' supprimée.")

    # --- auth method toggle -----------------------------------------------------------

    def _on_auth_method_changed(self, _checked: bool):
        use_key = self.auth_key_radio.isChecked()
        self.key_path_input.setEnabled(use_key)
        self.key_browse_btn.setEnabled(use_key)

    def _on_browse_key_clicked(self):
        path, _ = QFileDialog.getOpenFileName(self, 'Sélectionner la clé privée')
        if path:
            self.key_path_input.setText(path)

    # --- form helpers -----------------------------------------------------------------

    def _current_form_values(self):
        """Return ``(host, port, username, password, key_filename)``.
        The password field doubles as the private key's passphrase when
        key-based auth is selected (paramiko's ``password=`` argument is
        used for exactly this when ``key_filename`` is also set)."""
        host = self.host_input.text().strip()
        port = self.port_input.value()
        username = self.username_input.text().strip()
        password = self.password_input.text() or None
        key_filename = self.key_path_input.text().strip() if self.auth_key_radio.isChecked() else None
        return host, port, username, password, key_filename

    def _validate_form(self) -> bool:
        host, _port, username, password, key_filename = self._current_form_values()
        if not host:
            QMessageBox.warning(self, 'Erreur', 'Renseignez un hôte.')
            return False
        if not username:
            QMessageBox.warning(self, 'Erreur', "Renseignez un nom d'utilisateur.")
            return False
        if self.auth_key_radio.isChecked() and not key_filename:
            QMessageBox.warning(self, 'Erreur', 'Renseignez le chemin de la clé privée.')
            return False
        if self.auth_key_radio.isChecked() and not os.path.isfile(key_filename):
            QMessageBox.warning(self, 'Erreur', f"Le fichier de clé '{key_filename}' n'existe pas.")
            return False
        return True

    def _resolve_saved_target(self, account_id: str) -> Optional[dict]:
        """Build a runnable target dict from vault + saved metadata."""
        meta = self._saved_connections.get(account_id)
        if not meta:
            QMessageBox.warning(
                self, 'Erreur',
                f"Métadonnées locales introuvables pour '{account_id}'. "
                "Rechargez ou ré-enregistrez cette connexion.",
            )
            return None
        host = (meta.get('host') or '').strip()
        username = (meta.get('username') or '').strip()
        port = int(meta.get('port', 22) or 22)
        if not host or not username:
            QMessageBox.warning(self, 'Erreur', f"Connexion '{account_id}' incomplète (hôte/utilisateur).")
            return None
        auth_method = meta.get('auth_method', 'password')
        key_filename = (meta.get('key_filename') or '').strip() if auth_method == 'key' else None
        if key_filename and not os.path.isfile(key_filename):
            QMessageBox.warning(self, 'Erreur', f"Le fichier de clé '{key_filename}' n'existe pas ({account_id}).")
            return None
        password = get_credential(_NAMESPACE, account_id)
        return {
            'account_id': account_id,
            'host': host,
            'port': port,
            'username': username,
            'password': password,
            'key_filename': key_filename or None,
        }

    def _selected_batch_targets(self) -> List[dict]:
        targets: List[dict] = []
        for item in self.targets_list.selectedItems():
            account_id = item.data(Qt.UserRole)
            if not account_id:
                continue
            resolved = self._resolve_saved_target(account_id)
            if resolved is None:
                return []
            targets.append(resolved)
        return targets

    def _batch_busy(self) -> bool:
        return self._run_worker is not None or self._batch_inflight > 0 or bool(self._batch_queue)

    # --- test connection -----------------------------------------------------------

    def _on_test_connection_clicked(self):
        if self._test_worker is not None:
            return
        if not self._validate_form():
            return
        host, port, username, password, key_filename = self._current_form_values()

        self.test_btn.setEnabled(False)
        self.connection_status_label.setText('Test de connexion en cours...')
        worker = FuncWorker(test_connection, host, port, username, password, key_filename)
        worker.signals.finished.connect(self._on_test_connection_done)
        self._test_worker = worker
        self.pool.start(worker)

    @Slot(object)
    def _on_test_connection_done(self, result):
        self._test_worker = None
        self.test_btn.setEnabled(True)
        if isinstance(result, Exception):
            self.connection_status_label.setText(f'Erreur inattendue: {result}')
            self.connection_status_label.setStyleSheet('color: #F87171;')
            return
        success, message = result
        self.connection_status_label.setText(message)
        self.connection_status_label.setStyleSheet('color: #34D399;' if success else 'color: #F87171;')

    # --- save credentials -----------------------------------------------------------

    def _on_save_credentials_clicked(self):
        if not self._validate_form():
            return
        if not self._vault_available:
            QMessageBox.warning(
                self, 'Stockage sécurisé indisponible',
                "Aucun backend keyring disponible sur ce système ; impossible d'enregistrer "
                "les identifiants de manière sécurisée."
            )
            return

        host, port, username, password, key_filename = self._current_form_values()
        account_id = _account_id(host, username, port)

        secret = password or ''
        try:
            if secret:
                set_credential(_NAMESPACE, account_id, secret)
        except CredentialVaultError as e:
            QMessageBox.warning(self, 'Erreur', f"Impossible d'enregistrer le mot de passe/passphrase : {e}")
            return

        self._saved_connections[account_id] = {
            'host': host,
            'port': port,
            'username': username,
            'auth_method': 'key' if self.auth_key_radio.isChecked() else 'password',
            'key_filename': key_filename or '',
        }
        _save_connections(self._saved_connections)
        self._refresh_saved_combo()
        idx = self.saved_combo.findData(account_id)
        if idx >= 0:
            self.saved_combo.setCurrentIndex(idx)
        QMessageBox.information(self, 'Succès', f"Connexion '{account_id}' enregistrée.")

    # --- run commands -----------------------------------------------------------

    def _on_run_commands_clicked(self):
        if self._batch_busy():
            QMessageBox.information(self, 'En cours', 'Une exécution est déjà en cours.')
            return

        if not privileged_actions_allowed():
            QMessageBox.warning(self, 'Déploiement SSH', degraded_message())
            return

        raw_commands = self.commands_edit.toPlainText()
        commands = [line.strip() for line in raw_commands.splitlines() if line.strip()]
        if not commands:
            QMessageBox.warning(self, 'Erreur', 'Saisissez au moins une commande à exécuter.')
            return

        targets = self._selected_batch_targets()
        if self.targets_list.selectedItems() and not targets:
            # Selection existed but resolve failed (dialog already shown).
            return

        if targets:
            labels = [t['account_id'] for t in targets]
            mode = 'parallèle' if self.mode_parallel_radio.isChecked() else 'séquentiel'
            reply = QMessageBox.question(
                self, 'Confirmation',
                f"Exécuter {len(commands)} commande(s) sur {len(targets)} hôte(s) ({mode}) ?\n\n"
                + '\n'.join(f'• {lab}' for lab in labels)
                + "\n\nL'exécution de commandes à distance peut modifier la configuration "
                "des équipements cibles ; assurez-vous que ces commandes sont sûres.",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
            )
            if reply != QMessageBox.Yes:
                return
            self._start_multi_host_batch(targets, commands)
            return

        if not self._validate_form():
            return

        host, port, username, password, key_filename = self._current_form_values()

        reply = QMessageBox.question(
            self, 'Confirmation',
            f"Exécuter {len(commands)} commande(s) sur {username}@{host}:{port} ?\n\n"
            "L'exécution de commandes à distance peut modifier la configuration de l'équipement "
            "cible ; assurez-vous que ces commandes sont sûres avant de continuer.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return

        self.output_log.clear()
        self.run_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.connection_status_label.setText(f'Exécution de {len(commands)} commande(s) en cours...')

        worker = RunCommandsWorker(host, port, username, password, commands, key_filename=key_filename)
        worker.signals.progress.connect(self._on_run_progress)
        worker.signals.finished.connect(self._on_run_finished)
        self._run_worker = worker
        self.pool.start(worker)

    def _start_multi_host_batch(self, targets: List[dict], commands: List[str]) -> None:
        self.output_log.clear()
        self.run_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self._batch_stop = False
        self._batch_commands = commands
        self._batch_queue = list(targets)
        self._batch_inflight = 0
        self._batch_total_ran = 0
        self._batch_total_failed = 0
        self._batch_hosts_done = 0
        self._batch_hosts_total = len(targets)
        self._batch_workers = []
        self._batch_max_parallel = (
            _MAX_PARALLEL_HOSTS if self.mode_parallel_radio.isChecked() else 1
        )
        mode = 'parallèle' if self._batch_max_parallel > 1 else 'séquentiel'
        self.connection_status_label.setText(
            f'Batch multi-hôte ({mode}) : 0/{self._batch_hosts_total} hôte(s)...'
        )
        self.connection_status_label.setStyleSheet('')
        self._pump_batch_queue()

    def _pump_batch_queue(self) -> None:
        while (
            not self._batch_stop
            and self._batch_queue
            and self._batch_inflight < self._batch_max_parallel
        ):
            target = self._batch_queue.pop(0)
            worker = FuncWorker(
                _run_commands_on_host,
                target['account_id'],
                target['host'],
                target['port'],
                target['username'],
                target['password'],
                self._batch_commands,
                target['key_filename'],
                lambda: self._batch_stop,
            )
            worker.signals.finished.connect(self._on_batch_host_finished)
            self._batch_workers.append(worker)
            self._batch_inflight += 1
            self.pool.start(worker)

        if self._batch_stop and self._batch_queue:
            skipped = len(self._batch_queue)
            self._batch_queue.clear()
            self.output_log.appendPlainText(
                f'(arrêt : {skipped} hôte(s) non démarré(s))\n'
            )

        if self._batch_inflight == 0 and not self._batch_queue:
            self._finish_multi_host_batch()

    @Slot(object)
    def _on_batch_host_finished(self, result: object) -> None:
        self._batch_inflight = max(0, self._batch_inflight - 1)
        self._batch_hosts_done += 1

        if isinstance(result, Exception):
            self.output_log.appendPlainText(f'Erreur worker: {result}\n')
            self._batch_total_failed += 1
        elif isinstance(result, dict):
            self.output_log.appendPlainText(result.get('text') or '')
            self._batch_total_ran += int(result.get('ran') or 0)
            self._batch_total_failed += int(result.get('failed') or 0)
        else:
            self.output_log.appendPlainText(f'Résultat inattendu: {result!r}\n')
            self._batch_total_failed += 1

        self.connection_status_label.setText(
            f'Batch multi-hôte : {self._batch_hosts_done}/{self._batch_hosts_total} hôte(s)...'
        )
        self._pump_batch_queue()

    def _finish_multi_host_batch(self) -> None:
        self._batch_workers = []
        self._batch_commands = []
        self.run_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        summary = (
            f'Batch terminé : {self._batch_hosts_done} hôte(s), '
            f'{self._batch_total_ran} commande(s), {self._batch_total_failed} échec(s).'
        )
        self.connection_status_label.setText(summary)
        self.connection_status_label.setStyleSheet(
            'color: #34D399;' if self._batch_total_failed == 0 else 'color: #F87171;'
        )

    def _on_stop_clicked(self):
        if self._run_worker is not None:
            self._run_worker.stop()
            self.connection_status_label.setText(
                "Arrêt demandé ; la commande en cours se termine avant l'arrêt."
            )
        if self._batch_busy():
            self._batch_stop = True
            self.connection_status_label.setText(
                "Arrêt demandé ; les hôtes en cours se terminent, les suivants sont annulés."
            )

    @Slot(str)
    def _on_run_progress(self, block: str):
        self.output_log.appendPlainText(block)

    @Slot(object)
    def _on_run_finished(self, result):
        self._run_worker = None
        self.run_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        ran, failed, error = result
        if error:
            self.connection_status_label.setText(f'Erreur inattendue: {error}')
            self.connection_status_label.setStyleSheet('color: #F87171;')
            return
        summary = f'{ran} commande(s) exécutée(s), {failed} échec(s).'
        self.connection_status_label.setText(summary)
        self.connection_status_label.setStyleSheet('color: #34D399;' if failed == 0 else 'color: #F87171;')

    def shutdown(self) -> None:
        """Request any in-flight command run to stop; the worker checks
        the flag between commands so this is best-effort, not immediate."""
        self._batch_stop = True
        self._batch_queue.clear()
        if self._run_worker is not None:
            try:
                self._run_worker.stop()
            except Exception:
                pass
