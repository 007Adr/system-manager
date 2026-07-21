"""Déploiement SSH view ("Terminal SSH & Déploiement", Phase 2 of the God
Mode plan): connect to a device over SSH, test the connection, save
non-secret connection metadata + optionally the secret (password/key
passphrase) in the OS credential vault, and run a pasted list of CLI
commands sequentially over one session with streamed output.

Deliberately NOT vendor-aware: this is a generic "connect once, run N
commands in order, stream results" tool (see
``modules/network/ssh_client.py`` docstring), so the button is labeled
"Exécuter les commandes" rather than promising Cisco/OpenWrt-specific
provisioning.
"""
from __future__ import annotations

import json
import os
from typing import Dict, Optional

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Qt, Signal, Slot
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QFormLayout, QGroupBox, QLabel,
    QLineEdit, QSpinBox, QPushButton, QComboBox, QFileDialog, QMessageBox,
    QPlainTextEdit, QRadioButton, QButtonGroup, QSplitter,
)

from core.credential_vault import (
    set_credential, get_credential, delete_credential, list_known_account_ids,
    is_backend_available,
)
from core.exceptions import CredentialVaultError
from core.logging_config import get_logger
from core.paths import get_config_path
from modules.network.ssh_client import test_connection, run_commands
from ui.workers import FuncWorker

logger = get_logger(__name__)

_NAMESPACE = 'ssh'
_CONNECTIONS_FILE = get_config_path('ssh_connections.json')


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
            for command, output_text, exit_status in run_commands(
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
        self._saved_connections: Dict[str, dict] = _load_saved_connections()

        layout = QVBoxLayout(self)

        header = QLabel('<b>Déploiement SSH</b>')
        layout.addWidget(header)

        info = QLabel(
            "Connexion générique à un équipement réseau ou serveur par SSH pour tester "
            "l'accès et exécuter une liste de commandes dans l'ordre, sur une même session. "
            "Outil volontairement générique (pas d'automatisation Cisco/OpenWrt spécifique) : "
            "les commandes saisies sont exécutées telles quelles."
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

    # --- saved connections -----------------------------------------------------------

    def _refresh_saved_combo(self):
        self.saved_combo.blockSignals(True)
        self.saved_combo.clear()
        self.saved_combo.addItem('— Nouvelle connexion —', None)
        known_ids = set(list_known_account_ids(_NAMESPACE)) | set(self._saved_connections.keys())
        for account_id in sorted(known_ids):
            self.saved_combo.addItem(account_id, account_id)
        self.saved_combo.blockSignals(False)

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
        if self._run_worker is not None:
            QMessageBox.information(self, 'En cours', 'Une exécution est déjà en cours.')
            return
        if not self._validate_form():
            return

        raw_commands = self.commands_edit.toPlainText()
        commands = [line.strip() for line in raw_commands.splitlines() if line.strip()]
        if not commands:
            QMessageBox.warning(self, 'Erreur', 'Saisissez au moins une commande à exécuter.')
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

    def _on_stop_clicked(self):
        if self._run_worker is not None:
            self._run_worker.stop()
            self.connection_status_label.setText("Arrêt demandé ; la commande en cours se termine avant l'arrêt.")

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
        if self._run_worker is not None:
            try:
                self._run_worker.stop()
            except Exception:
                pass
