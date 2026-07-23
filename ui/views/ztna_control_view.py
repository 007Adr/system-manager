"""ZTNA / VPN control tab — détection unifiée et hot-swap de domaine.

Affiche WireGuard / Tailscale / Twingate / OpenVPN (RO), permet de
connecter, déconnecter et basculer le domaine actif. Les mutations
passent par ``client.privileged`` (daemon) et tournent dans FuncWorker
pour ne jamais figer l'UI — surtout la bascule Twingate Windows (~MSI).
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from PySide6.QtCore import Qt, QThreadPool
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QComboBox,
    QGroupBox, QMessageBox, QTableWidget, QTableWidgetItem, QHeaderView,
    QProgressBar, QAbstractItemView,
)

from client.privileged import (
    vpn_connect, vpn_detect, vpn_disconnect, vpn_set_active_domain,
)
from core.logging_config import get_logger
from ui.services.daemon_status import degraded_message, privileged_actions_allowed
from ui.workers import FuncWorker

logger = get_logger(__name__)

_COLS = ('Client', 'Installé', 'Service', 'Connecté', 'Domaine actif', 'Capacités', 'Détail')


class ZtnaControlView(QWidget):
    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)

        header = QLabel('<b>Contrôle ZTNA / VPN</b>')
        layout.addWidget(header)

        info = QLabel(
            "Détecte WireGuard, Tailscale, Twingate et OpenVPN (lecture seule). "
            "Basculez le domaine/profil actif, connectez ou déconnectez sans quitter "
            "l'application. La bascule Twingate sous Windows peut prendre plusieurs minutes."
        )
        info.setWordWrap(True)
        info.setStyleSheet('color: #94A3B8;')
        layout.addWidget(info)

        self.degraded_label = QLabel('')
        self.degraded_label.setWordWrap(True)
        self.degraded_label.setStyleSheet('color: #FBBF24; font-weight: 600;')
        self.degraded_label.hide()
        layout.addWidget(self.degraded_label)

        # --- Table ---------------------------------------------------------
        box = QGroupBox('Clients détectés')
        box_layout = QVBoxLayout(box)

        toolbar = QHBoxLayout()
        self.refresh_btn = QPushButton('Actualiser')
        self.refresh_btn.clicked.connect(self.refresh)
        toolbar.addWidget(self.refresh_btn)
        toolbar.addStretch()
        box_layout.addLayout(toolbar)

        self.table = QTableWidget(0, len(_COLS))
        self.table.setHorizontalHeaderLabels(list(_COLS))
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        box_layout.addWidget(self.table)
        layout.addWidget(box)

        # --- Actions -------------------------------------------------------
        actions = QGroupBox('Actions')
        actions_layout = QVBoxLayout(actions)

        domain_row = QHBoxLayout()
        domain_row.addWidget(QLabel('Domaine / Profil / Réseau:'))
        self.domain_combo = QComboBox()
        self.domain_combo.setEditable(True)
        self.domain_combo.setMinimumWidth(240)
        self.domain_combo.setPlaceholderText('ex. amad  ou  wg0  ou  tailnet')
        domain_row.addWidget(self.domain_combo)
        actions_layout.addLayout(domain_row)

        btn_row = QHBoxLayout()
        self.activate_btn = QPushButton('Activer le domaine')
        self.activate_btn.clicked.connect(self._on_activate)
        self.connect_btn = QPushButton('Connecter')
        self.connect_btn.clicked.connect(self._on_connect)
        self.disconnect_btn = QPushButton('Déconnecter')
        self.disconnect_btn.clicked.connect(self._on_disconnect)
        btn_row.addWidget(self.activate_btn)
        btn_row.addWidget(self.connect_btn)
        btn_row.addWidget(self.disconnect_btn)
        btn_row.addStretch()
        actions_layout.addLayout(btn_row)
        layout.addWidget(actions)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.hide()
        layout.addWidget(self.progress)

        self.status_label = QLabel('Prêt.')
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)
        layout.addStretch()

        self.pool = QThreadPool.globalInstance()
        self._vpns: List[Dict[str, Any]] = []
        self._busy = False
        self.refresh()

    # --- helpers -----------------------------------------------------------

    def _selected_vpn(self) -> Optional[Dict[str, Any]]:
        rows = self.table.selectionModel().selectedRows() if self.table.selectionModel() else []
        if not rows:
            return None
        idx = rows[0].row()
        if 0 <= idx < len(self._vpns):
            return self._vpns[idx]
        return None

    def _set_busy(self, busy: bool, message: str = '') -> None:
        self._busy = busy
        self.progress.setVisible(busy)
        self.refresh_btn.setEnabled(not busy)
        self.activate_btn.setEnabled(not busy)
        self.connect_btn.setEnabled(not busy)
        self.disconnect_btn.setEnabled(not busy)
        if message:
            self.status_label.setText(message)
        self._sync_action_guards()

    def _sync_action_guards(self) -> None:
        allowed = privileged_actions_allowed()
        if not allowed:
            self.degraded_label.setText(degraded_message())
            self.degraded_label.show()
        else:
            self.degraded_label.hide()
        vpn = self._selected_vpn()
        caps = (vpn or {}).get('capabilities') or {}
        can_mutate = allowed and not self._busy and bool(vpn and vpn.get('installed'))
        # Never grey out Twingate switch solely because of platform — capabilities.switch_domain
        # is forced true for installed Twingate on Windows by ztna_control.
        self.activate_btn.setEnabled(can_mutate and bool(caps.get('switch_domain')))
        self.connect_btn.setEnabled(can_mutate and bool(caps.get('connect')))
        self.disconnect_btn.setEnabled(can_mutate and bool(caps.get('disconnect')))

    def _yn(self, value: bool) -> str:
        return 'Oui' if value else 'Non'

    def _caps_summary(self, caps: Dict[str, Any]) -> str:
        parts = []
        if caps.get('switch_domain'):
            parts.append('domaine')
        if caps.get('connect'):
            parts.append('connect')
        if caps.get('disconnect'):
            parts.append('disconnect')
        if not parts:
            parts.append('lecture seule')
        return ', '.join(parts)

    # --- refresh -----------------------------------------------------------

    def refresh(self) -> None:
        if self._busy:
            return
        self._set_busy(True, 'Détection des clients ZTNA/VPN en cours…')
        worker = FuncWorker(vpn_detect)
        worker.signals.finished.connect(self._on_detected)
        self.pool.start(worker)

    def _on_detected(self, result) -> None:
        self._set_busy(False)
        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur de détection: {result}')
            self.status_label.setStyleSheet('color: #F87171;')
            return
        self._vpns = list(result or [])
        self.table.setRowCount(0)
        for vpn in self._vpns:
            row = self.table.rowCount()
            self.table.insertRow(row)
            caps = vpn.get('capabilities') or {}
            values = [
                str(vpn.get('label') or vpn.get('id') or ''),
                self._yn(bool(vpn.get('installed'))),
                self._yn(bool(vpn.get('service_running'))),
                self._yn(bool(vpn.get('connected'))),
                str(vpn.get('active_domain') or '—'),
                self._caps_summary(caps),
                str(vpn.get('detail') or ''),
            ]
            for col, text in enumerate(values):
                item = QTableWidgetItem(text)
                if col == 0:
                    item.setData(Qt.UserRole, vpn.get('id'))
                if not vpn.get('installed'):
                    item.setForeground(Qt.gray)
                self.table.setItem(row, col, item)
        installed = [v for v in self._vpns if v.get('installed')]
        if installed:
            self.status_label.setText(f'{len(installed)} client(s) VPN/ZTNA installé(s).')
            self.status_label.setStyleSheet('')
            # Select first installed
            for i, v in enumerate(self._vpns):
                if v.get('installed'):
                    self.table.selectRow(i)
                    break
        else:
            self.status_label.setText('Aucun client WireGuard/Tailscale/Twingate/OpenVPN détecté.')
        self._sync_action_guards()

    def _on_selection_changed(self) -> None:
        vpn = self._selected_vpn()
        self.domain_combo.clear()
        if not vpn:
            self._sync_action_guards()
            return
        domains = list(vpn.get('domains') or [])
        if domains:
            self.domain_combo.addItems(domains)
        active = vpn.get('active_domain')
        if active and active not in domains:
            self.domain_combo.insertItem(0, str(active))
            self.domain_combo.setCurrentIndex(0)
        self._sync_action_guards()

    # --- mutations ---------------------------------------------------------

    def _require_privileged(self, title: str) -> bool:
        if privileged_actions_allowed():
            return True
        QMessageBox.warning(self, title, degraded_message())
        return False

    def _on_activate(self) -> None:
        if not self._require_privileged('Activer le domaine'):
            return
        vpn = self._selected_vpn()
        if not vpn or not vpn.get('installed'):
            QMessageBox.information(self, 'Information', 'Sélectionnez un client VPN installé.')
            return
        caps = vpn.get('capabilities') or {}
        if not caps.get('switch_domain'):
            QMessageBox.information(
                self, 'Information',
                f"{vpn.get('label')} ne permet pas de basculer le domaine depuis System Manager.",
            )
            return
        domain = self.domain_combo.currentText().strip()
        if not domain:
            QMessageBox.information(self, 'Information', 'Indiquez un domaine/profil/réseau à activer.')
            return
        client = str(vpn.get('id') or '')
        reply = QMessageBox.question(
            self, 'Confirmation',
            f"Activer « {domain} » sur {vpn.get('label')} ?\n"
            "Cette opération peut nécessiter des droits administrateur.\n"
            + (
                "Sous Windows, Twingate peut relancer l'installeur MSI (plusieurs minutes)."
                if client == 'twingate' else ''
            ),
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return

        msg = (
            'Bascule du réseau Twingate en cours…'
            if client == 'twingate'
            else f"Activation de « {domain} » en cours…"
        )
        self._set_busy(True, msg)
        worker = FuncWorker(vpn_set_active_domain, client, domain)
        worker.signals.finished.connect(self._on_mutation_done)
        self.pool.start(worker)

    def _on_connect(self) -> None:
        if not self._require_privileged('Connecter'):
            return
        vpn = self._selected_vpn()
        if not vpn or not vpn.get('installed'):
            QMessageBox.information(self, 'Information', 'Sélectionnez un client VPN installé.')
            return
        client = str(vpn.get('id') or '')
        domain = self.domain_combo.currentText().strip() or None
        self._set_busy(True, f"Connexion {vpn.get('label')}…")
        worker = FuncWorker(vpn_connect, client, domain)
        worker.signals.finished.connect(self._on_mutation_done)
        self.pool.start(worker)

    def _on_disconnect(self) -> None:
        if not self._require_privileged('Déconnecter'):
            return
        vpn = self._selected_vpn()
        if not vpn or not vpn.get('installed'):
            QMessageBox.information(self, 'Information', 'Sélectionnez un client VPN installé.')
            return
        client = str(vpn.get('id') or '')
        reply = QMessageBox.question(
            self, 'Confirmation',
            f"Déconnecter {vpn.get('label')} ?",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return
        self._set_busy(True, f"Déconnexion {vpn.get('label')}…")
        worker = FuncWorker(vpn_disconnect, client)
        worker.signals.finished.connect(self._on_mutation_done)
        self.pool.start(worker)

    def _on_mutation_done(self, result) -> None:
        self._set_busy(False)
        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur: {result}')
            self.status_label.setStyleSheet('color: #F87171;')
            return
        data = result if isinstance(result, dict) else {}
        success = bool(data.get('success'))
        message = str(data.get('message') or ('OK' if success else 'Échec'))
        self.status_label.setText(message)
        self.status_label.setStyleSheet('color: #34D399;' if success else 'color: #F87171;')
        # Refresh status after mutation
        self.refresh()

    def shutdown(self) -> None:
        pass

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self._sync_action_guards()
