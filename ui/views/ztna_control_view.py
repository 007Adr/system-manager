"""ZTNA / VPN active-domain control tab.

Lets the user pick a detected ZTNA/VPN client (WireGuard, Tailscale,
Twingate) and switch its active tunnel/profile/account directly from the
UI. All detection, listing and activation calls hit the filesystem or
spawn subprocesses, so everything runs through FuncWorker/QThreadPool —
never on the UI thread.
"""
from __future__ import annotations

from typing import List, Optional

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QComboBox,
    QLineEdit, QGroupBox, QMessageBox
)
from PySide6.QtCore import QThreadPool, Qt

from core.logging_config import get_logger
from modules.network.ztna_control import (
    ZtnaClientInfo, detect_ztna_clients, list_domains, activate_domain,
)
from ui.workers import FuncWorker

logger = get_logger(__name__)


class ZtnaControlView(QWidget):
    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)

        header = QLabel('<b>Contrôle ZTNA — Basculer le domaine/profil actif</b>')
        layout.addWidget(header)

        info = QLabel(
            "Détecte les clients WireGuard / Tailscale / Twingate installés et permet "
            "de changer de tunnel, de compte ou de réseau actif sans quitter l'application."
        )
        info.setWordWrap(True)
        info.setStyleSheet('color: #94A3B8;')
        layout.addWidget(info)

        box = QGroupBox('Client ZTNA')
        box_layout = QVBoxLayout(box)

        client_row = QHBoxLayout()
        client_row.addWidget(QLabel('Client détecté:'))
        self.client_combo = QComboBox()
        self.client_combo.currentIndexChanged.connect(self._on_client_changed)
        client_row.addWidget(self.client_combo)
        self.refresh_btn = QPushButton('Actualiser la détection')
        self.refresh_btn.clicked.connect(self.refresh_clients)
        client_row.addWidget(self.refresh_btn)
        client_row.addStretch()
        box_layout.addLayout(client_row)

        domain_row = QHBoxLayout()
        domain_row.addWidget(QLabel('Domaine / Profil / Compte:'))
        self.domain_combo = QComboBox()
        self.domain_combo.setEditable(True)
        self.domain_combo.setMinimumWidth(220)
        domain_row.addWidget(self.domain_combo)
        self.activate_btn = QPushButton('Activer')
        self.activate_btn.clicked.connect(self._on_activate_clicked)
        domain_row.addWidget(self.activate_btn)
        domain_row.addStretch()
        box_layout.addLayout(domain_row)

        layout.addWidget(box)

        self.status_label = QLabel('Prêt.')
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)
        layout.addStretch()

        self.pool = QThreadPool.globalInstance()
        self._clients: List[ZtnaClientInfo] = []
        self.refresh_clients()

    def refresh_clients(self) -> None:
        self.status_label.setText('Détection des clients ZTNA/VPN en cours...')
        self.client_combo.setEnabled(False)
        worker = FuncWorker(detect_ztna_clients)
        worker.signals.finished.connect(self._on_clients_detected)
        self.pool.start(worker)

    def _on_clients_detected(self, result) -> None:
        self.client_combo.setEnabled(True)
        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur de détection: {result}')
            return
        self._clients = result
        self.client_combo.clear()
        for info in self._clients:
            label = info.label if info.available else f'{info.label} (non détecté)'
            self.client_combo.addItem(label, info.client)
            idx = self.client_combo.count() - 1
            if not info.available:
                self.client_combo.model().item(idx).setEnabled(False)

        available = [c for c in self._clients if c.available]
        if available:
            self.status_label.setText(f'{len(available)} client(s) ZTNA/VPN détecté(s).')
            first_available_idx = next(i for i, c in enumerate(self._clients) if c.available)
            self.client_combo.setCurrentIndex(first_available_idx)
        else:
            self.status_label.setText('Aucun client WireGuard/Tailscale/Twingate détecté sur ce système.')

    def _on_client_changed(self, _index: int) -> None:
        client = self.client_combo.currentData()
        if not client:
            return
        self.domain_combo.clear()
        self.status_label.setText('Chargement des domaines/profils disponibles...')
        worker = FuncWorker(list_domains, client)
        worker.signals.finished.connect(self._on_domains_loaded)
        self.pool.start(worker)

    def _on_domains_loaded(self, result) -> None:
        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur: {result}')
            return
        domains = result or []
        self.domain_combo.clear()
        self.domain_combo.addItems(domains)
        if domains:
            self.status_label.setText(f'{len(domains)} domaine(s)/profil(s) disponible(s).')
        else:
            self.status_label.setText(
                "Aucune liste automatique disponible pour ce client : "
                "saisissez manuellement le nom du domaine/réseau/profil à activer."
            )

    def _on_activate_clicked(self) -> None:
        client = self.client_combo.currentData()
        domain = self.domain_combo.currentText().strip()
        if not client:
            QMessageBox.information(self, 'Information', 'Sélectionnez un client ZTNA détecté.')
            return
        if not domain:
            QMessageBox.information(self, 'Information', 'Indiquez un domaine/profil à activer.')
            return

        reply = QMessageBox.question(
            self, 'Confirmation',
            f"Activer '{domain}' sur {self.client_combo.currentText()} ?\n"
            "Cette opération peut nécessiter des droits administrateur.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return

        self.activate_btn.setEnabled(False)
        self.status_label.setText(f"Activation de '{domain}' en cours...")
        worker = FuncWorker(activate_domain, client, domain)
        worker.signals.finished.connect(self._on_activation_done)
        self.pool.start(worker)

    def _on_activation_done(self, result) -> None:
        self.activate_btn.setEnabled(True)
        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur inattendue: {result}')
            self.status_label.setStyleSheet('color: #F87171;')
            return
        success, message = result
        self.status_label.setText(message)
        self.status_label.setStyleSheet('color: #34D399;' if success else 'color: #F87171;')

    def shutdown(self) -> None:
        pass
