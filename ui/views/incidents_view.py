"""Incidents History view: browse alerts persisted in the local SQLite
telemetry store (core/database.py)."""
import csv
from datetime import datetime
from typing import Optional

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QTableWidget,
    QTableWidgetItem, QHeaderView, QComboBox, QMessageBox, QFileDialog
)
from PySide6.QtCore import QThreadPool
from PySide6.QtGui import QColor, QBrush

from core.database import get_database
from core.logging_config import get_logger
from ui.workers import FuncWorker

logger = get_logger(__name__)

_LEVEL_COLORS = {
    'critical': QColor(255, 205, 205),
    'warning': QColor(255, 240, 200),
    'info': QColor(220, 235, 255),
}


class IncidentsView(QWidget):
    """Table of past alerts (CPU spikes, network degradation, new public
    shares, ...) persisted by ui/services/alert_service.py."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)

        header = QLabel("<b>Historique des Incidents</b>")
        layout.addWidget(header)

        toolbar = QHBoxLayout()
        toolbar.addWidget(QLabel('Niveau:'))
        self.level_filter = QComboBox()
        self.level_filter.addItem('Tous', 'all')
        self.level_filter.addItem('Critique', 'critical')
        self.level_filter.addItem('Avertissement', 'warning')
        self.level_filter.addItem('Info', 'info')
        self.level_filter.currentIndexChanged.connect(self.refresh)
        toolbar.addWidget(self.level_filter)

        self.refresh_btn = QPushButton('Actualiser')
        self.refresh_btn.clicked.connect(self.refresh)
        toolbar.addWidget(self.refresh_btn)

        self.purge_btn = QPushButton('Purger (> 30 jours)')
        self.purge_btn.clicked.connect(self._on_purge_clicked)
        toolbar.addWidget(self.purge_btn)

        self.export_btn = QPushButton('Exporter en CSV')
        self.export_btn.clicked.connect(self._on_export_clicked)
        toolbar.addWidget(self.export_btn)

        toolbar.addStretch()
        layout.addLayout(toolbar)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(['Horodatage', 'Catégorie', 'Niveau', 'Titre', 'Message'])
        header_h = self.table.horizontalHeader()
        header_h.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        header_h.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        header_h.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        header_h.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        header_h.setSectionResizeMode(4, QHeaderView.Stretch)
        self.table.setSortingEnabled(True)
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        layout.addWidget(self.table)

        self.status_label = QLabel('Prêt')
        layout.addWidget(self.status_label)

        self.pool = QThreadPool.globalInstance()
        self.refresh()

    def refresh(self):
        level = self.level_filter.currentData()
        self.status_label.setText('Chargement...')
        worker = FuncWorker(get_database().get_incidents, limit=1000, level=level)
        worker.signals.finished.connect(self._on_loaded)
        self.pool.start(worker)

    def _on_loaded(self, result):
        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur: {result}')
            return
        records = result or []
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(records))
        for row, rec in enumerate(records):
            dt_str = datetime.fromtimestamp(rec.timestamp).strftime('%Y-%m-%d %H:%M:%S')
            items = [
                QTableWidgetItem(dt_str),
                QTableWidgetItem(rec.category),
                QTableWidgetItem(rec.level),
                QTableWidgetItem(rec.title),
                QTableWidgetItem(rec.message),
            ]
            color = _LEVEL_COLORS.get(rec.level.lower())
            for col, item in enumerate(items):
                if color is not None:
                    item.setBackground(QBrush(color))
                    # Dark theme QSS forces light text (#E2E8F0); on pale
                    # yellow/red row backgrounds that becomes illegible —
                    # force black foreground for warning/critical rows.
                    item.setForeground(QBrush(QColor(0, 0, 0)))
                self.table.setItem(row, col, item)
        self.table.setSortingEnabled(True)
        self.status_label.setText(f'{len(records)} incident(s)')

    def _on_export_clicked(self):
        if self.table.rowCount() == 0:
            QMessageBox.information(self, 'Export CSV', "Aucun incident à exporter (table vide).")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Exporter l'historique des incidents en CSV", filter='CSV Files (*.csv)'
        )
        if not path:
            return
        try:
            with open(path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                headers = [
                    self.table.horizontalHeaderItem(col).text()
                    for col in range(self.table.columnCount())
                ]
                writer.writerow(headers)
                for row in range(self.table.rowCount()):
                    writer.writerow([
                        (self.table.item(row, col).text() if self.table.item(row, col) else '')
                        for col in range(self.table.columnCount())
                    ])
            QMessageBox.information(self, 'Export CSV', f'Export terminé: {path}')
        except OSError as exc:
            QMessageBox.critical(self, 'Export CSV', f"Erreur lors de l'export: {exc}")

    def _on_purge_clicked(self):
        reply = QMessageBox.question(
            self, 'Confirmation',
            "Supprimer définitivement les incidents de plus de 30 jours ?",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return
        worker = FuncWorker(get_database().prune_older_than, days=30)
        worker.signals.finished.connect(self._on_purged)
        self.pool.start(worker)

    def _on_purged(self, result):
        if isinstance(result, Exception):
            QMessageBox.warning(self, 'Erreur', f"Erreur lors de la purge:\n{result}")
            return
        QMessageBox.information(self, 'Purge terminée', f"{result} incident(s) supprimé(s).")
        self.refresh()

    def shutdown(self):
        # Only single-shot QRunnables are used (no persistent timers);
        # nothing to explicitly stop beyond the global thread-pool drain.
        pass
