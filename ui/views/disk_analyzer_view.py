"""Disk Analyzer View: deep scan of disk space with interactive file browser."""
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QTableWidget, QTableWidgetItem,
    QFileDialog, QHeaderView, QProgressBar, QMenu, QApplication, QMessageBox
)
from PySide6.QtCore import QTimer, Qt, QRunnable, Slot, QObject, Signal, QThreadPool, QPoint, QDateTime
from PySide6.QtGui import QAction
import os
import platform
import subprocess
from datetime import datetime

from modules.storage.scanner import DiskScanner, format_size


class WorkerSignals(QObject):
    finished = Signal(object)  # result or exception
    progress = Signal(str)      # progress message


class ScanWorker(QRunnable):
    """Background worker for disk scanning."""
    def __init__(self, path: str, max_results: int = 100):
        super().__init__()
        self.path = path
        self.max_results = max_results
        self.signals = WorkerSignals()
        self.scanner = DiskScanner(max_results=max_results)

    @Slot()
    def run(self):
        try:
            self.signals.progress.emit(f"Scan en cours: {self.path}")
            files, total_size = self.scanner.scan_directory(self.path)
            result = {
                'files': files,
                'total_size': total_size,
                'path': self.path,
                'error': None
            }
        except Exception as e:
            result = {
                'files': [],
                'total_size': 0,
                'path': self.path,
                'error': str(e)
            }
        self.signals.finished.emit(result)

    def stop(self):
        self.scanner.request_stop()


class DiskAnalyzerView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)

        # Header
        header = QLabel('<b>Analyseur d\'Espace Disque</b>')
        layout.addWidget(header)

        # Control row: folder selection + button
        ctrl_row = QHBoxLayout()
        self.folder_btn = QPushButton('Sélectionner un dossier')
        self.folder_btn.clicked.connect(self._on_select_folder)
        self.path_label = QLabel('Aucun dossier sélectionné')
        ctrl_row.addWidget(QLabel('Dossier:'))
        ctrl_row.addWidget(self.path_label)
        ctrl_row.addStretch()
        ctrl_row.addWidget(self.folder_btn)
        layout.addLayout(ctrl_row)

        # Progress bar
        self.progress_bar = QProgressBar()
        self.progress_bar.setMaximum(0)  # indeterminate
        self.progress_bar.setVisible(False)
        layout.addWidget(self.progress_bar)

        # Status label
        self.status_label = QLabel('Prêt')
        layout.addWidget(self.status_label)

        # Results table
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(['Nom du fichier', 'Chemin', 'Taille', 'Modifié'])
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.Stretch)
        header.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table.setSortingEnabled(True)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._on_table_context_menu)
        layout.addWidget(self.table)

        # Summary row
        self.summary_label = QLabel('Total: -- | Fichiers: --')
        layout.addWidget(self.summary_label)

        self.pool = QThreadPool.globalInstance()
        self._current_worker: QRunnable = None
        self._current_path = None

    def _on_select_folder(self):
        path = QFileDialog.getExistingDirectory(self, 'Sélectionner un dossier à analyser')
        if not path:
            return
        self._scan_folder(path)

    def _scan_folder(self, path: str):
        """Start scanning a folder."""
        if self._current_worker is not None:
            self._current_worker.stop()

        self._current_path = path
        self.path_label.setText(path)
        self.progress_bar.setVisible(True)
        self.table.setRowCount(0)
        self.status_label.setText('Scan en cours...')

        worker = ScanWorker(path, max_results=100)
        worker.signals.finished.connect(self._on_scan_complete)
        worker.signals.progress.connect(lambda msg: self.status_label.setText(msg))
        self._current_worker = worker
        self.pool.start(worker)

    def _on_scan_complete(self, result):
        """Process scan results."""
        self.progress_bar.setVisible(False)
        self._current_worker = None

        if result.get('error'):
            self.status_label.setText(f"Erreur: {result['error']}")
            QMessageBox.warning(self, 'Erreur', f"Erreur lors du scan:\n{result['error']}")
            return

        files = result.get('files', [])
        total_size = result.get('total_size', 0)

        # Populate table
        self.table.setRowCount(len(files))
        for row, f in enumerate(files):
            name_item = QTableWidgetItem(f.name)
            name_item.setFlags(name_item.flags() ^ Qt.ItemIsEditable)
            path_item = QTableWidgetItem(f.path)
            path_item.setFlags(path_item.flags() ^ Qt.ItemIsEditable)
            size_str = format_size(f.size)
            size_item = QTableWidgetItem(size_str)
            size_item.setFlags(size_item.flags() ^ Qt.ItemIsEditable)
            size_item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            # Convert timestamp to readable date
            try:
                dt = datetime.fromtimestamp(f.mtime).strftime('%Y-%m-%d %H:%M:%S')
            except Exception:
                dt = 'N/A'
            mtime_item = QTableWidgetItem(dt)
            mtime_item.setFlags(mtime_item.flags() ^ Qt.ItemIsEditable)

            self.table.setItem(row, 0, name_item)
            self.table.setItem(row, 1, path_item)
            self.table.setItem(row, 2, size_item)
            self.table.setItem(row, 3, mtime_item)

        # Summary
        total_str = format_size(total_size)
        self.summary_label.setText(f"Total: {total_str} | Fichiers analysés: {len(files)}")
        self.status_label.setText(f"Scan terminé: {len(files)} fichiers trouvés")

    def _on_table_context_menu(self, pos: QPoint):
        """Right-click context menu on table rows."""
        item = self.table.itemAt(pos)
        if not item:
            return

        row = item.row()
        path_item = self.table.item(row, 1)
        if not path_item:
            return

        file_path = path_item.text()

        menu = QMenu(self)
        open_action = menu.addAction("Ouvrir l'emplacement")

        def do_open():
            try:
                if platform.system().lower().startswith('win'):
                    # Open Explorer and select the file
                    subprocess.run(['explorer', '/select,', file_path], check=False)
                else:
                    # Linux: open parent directory
                    parent_dir = os.path.dirname(file_path)
                    subprocess.run(['xdg-open', parent_dir], check=False)
            except Exception as e:
                QMessageBox.warning(self, 'Erreur', f"Impossible d'ouvrir: {e}")

        open_action.triggered.connect(do_open)
        menu.exec_(self.table.viewport().mapToGlobal(pos))

    def shutdown(self):
        """Cancel any in-flight directory scan before the app closes."""
        if self._current_worker is not None:
            try:
                self._current_worker.stop()
            except Exception:
                pass
