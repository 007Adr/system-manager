"""Disk Analyzer View: interactive hierarchical file-system browser.

Replaces the previous flat "top N files" QTableWidget with a QTreeView
backed by QFileSystemModel. QFileSystemModel already populates
directories lazily/asynchronously under the hood (it never blocks the UI
thread — children are fetched on expand via Qt's own background I/O), so
folders unfold on demand exactly as requested: Parent -> Sous-dossiers ->
Fichiers, without any extra worker plumbing needed for browsing itself.

A custom QStyledItemDelegate paints a colored progress bar directly in
the "Taille" column, sized relative to the largest sibling at the same
tree depth, giving an immediate visual sense of which files/folders are
consuming the most space in the current directory.
"""
from __future__ import annotations

import os
import platform
import subprocess
from typing import Dict, Optional

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QFileDialog,
    QTreeView, QFileSystemModel, QStyledItemDelegate,
    QStyle, QMenu, QMessageBox, QHeaderView
)
from PySide6.QtCore import Qt, QPoint, QModelIndex, QPersistentModelIndex
from PySide6.QtGui import QColor, QPainter

from core.logging_config import get_logger
from ui.widgets.context_actions import add_copy_action

logger = get_logger(__name__)

_SIZE_COLUMN = 1  # QFileSystemModel's fixed column layout: Name, Size, Type, Date Modified


def _color_for_ratio(ratio: float) -> QColor:
    """Green -> amber -> red gradient as a file/folder approaches the size
    of the largest sibling in its directory (mirrors the storage-usage
    color coding used elsewhere in the app)."""
    if ratio > 0.8:
        return QColor('#F87171')
    if ratio > 0.4:
        return QColor('#FBBF24')
    return QColor('#34D399')


class SizeBarDelegate(QStyledItemDelegate):
    """Paints a native progress-bar (QStyle.CE_ProgressBar) in the Size
    column, filled proportionally to ``size / max_sibling_size``."""

    def __init__(self, fs_model: QFileSystemModel, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.fs_model = fs_model
        self._sibling_max_cache: Dict[QPersistentModelIndex, int] = {}

    def invalidate_cache(self) -> None:
        self._sibling_max_cache.clear()

    def _max_sibling_size(self, parent_index: QModelIndex) -> int:
        key = QPersistentModelIndex(parent_index)
        cached = self._sibling_max_cache.get(key)
        if cached is not None:
            return cached
        max_size = 0
        row_count = self.fs_model.rowCount(parent_index)
        for row in range(row_count):
            idx = self.fs_model.index(row, 0, parent_index)
            size = self.fs_model.size(idx)
            if size > max_size:
                max_size = size
        self._sibling_max_cache[key] = max_size
        return max_size

    def paint(self, painter, option, index: QModelIndex) -> None:
        if index.column() != _SIZE_COLUMN or self.fs_model.isDir(index):
            super().paint(painter, option, index)
            return

        size = self.fs_model.size(index)
        max_size = self._max_sibling_size(index.parent())
        ratio = min(1.0, size / max_size) if max_size > 0 and size > 0 else 0.0
        text = str(self.fs_model.data(index, Qt.DisplayRole) or '')

        painter.save()
        painter.setRenderHint(QPainter.Antialiasing, True)

        # Manual painting (instead of style.drawControl(CE_ProgressBar, ...))
        # is required because the app's global QSS "QProgressBar { color: ... }"
        # rule is intercepted by QStyleSheetStyle and forces a single fixed
        # text color regardless of the bar's fill color or the active theme.
        if option.state & QStyle.State_Selected:
            painter.fillRect(option.rect, option.palette.highlight())

        bar_rect = option.rect.adjusted(3, 5, -3, -5)
        radius = min(6.0, bar_rect.height() / 2)

        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(255, 255, 255, 25))
        painter.drawRoundedRect(bar_rect, radius, radius)

        if ratio > 0.0:
            fill_width = max(1, int(bar_rect.width() * ratio))
            fill_rect = bar_rect.adjusted(0, 0, fill_width - bar_rect.width(), 0)
            painter.setBrush(_color_for_ratio(ratio))
            painter.drawRoundedRect(fill_rect, radius, radius)

        self._draw_outlined_text(painter, bar_rect, text)

        painter.restore()

    @staticmethod
    def _draw_outlined_text(painter, rect, text: str) -> None:
        """Draws ``text`` centered in ``rect`` using a dark-silhouette +
        near-white fill technique, so it stays legible over any bar color
        (green/amber/red fill or neutral track) and in both light and dark
        themes, without relying on QStyle/QSS text-color rules."""
        if not text:
            return
        outline_color = QColor(0, 0, 0, 200)
        fill_color = QColor(245, 245, 245)

        painter.setPen(outline_color)
        for dx, dy in ((-1, -1), (0, -1), (1, -1),
                       (-1, 0), (1, 0),
                       (-1, 1), (0, 1), (1, 1)):
            painter.drawText(rect.translated(dx, dy), Qt.AlignCenter, text)

        painter.setPen(fill_color)
        painter.drawText(rect, Qt.AlignCenter, text)

    def sizeHint(self, option, index):
        size = super().sizeHint(option, index)
        size.setHeight(max(size.height(), 22))
        return size


class DiskAnalyzerView(QWidget):
    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)

        header = QLabel('<b>Analyseur d\'Espace Disque — Explorateur hiérarchique</b>')
        layout.addWidget(header)

        ctrl_row = QHBoxLayout()
        self.folder_btn = QPushButton('Sélectionner un dossier racine')
        self.folder_btn.clicked.connect(self._on_select_folder)
        self.path_label = QLabel('Aucun dossier sélectionné (racine du système par défaut)')
        ctrl_row.addWidget(QLabel('Dossier:'))
        ctrl_row.addWidget(self.path_label)
        ctrl_row.addStretch()
        ctrl_row.addWidget(self.folder_btn)
        layout.addLayout(ctrl_row)

        self.status_label = QLabel(
            'Dépliez un dossier pour charger son contenu (chargement paresseux, sans jamais geler l\'UI).'
        )
        self.status_label.setStyleSheet('color: #94A3B8;')
        layout.addWidget(self.status_label)

        self.fs_model = QFileSystemModel(self)
        self.fs_model.setRootPath('')
        self.fs_model.setReadOnly(True)
        self.fs_model.directoryLoaded.connect(self._on_directory_loaded)

        self.tree = QTreeView()
        self.tree.setModel(self.fs_model)
        self.tree.setSortingEnabled(True)
        self.tree.sortByColumn(0, Qt.AscendingOrder)
        self.tree.setAlternatingRowColors(True)
        self.tree.setUniformRowHeights(True)
        self.tree.setAnimated(True)
        self.tree.setContextMenuPolicy(Qt.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._on_context_menu)

        self._delegate = SizeBarDelegate(self.fs_model, self.tree)
        self.tree.setItemDelegateForColumn(_SIZE_COLUMN, self._delegate)

        header_view = self.tree.header()
        header_view.setSectionResizeMode(0, QHeaderView.Stretch)
        header_view.setSectionResizeMode(1, QHeaderView.Fixed)
        header_view.resizeSection(1, 170)
        header_view.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        header_view.setSectionResizeMode(3, QHeaderView.ResizeToContents)

        layout.addWidget(self.tree)

        # Start rooted at the user's home directory: useful by default,
        # cheap to list, and avoids enumerating an entire drive up front.
        home = os.path.expanduser('~')
        self._set_root(home if os.path.isdir(home) else os.path.abspath(os.sep))

    def _set_root(self, path: str) -> None:
        self.path_label.setText(path)
        root_index = self.fs_model.setRootPath(path)
        self.tree.setRootIndex(root_index)
        self._delegate.invalidate_cache()

    def _on_select_folder(self) -> None:
        path = QFileDialog.getExistingDirectory(self, 'Sélectionner un dossier à analyser')
        if not path:
            return
        self._set_root(path)

    def _on_directory_loaded(self, path: str) -> None:
        # Sibling-size cache is only valid until new rows land, and a
        # freshly loaded directory is exactly that case.
        self._delegate.invalidate_cache()
        self.status_label.setText(f'Chargé: {path}')

    def _on_context_menu(self, pos: QPoint) -> None:
        index = self.tree.indexAt(pos)
        if not index.isValid():
            return
        file_path = self.fs_model.filePath(index)

        menu = QMenu(self)
        open_action = menu.addAction("Ouvrir l'emplacement")

        def do_open():
            try:
                if platform.system().lower().startswith('win'):
                    subprocess.run(['explorer', '/select,', file_path], check=False)
                else:
                    target = file_path if os.path.isdir(file_path) else os.path.dirname(file_path)
                    subprocess.run(['xdg-open', target], check=False)
            except OSError as exc:
                logger.warning('Failed to open file location %s: %s', file_path, exc)
                QMessageBox.warning(self, 'Erreur', f"Impossible d'ouvrir: {exc}")

        open_action.triggered.connect(do_open)
        # Path-based view (no IP available here): only the shared copy
        # helper applies. Traceroute/Ping/Block IP are intentionally
        # skipped for this view.
        add_copy_action(menu, file_path, 'Copier le chemin', self)
        menu.exec_(self.tree.viewport().mapToGlobal(pos))

    def shutdown(self) -> None:
        """QFileSystemModel's background directory watching stops cleanly
        with the model itself; nothing else to explicitly tear down."""
        pass
