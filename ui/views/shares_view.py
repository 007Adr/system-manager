from PySide6.QtWidgets import QWidget, QVBoxLayout, QLabel, QTableView, QPushButton, QHeaderView, QHBoxLayout, QMenu, QApplication, QMessageBox, QFileDialog, QCheckBox
from PySide6.QtGui import QIcon, QColor, QBrush, QStandardItemModel, QStandardItem, QAction, QCursor
from PySide6.QtCore import Qt, QRunnable, Slot, QObject, Signal, QThreadPool, QPoint, QSortFilterProxyModel

import os
import subprocess
import platform
import csv

try:
    import qtawesome as qta
except Exception:
    qta = None

from modules.security.shares import list_local_shares


class WorkerSignals(QObject):
    finished = Signal(object)


class FuncWorker(QRunnable):
    def __init__(self, fn, *args, **kwargs):
        super().__init__()
        self.fn = fn
        self.args = args
        self.kwargs = kwargs
        self.signals = WorkerSignals()

    @Slot()
    def run(self):
        try:
            res = self.fn(*self.args, **self.kwargs)
        except Exception as e:
            res = e
        self.signals.finished.emit(res)


class SharesFilterProxy(QSortFilterProxyModel):
    def __init__(self, parent=None, public_col=5):
        super().__init__(parent)
        self.public_only = False
        self.public_col = public_col

    def set_public_only(self, val: bool):
        self.public_only = val
        self.invalidateFilter()

    def filterAcceptsRow(self, source_row, source_parent):
        if not self.public_only:
            return True
        idx = self.sourceModel().index(source_row, self.public_col, source_parent)
        if not idx.isValid():
            return False
        val = idx.data(Qt.UserRole)
        return bool(val)

    def lessThan(self, left, right):
        # Ensure proper sorting for the boolean 'Public' column
        if left.column() == self.public_col and right.column() == self.public_col:
            lval = bool(self.sourceModel().data(left, Qt.UserRole))
            rval = bool(self.sourceModel().data(right, Qt.UserRole))
            # True should come before False when sorting descending; lessThan should return True if l < r
            return (lval, ) < (rval, )
        return super().lessThan(left, right)


class SharesView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        header = QLabel('<b>Partages locaux (SMB / NFS)</b>')
        layout.addWidget(header)

        ctrl_row = QHBoxLayout()
        self.refresh_btn = QPushButton('Refresh')
        self.refresh_btn.clicked.connect(lambda: self.load_shares(refresh=True))
        ctrl_row.addWidget(self.refresh_btn)

        self.public_only_cb = QCheckBox("Montrer seulement les partages publics")
        ctrl_row.addWidget(self.public_only_cb)

        self.export_btn = QPushButton('Exporter en CSV')
        ctrl_row.addWidget(self.export_btn)

        ctrl_row.addStretch()
        layout.addLayout(ctrl_row)

        # columns: Name, Path, Description, Protocol, Permissions, Public
        self.view = QTableView()
        self.model = QStandardItemModel(0, 6, self)
        self.model.setHorizontalHeaderLabels(['Nom', 'Chemin', 'Description', 'Protocole', 'Permissions', 'Public'])

        self.proxy = SharesFilterProxy(self, public_col=5)
        self.proxy.setSourceModel(self.model)

        self.view.setModel(self.proxy)
        self.view.setSortingEnabled(True)
        header = self.view.horizontalHeader()
        for col in range(self.model.columnCount() - 1):
            header.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(self.model.columnCount() - 1, QHeaderView.Stretch)
        layout.addWidget(self.view)

        # context menu
        self.view.setContextMenuPolicy(Qt.CustomContextMenu)
        self.view.customContextMenuRequested.connect(self._on_context_menu)

        self.public_only_cb.stateChanged.connect(lambda s: self.proxy.set_public_only(s == Qt.Checked))
        self.export_btn.clicked.connect(self.export_shares_csv)

        self.pool = QThreadPool.globalInstance()
        self.load_shares()

    def load_shares(self, refresh: bool = False):
        worker = FuncWorker(list_local_shares)
        worker.signals.finished.connect(self.on_shares_loaded)
        self.pool.start(worker)

    def on_shares_loaded(self, result):
        if isinstance(result, Exception):
            header = self.findChild(QLabel)
            if header:
                header.setText(f"<b>Partages locaux (SMB / NFS)</b> — Error: {result}")
            return
        shares = result
        self.model.removeRows(0, self.model.rowCount())
        for s in shares:
            row_items = []
            name_item = QStandardItem(s.name or '')
            path_item = QStandardItem(s.path or '')
            desc_item = QStandardItem(s.description or '')
            proto_item = QStandardItem(s.protocol or '')
            perms = s.permissions or ('Public' if s.is_public else '')
            perms_item = QStandardItem(perms)
            # visual marker for public shares
            if s.is_public:
                perms_item.setForeground(QBrush(QColor(180, 0, 0)))
                perms_item.setBackground(QBrush(QColor(255, 230, 230)))
                if qta:
                    try:
                        icon = qta.icon('fa.exclamation-triangle')
                        perms_item.setIcon(icon)
                    except Exception:
                        pass
            pub_item = QStandardItem()
            pub_item.setData(bool(s.is_public), Qt.UserRole)
            pub_item.setCheckable(True)
            pub_item.setEditable(False)
            pub_item.setCheckState(Qt.Checked if s.is_public else Qt.Unchecked)

            row_items.extend([name_item, path_item, desc_item, proto_item, perms_item, pub_item])
            self.model.appendRow(row_items)
        self.view.resizeRowsToContents()

    def _on_context_menu(self, point: QPoint):
        proxy_index = self.view.indexAt(point)
        if not proxy_index.isValid():
            return
        source_index = self.proxy.mapToSource(proxy_index)
        row = source_index.row()
        path = self.model.item(row, 1).text()

        menu = QMenu(self)
        open_action = QAction("Ouvrir l'emplacement", self)
        copy_action = QAction('Copier le chemin', self)
        perms_action = QAction('Afficher les permissions détaillées', self)
        menu.addAction(open_action)
        menu.addAction(copy_action)
        menu.addSeparator()
        menu.addAction(perms_action)

        def do_open():
            try:
                if platform.system().lower().startswith('win'):
                    os.startfile(path)
                else:
                    subprocess.run(['xdg-open', path], check=False)
            except Exception as e:
                QApplication.clipboard().setText(path)
                QMessageBox.information(self, 'Info', f"Impossible d'ouvrir l'emplacement. Le chemin a été copié dans le presse-papiers.\n{e}")

        def do_copy():
            QApplication.clipboard().setText(path)

        def do_show_perms():
            try:
                if platform.system().lower().startswith('win'):
                    proc = subprocess.run(['icacls', path], capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=5)
                    out = proc.stdout.strip() or proc.stderr.strip()
                else:
                    try:
                        proc = subprocess.run(['getfacl', '-p', path], capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=4)
                        out = proc.stdout.strip() or proc.stderr.strip()
                        if not out:
                            proc = subprocess.run(['stat', path], capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=3)
                            out = proc.stdout.strip() or proc.stderr.strip()
                    except FileNotFoundError:
                        proc = subprocess.run(['stat', path], capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=3)
                        out = proc.stdout.strip() or proc.stderr.strip()
                if not out:
                    out = 'Aucune information de permissions disponible.'
            except Exception as e:
                out = f'Erreur lors de la récupération des permissions: {e}'
            QMessageBox.information(self, 'Permissions détaillées', out)

        open_action.triggered.connect(do_open)
        copy_action.triggered.connect(do_copy)
        perms_action.triggered.connect(do_show_perms)
        menu.exec_(self.view.viewport().mapToGlobal(point))

    def export_shares_csv(self):
        # export vulnerable (public) shares
        path, _ = QFileDialog.getSaveFileName(self, 'Exporter les partages publics en CSV', filter='CSV Files (*.csv)')
        if not path:
            return
        try:
            with open(path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(['Name', 'Path', 'Description', 'Protocol', 'Permissions', 'Public'])
                for row in range(self.model.rowCount()):
                    pub = self.model.item(row, 5).data(Qt.UserRole)
                    if not pub:
                        continue
                    writer.writerow([
                        self.model.item(row, 0).text(),
                        self.model.item(row, 1).text(),
                        self.model.item(row, 2).text(),
                        self.model.item(row, 3).text(),
                        self.model.item(row, 4).text(),
                        'TRUE'
                    ])
            QMessageBox.information(self, 'Export CSV', f'Export terminé: {path}')
        except Exception as e:
            QMessageBox.critical(self, 'Export CSV', f'Erreur lors de l\'export: {e}')
