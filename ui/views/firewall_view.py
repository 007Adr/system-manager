from PySide6.QtWidgets import QWidget, QVBoxLayout, QLabel, QTableView, QPushButton, QHeaderView, QHBoxLayout, QFileDialog, QMessageBox, QLineEdit
from PySide6.QtCore import Qt, QRunnable, Slot, QObject, Signal, QThreadPool, QSortFilterProxyModel
from PySide6.QtGui import QStandardItemModel, QStandardItem

import csv

from modules.security.firewall import list_firewall_status_and_rules


class RulesFilterProxy(QSortFilterProxyModel):
    def __init__(self, parent=None, search_cols=(0,3,4)):
        super().__init__(parent)
        self.search_cols = search_cols
        self.filter_text = ''

    def setFilterText(self, text: str):
        self.filter_text = (text or '').lower()
        self.invalidateFilter()

    def filterAcceptsRow(self, source_row, source_parent):
        if not self.filter_text:
            return True
        model = self.sourceModel()
        for col in self.search_cols:
            idx = model.index(source_row, col, source_parent)
            if not idx.isValid():
                continue
            data = idx.data()
            if data and self.filter_text in str(data).lower():
                return True
        return False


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


class FirewallView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        header = QLabel('<b>Pare-feu</b>')
        layout.addWidget(header)

        btn_row = QHBoxLayout()
        self.refresh_btn = QPushButton('Refresh')
        self.refresh_btn.clicked.connect(lambda: self.load_firewall(refresh=True))
        btn_row.addWidget(self.refresh_btn)

        self.export_btn = QPushButton('Exporter en CSV')
        btn_row.addWidget(self.export_btn)

        btn_row.addStretch()
        layout.addLayout(btn_row)

        # Profiles table
        self.profiles_view = QTableView()
        self.profiles_model = QStandardItemModel(0, 2, self)
        self.profiles_model.setHorizontalHeaderLabels(['Profile', 'Enabled'])
        self.profiles_view.setModel(self.profiles_model)
        ph = self.profiles_view.horizontalHeader()
        ph.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        ph.setSectionResizeMode(1, QHeaderView.Stretch)
        layout.addWidget(self.profiles_view)

        # Rules search + table
        rules_ctrl = QHBoxLayout()
        rules_ctrl.addWidget(QLabel('Rechercher:'))
        self.search_edit = QLineEdit()
        rules_ctrl.addWidget(self.search_edit)
        rules_ctrl.addStretch()
        layout.addLayout(rules_ctrl)

        self.rules_view = QTableView()
        self.rules_model = QStandardItemModel(0, 5, self)
        self.rules_model.setHorizontalHeaderLabels(['Name', 'Display', 'Direction/Action', 'Ports', 'Program/Proto'])

        # proxy for filtering rules
        self.rules_proxy = RulesFilterProxy(self, search_cols=(0,3,4))
        self.rules_proxy.setSourceModel(self.rules_model)
        self.rules_view.setModel(self.rules_proxy)

        rh = self.rules_view.horizontalHeader()
        for col in range(self.rules_model.columnCount() - 1):
            rh.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        rh.setSectionResizeMode(self.rules_model.columnCount() - 1, QHeaderView.Stretch)
        layout.addWidget(self.rules_view)

        self.search_edit.textChanged.connect(self.rules_proxy.setFilterText)

        self.pool = QThreadPool.globalInstance()
        self.load_firewall()

        self.export_btn.clicked.connect(self.export_rules_csv)

    def load_firewall(self, refresh: bool = False):
        worker = FuncWorker(list_firewall_status_and_rules)
        worker.signals.finished.connect(self.on_firewall_loaded)
        self.pool.start(worker)

    def on_firewall_loaded(self, result):
        if isinstance(result, Exception):
            header = self.findChild(QLabel)
            if header:
                header.setText(f"<b>Pare-feu</b> — Error: {result}")
            return
        profiles, rules = result
        # profiles
        self.profiles_model.removeRows(0, self.profiles_model.rowCount())
        for p in profiles:
            row = [QStandardItem(p.name), QStandardItem('Oui' if p.enabled else 'Non')]
            self.profiles_model.appendRow(row)
        # rules
        self.rules_model.removeRows(0, self.rules_model.rowCount())
        for r in rules:
            row = [
                QStandardItem(str(r.name or '')),
                QStandardItem(str(r.display_name or '')),
                QStandardItem(f"{r.direction or ''} / {r.action or ''}"),
                QStandardItem(f"{r.local_port or ''} / {r.remote_port or ''}"),
                QStandardItem(f"{r.program or ''} / {r.protocol or ''}")
            ]
            self.rules_model.appendRow(row)
        self.profiles_view.resizeRowsToContents()
        self.rules_view.resizeRowsToContents()

    def export_rules_csv(self):
        path, _ = QFileDialog.getSaveFileName(self, 'Exporter les règles du pare-feu en CSV', filter='CSV Files (*.csv)')
        if not path:
            return
        try:
            with open(path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(['Name', 'Display', 'DirectionAction', 'Ports', 'ProgramProto'])
                # iterate visible rows from proxy
                for proxy_row in range(self.rules_proxy.rowCount()):
                    idx = self.rules_proxy.index(proxy_row, 0)
                    src_idx = self.rules_proxy.mapToSource(idx)
                    src_row = src_idx.row()
                    writer.writerow([
                        self.rules_model.item(src_row, 0).text(),
                        self.rules_model.item(src_row, 1).text(),
                        self.rules_model.item(src_row, 2).text(),
                        self.rules_model.item(src_row, 3).text(),
                        self.rules_model.item(src_row, 4).text()
                    ])
            QMessageBox.information(self, 'Export CSV', f'Export terminé: {path}')
        except Exception as e:
            QMessageBox.critical(self, 'Export CSV', f'Erreur lors de l\'export: {e}')
