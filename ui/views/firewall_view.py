"""Firewall view: profiles + editable rules with toggle / delete / add / DnD."""
from __future__ import annotations

import csv
import sys

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QLabel, QTableView, QPushButton, QHeaderView,
    QHBoxLayout, QFileDialog, QMessageBox, QLineEdit, QTableWidget,
    QTableWidgetItem, QAbstractItemView, QComboBox, QCheckBox, QDialog,
    QDialogButtonBox, QFormLayout,
)
from PySide6.QtCore import Qt, QThreadPool, QSortFilterProxyModel
from PySide6.QtGui import QStandardItemModel, QStandardItem

from client.privileged import (
    firewall_add_simple_rule,
    firewall_delete_rule,
    firewall_list_rules,
    firewall_reorder_rule,
    firewall_set_rule_enabled,
)
from ui.services.daemon_status import degraded_message, privileged_actions_allowed
from ui.workers import FuncWorker


class RulesFilterProxy(QSortFilterProxyModel):
    def __init__(self, parent=None, search_cols=(0, 3, 4)):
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


class _NewRuleDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle('Nouvelle règle pare-feu')
        form = QFormLayout(self)
        self.name_edit = QLineEdit()
        self.dir_combo = QComboBox()
        self.dir_combo.addItem('Entrant (in)', 'in')
        self.dir_combo.addItem('Sortant (out)', 'out')
        self.action_combo = QComboBox()
        self.action_combo.addItem('Bloquer', 'block')
        self.action_combo.addItem('Autoriser', 'allow')
        self.proto_combo = QComboBox()
        for label, val in (('Any', 'any'), ('TCP', 'tcp'), ('UDP', 'udp')):
            self.proto_combo.addItem(label, val)
        self.port_edit = QLineEdit()
        self.port_edit.setPlaceholderText('ex. 443')
        self.remote_ip_edit = QLineEdit()
        self.remote_ip_edit.setPlaceholderText('optionnel')
        form.addRow('Nom', self.name_edit)
        form.addRow('Direction', self.dir_combo)
        form.addRow('Action', self.action_combo)
        form.addRow('Protocole', self.proto_combo)
        form.addRow('Port local', self.port_edit)
        form.addRow('IP distante', self.remote_ip_edit)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)

    def values(self) -> dict:
        return {
            'name': self.name_edit.text().strip(),
            'direction': self.dir_combo.currentData(),
            'action': self.action_combo.currentData(),
            'protocol': self.proto_combo.currentData(),
            'local_port': self.port_edit.text().strip(),
            'remote_ip': self.remote_ip_edit.text().strip(),
        }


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

        self.new_rule_btn = QPushButton('Nouvelle règle…')
        self.new_rule_btn.clicked.connect(self._on_new_rule)
        btn_row.addWidget(self.new_rule_btn)

        self.delete_btn = QPushButton('Supprimer')
        self.delete_btn.clicked.connect(self._on_delete_selected)
        btn_row.addWidget(self.delete_btn)

        btn_row.addStretch()
        layout.addLayout(btn_row)

        hint = QLabel(
            'Glissez-déposez les lignes pour tenter un réordonnancement. '
            'Sur Windows, le pare-feu avancé ne expose pas d\'API de priorité '
            'via netsh — un message l\'indiquera clairement.'
        )
        hint.setWordWrap(True)
        hint.setStyleSheet('color: #94A3B8;')
        layout.addWidget(hint)

        # Profiles table (read-only overview)
        self.profiles_view = QTableView()
        self.profiles_model = QStandardItemModel(0, 2, self)
        self.profiles_model.setHorizontalHeaderLabels(['Profile', 'Enabled'])
        self.profiles_view.setModel(self.profiles_model)
        ph = self.profiles_view.horizontalHeader()
        ph.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        ph.setSectionResizeMode(1, QHeaderView.Stretch)
        self.profiles_view.setAlternatingRowColors(True)
        self.profiles_view.setMaximumHeight(120)
        layout.addWidget(self.profiles_view)

        rules_ctrl = QHBoxLayout()
        rules_ctrl.addWidget(QLabel('Rechercher:'))
        self.search_edit = QLineEdit()
        rules_ctrl.addWidget(self.search_edit)
        rules_ctrl.addStretch()
        layout.addLayout(rules_ctrl)

        # Editable rules table with DnD
        self.rules_table = QTableWidget(0, 6)
        self.rules_table.setHorizontalHeaderLabels([
            'Actif', 'Name', 'Display', 'Direction/Action', 'Ports', 'Program/Proto',
        ])
        rh = self.rules_table.horizontalHeader()
        for col in range(5):
            rh.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        rh.setSectionResizeMode(5, QHeaderView.Stretch)
        self.rules_table.setAlternatingRowColors(True)
        self.rules_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.rules_table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.rules_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.rules_table.setDragEnabled(True)
        self.rules_table.setAcceptDrops(True)
        self.rules_table.setDropIndicatorShown(True)
        self.rules_table.setDragDropMode(QAbstractItemView.InternalMove)
        self.rules_table.setDefaultDropAction(Qt.MoveAction)
        self.rules_table.model().rowsMoved.connect(self._on_rows_moved)
        layout.addWidget(self.rules_table)

        self.status_label = QLabel('')
        self.status_label.setStyleSheet('color: #94A3B8;')
        layout.addWidget(self.status_label)

        self.search_edit.textChanged.connect(self._apply_search_filter)

        self.pool = QThreadPool.globalInstance()
        self._rule_names: list[str] = []
        self.load_firewall()
        self.export_btn.clicked.connect(self.export_rules_csv)

    def load_firewall(self, refresh: bool = False):
        self.status_label.setText('Chargement…')
        worker = FuncWorker(firewall_list_rules)
        worker.signals.finished.connect(self.on_firewall_loaded)
        self.pool.start(worker)

    def on_firewall_loaded(self, result):
        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur: {result}')
            return
        profiles, rules = result
        self.profiles_model.removeRows(0, self.profiles_model.rowCount())
        for p in profiles:
            row = [QStandardItem(p.name), QStandardItem('Oui' if p.enabled else 'Non')]
            self.profiles_model.appendRow(row)

        self.rules_table.blockSignals(True)
        self.rules_table.setRowCount(0)
        self._rule_names = []
        for r in rules:
            row = self.rules_table.rowCount()
            self.rules_table.insertRow(row)
            name = str(r.name or '')
            self._rule_names.append(name)

            chk = QCheckBox()
            chk.setChecked(bool(r.enabled) if r.enabled is not None else False)
            chk.toggled.connect(lambda checked, n=name: self._on_toggle_rule(n, checked))
            cell = QWidget()
            cell_layout = QHBoxLayout(cell)
            cell_layout.setContentsMargins(4, 0, 4, 0)
            cell_layout.addWidget(chk)
            cell_layout.addStretch()
            self.rules_table.setCellWidget(row, 0, cell)

            self.rules_table.setItem(row, 1, QTableWidgetItem(name))
            self.rules_table.setItem(row, 2, QTableWidgetItem(str(r.display_name or '')))
            self.rules_table.setItem(row, 3, QTableWidgetItem(f'{r.direction or ""} / {r.action or ""}'))
            self.rules_table.setItem(row, 4, QTableWidgetItem(f'{r.local_port or ""} / {r.remote_port or ""}'))
            self.rules_table.setItem(row, 5, QTableWidgetItem(f'{r.program or ""} / {r.protocol or ""}'))
        self.rules_table.blockSignals(False)
        self.profiles_view.resizeRowsToContents()
        self.status_label.setText(f'{len(rules)} règle(s)')
        self._apply_search_filter(self.search_edit.text())

    def _apply_search_filter(self, text: str = ''):
        needle = (text or '').lower()
        for row in range(self.rules_table.rowCount()):
            if not needle:
                self.rules_table.setRowHidden(row, False)
                continue
            hay = ' '.join(
                (self.rules_table.item(row, c).text() if self.rules_table.item(row, c) else '')
                for c in range(1, 6)
            ).lower()
            self.rules_table.setRowHidden(row, needle not in hay)

    def _on_toggle_rule(self, name: str, enabled: bool):
        if not privileged_actions_allowed():
            QMessageBox.warning(self, 'Pare-feu', degraded_message())
            return
        worker = FuncWorker(firewall_set_rule_enabled, name, enabled)
        worker.signals.finished.connect(self._on_mutation_done)
        self.pool.start(worker)

    def _on_delete_selected(self):
        row = self.rules_table.currentRow()
        if row < 0:
            QMessageBox.information(self, 'Pare-feu', 'Sélectionnez une règle à supprimer.')
            return
        item = self.rules_table.item(row, 1)
        name = item.text() if item else ''
        if not name:
            return
        reply = QMessageBox.question(
            self, 'Confirmation',
            f'Supprimer la règle « {name} » ?',
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return
        if not privileged_actions_allowed():
            QMessageBox.warning(self, 'Pare-feu', degraded_message())
            return
        worker = FuncWorker(firewall_delete_rule, name)
        worker.signals.finished.connect(self._on_mutation_done_reload)
        self.pool.start(worker)

    def _on_new_rule(self):
        dlg = _NewRuleDialog(self)
        if dlg.exec() != QDialog.Accepted:
            return
        vals = dlg.values()
        if not vals['name']:
            QMessageBox.warning(self, 'Pare-feu', 'Le nom de la règle est requis.')
            return
        if not privileged_actions_allowed():
            QMessageBox.warning(self, 'Pare-feu', degraded_message())
            return
        worker = FuncWorker(
            firewall_add_simple_rule,
            vals['name'],
            vals['direction'],
            vals['action'],
            vals['protocol'],
            vals['local_port'],
            vals['remote_ip'],
        )
        worker.signals.finished.connect(self._on_mutation_done_reload)
        self.pool.start(worker)

    def _on_rows_moved(self, parent, start, end, destination, row):
        # After InternalMove, attempt reorder for the moved rule; Windows
        # will honestly report unsupported.
        if start < 0 or start >= len(self._rule_names):
            return
        # Rebuild name list from visible table order
        names = []
        for r in range(self.rules_table.rowCount()):
            item = self.rules_table.item(r, 1)
            names.append(item.text() if item else '')
        self._rule_names = names
        moved_name = names[min(row, len(names) - 1)] if names else ''
        if not moved_name:
            return
        if not privileged_actions_allowed():
            return
        worker = FuncWorker(firewall_reorder_rule, moved_name, row)
        worker.signals.finished.connect(self._on_mutation_done)
        self.pool.start(worker)

    def _on_mutation_done(self, result):
        if isinstance(result, Exception):
            QMessageBox.warning(self, 'Pare-feu', str(result))
            return
        msg = getattr(result, 'message', str(result))
        ok = getattr(result, 'success', False)
        self.status_label.setText(msg)
        if not ok:
            QMessageBox.information(self, 'Pare-feu', msg)

    def _on_mutation_done_reload(self, result):
        self._on_mutation_done(result)
        if not isinstance(result, Exception) and getattr(result, 'success', False):
            self.load_firewall(refresh=True)

    def export_rules_csv(self):
        path, _ = QFileDialog.getSaveFileName(
            self, 'Exporter les règles du pare-feu en CSV', filter='CSV Files (*.csv)'
        )
        if not path:
            return
        try:
            with open(path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(['Enabled', 'Name', 'Display', 'DirectionAction', 'Ports', 'ProgramProto'])
                for row in range(self.rules_table.rowCount()):
                    if self.rules_table.isRowHidden(row):
                        continue
                    cell = self.rules_table.cellWidget(row, 0)
                    enabled = ''
                    if cell is not None:
                        chk = cell.findChild(QCheckBox)
                        if chk is not None:
                            enabled = 'Oui' if chk.isChecked() else 'Non'
                    writer.writerow([
                        enabled,
                        self.rules_table.item(row, 1).text() if self.rules_table.item(row, 1) else '',
                        self.rules_table.item(row, 2).text() if self.rules_table.item(row, 2) else '',
                        self.rules_table.item(row, 3).text() if self.rules_table.item(row, 3) else '',
                        self.rules_table.item(row, 4).text() if self.rules_table.item(row, 4) else '',
                        self.rules_table.item(row, 5).text() if self.rules_table.item(row, 5) else '',
                    ])
            QMessageBox.information(self, 'Export CSV', f'Export terminé: {path}')
        except Exception as e:
            QMessageBox.critical(self, 'Export CSV', f'Erreur lors de l\'export: {e}')
