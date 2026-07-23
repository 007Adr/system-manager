"""Ctrl+K command palette: a fuzzy/substring-searchable list of app
commands, plus a dynamic ``kill <pid>`` pattern for one-off process
termination.

Rendered with an inline stylesheet (mirroring the "Deep Space" palette in
ui/styles/dark.qss / theme_manager.py) rather than relying on the global
app stylesheet, so it always looks right regardless of theme load order
or whether the light theme happens to be active.
"""
from __future__ import annotations

import re
from typing import List, Optional

from PySide6.QtCore import QEvent, Qt
from PySide6.QtWidgets import (
    QDialog, QLabel, QLineEdit, QListWidget, QListWidgetItem, QMessageBox,
    QVBoxLayout, QWidget,
)

from core.logging_config import get_logger
from core.safe_subprocess import validate_pid
from client.privileged import process_kill_pid
from ui.command_registry import Command, build_commands
from ui.services.daemon_status import degraded_message, privileged_actions_allowed
from ui.workers import FuncWorker

logger = get_logger(__name__)

_KILL_PATTERN = re.compile(r'^kill\s+(\d+)$', re.IGNORECASE)

_STYLESHEET = """
QDialog#CommandPalette {
    background-color: #0F172A;
    border: 1px solid #334155;
    border-radius: 10px;
}
QLineEdit#PaletteInput {
    background-color: #131C2E;
    border: 1px solid #334155;
    border-radius: 8px;
    padding: 10px 12px;
    color: #E2E8F0;
    font-size: 15px;
    selection-background-color: #22D3EE;
    selection-color: #0F172A;
}
QLineEdit#PaletteInput:focus {
    border-color: #22D3EE;
}
QListWidget#PaletteList {
    background-color: #0B1120;
    border: 1px solid #263449;
    border-radius: 8px;
    outline: none;
    padding: 4px;
    color: #94A3B8;
    font-size: 13px;
}
QListWidget#PaletteList::item {
    padding: 8px 10px;
    border-radius: 6px;
    margin: 1px 2px;
}
QListWidget#PaletteList::item:selected {
    background-color: rgba(34, 211, 238, 0.18);
    color: #E2E8F0;
    font-weight: 600;
}
QListWidget#PaletteList::item:hover:!selected {
    background-color: rgba(148, 163, 184, 0.08);
    color: #CBD5E1;
}
QLabel#PaletteHint {
    color: #475569;
    font-size: 11px;
    padding: 0px 4px;
}
QLabel#PaletteError {
    color: #F87171;
    font-size: 12px;
    padding: 2px 4px;
}
"""


class CommandPalette(QDialog):
    """Ctrl+K command palette. Owned/reused as a singleton by MainWindow
    (one instance kept alive; ``refresh_and_show`` rebuilds the command
    list and resets state on every Ctrl+K press instead of leaking a new
    dialog each time)."""

    def __init__(self, main_window, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.main_window = main_window

        self.setObjectName('CommandPalette')
        self.setWindowFlags(Qt.Dialog | Qt.FramelessWindowHint)
        self.setModal(False)
        self.setFixedSize(560, 400)
        self.setStyleSheet(_STYLESHEET)

        self._commands: List[Command] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(8)

        self.input = QLineEdit()
        self.input.setObjectName('PaletteInput')
        self.input.setPlaceholderText('Tapez une commande... (ex: kill 4502)')
        self.input.textChanged.connect(self._on_text_changed)
        self.input.installEventFilter(self)
        layout.addWidget(self.input)

        self.error_label = QLabel('')
        self.error_label.setObjectName('PaletteError')
        self.error_label.setWordWrap(True)
        self.error_label.hide()
        layout.addWidget(self.error_label)

        self.list = QListWidget()
        self.list.setObjectName('PaletteList')
        self.list.itemActivated.connect(self._on_item_activated)
        layout.addWidget(self.list, 1)

        hint = QLabel('↑↓ pour naviguer · Entrée pour exécuter · Échap pour fermer')
        hint.setObjectName('PaletteHint')
        layout.addWidget(hint)

    # --- lifecycle -----------------------------------------------------------

    def refresh_and_show(self) -> None:
        """(Re)builds the static command list (views/state may have
        changed since the palette was last opened), clears any leftover
        text/error, centers over the main window, and shows with focus in
        the search field."""
        try:
            self._commands = build_commands(self.main_window)
        except Exception:
            logger.exception('Failed to build command palette commands')
            self._commands = []

        self.input.blockSignals(True)
        self.input.clear()
        self.input.blockSignals(False)
        self.error_label.hide()
        self._apply_filter('')

        self._center_on_parent()
        self.show()
        self.raise_()
        self.activateWindow()
        self.input.setFocus()

    def _center_on_parent(self) -> None:
        parent = self.main_window
        if parent is None:
            return
        try:
            geo = parent.geometry()
        except RuntimeError:
            return
        x = geo.x() + (geo.width() - self.width()) // 2
        y = geo.y() + (geo.height() - self.height()) // 3
        self.move(max(x, 0), max(y, 0))

    # --- filtering -------------------------------------------------------------

    def _on_text_changed(self, text: str) -> None:
        self.error_label.hide()
        self._apply_filter(text)

    def _apply_filter(self, text: str) -> None:
        self.list.clear()
        query = text.strip()

        kill_match = _KILL_PATTERN.match(query)
        if kill_match:
            pid = int(kill_match.group(1))
            item = QListWidgetItem(f'Tuer le processus PID {pid}')
            item.setData(Qt.UserRole, 'kill')
            item.setData(Qt.UserRole + 1, pid)
            self.list.addItem(item)
            self.list.setCurrentRow(0)
            return

        query_lower = query.lower()
        for command in self._commands:
            if not query_lower or self._matches(command, query_lower):
                item = QListWidgetItem(command.title)
                if command.subtitle:
                    item.setToolTip(command.subtitle)
                item.setData(Qt.UserRole, 'command')
                item.setData(Qt.UserRole + 1, command)
                self.list.addItem(item)

        if self.list.count():
            self.list.setCurrentRow(0)

    @staticmethod
    def _matches(command: Command, query_lower: str) -> bool:
        haystacks = [command.title.lower(), command.subtitle.lower()]
        haystacks.extend(k.lower() for k in command.keywords)
        return any(query_lower in h for h in haystacks)

    # --- keyboard handling -------------------------------------------------------

    def eventFilter(self, obj, event):
        if obj is self.input and event.type() == QEvent.KeyPress:
            key = event.key()
            if key == Qt.Key_Down:
                self._move_selection(1)
                return True
            if key == Qt.Key_Up:
                self._move_selection(-1)
                return True
            if key in (Qt.Key_Return, Qt.Key_Enter):
                self._run_selected()
                return True
            if key == Qt.Key_Escape:
                self.close()
                return True
        return super().eventFilter(obj, event)

    def _move_selection(self, delta: int) -> None:
        count = self.list.count()
        if not count:
            return
        row = self.list.currentRow()
        row = 0 if row == -1 else (row + delta) % count
        self.list.setCurrentRow(row)

    def _on_item_activated(self, item: QListWidgetItem) -> None:
        self._run_item(item)

    def _run_selected(self) -> None:
        item = self.list.currentItem() or self.list.item(0)
        if item is None:
            return
        self._run_item(item)

    def _run_item(self, item: QListWidgetItem) -> None:
        kind = item.data(Qt.UserRole)
        payload = item.data(Qt.UserRole + 1)
        if kind == 'command':
            self._run_command(payload)
        elif kind == 'kill':
            self._run_kill(payload)

    def _run_command(self, command: Command) -> None:
        self.close()
        try:
            if command.run is not None:
                command.run()
        except Exception:
            logger.exception("Command palette command failed: '%s'", command.title)

    # --- kill <pid> dynamic command ------------------------------------------------

    def _run_kill(self, pid: int) -> None:
        try:
            pid_int = validate_pid(pid)
        except ValueError as e:
            self.error_label.setText(str(e))
            self.error_label.show()
            return

        reply = QMessageBox.question(
            self, 'Confirmation',
            f'Tuer le processus PID {pid_int} ?',
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return

        if not privileged_actions_allowed():
            QMessageBox.warning(self, 'Daemon', degraded_message())
            return

        try:
            self.main_window.status.showMessage(f'Arrêt du processus PID {pid_int} en cours...')
            worker = FuncWorker(process_kill_pid, pid_int)
            worker.signals.finished.connect(self._on_kill_finished)
            self.main_window.pool.start(worker)
        except Exception:
            logger.exception('Failed to dispatch kill_pid(%s) from command palette', pid_int)
            return

        self.close()

    def _on_kill_finished(self, result) -> None:
        main_window = self.main_window
        if isinstance(result, Exception):
            logger.error('kill_pid dispatched from palette raised: %s', result)
            main_window.status.showMessage("Erreur lors de l'arrêt du processus", 6000)
            QMessageBox.warning(main_window, 'Erreur', f'Erreur inattendue: {result}')
            return

        if result.success:
            message = f'Processus {result.pid} ({result.name}) arrêté avec succès.'
            main_window.status.showMessage(message, 6000)
            QMessageBox.information(main_window, 'Processus arrêté', message)
        else:
            message = f"Échec de l'arrêt du processus : {result.error}"
            main_window.status.showMessage(message, 6000)
            QMessageBox.warning(main_window, 'Erreur', message)
