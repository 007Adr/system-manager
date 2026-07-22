"""Vue Terminal SSH multiplexé (sessions PTY en onglets)."""
from __future__ import annotations

from typing import Dict, Optional

from PySide6.QtCore import QTimer, Qt
from PySide6.QtGui import QFont, QTextCursor
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QFormLayout, QGroupBox, QLabel,
    QLineEdit, QSpinBox, QPushButton, QTabWidget, QPlainTextEdit,
    QSplitter, QMessageBox, QCheckBox,
)

from core.logging_config import get_logger
from modules.network.ssh_pty import SSHPtySession

logger = get_logger(__name__)

try:
    import pyte
except ImportError:  # pragma: no cover
    pyte = None  # type: ignore[assignment]


class _SessionPane(QWidget):
    """One interactive SSH session: output + input line + poll timer."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.session = SSHPtySession()
        self._screen = None
        self._stream = None
        if pyte is not None:
            try:
                self._screen = pyte.Screen(120, 40)
                self._stream = pyte.Stream(self._screen)
            except Exception:
                self._screen = None
                self._stream = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        font = QFont('Consolas')
        font.setStyleHint(QFont.Monospace)
        font.setPointSize(10)
        self.output.setFont(font)
        layout.addWidget(self.output, 1)

        row = QHBoxLayout()
        self.input = QLineEdit()
        self.input.setPlaceholderText('Commande… (Entrée pour envoyer)')
        self.input.returnPressed.connect(self._on_send)
        row.addWidget(self.input, 1)
        send_btn = QPushButton('Envoyer')
        send_btn.clicked.connect(self._on_send)
        row.addWidget(send_btn)
        layout.addLayout(row)

        self._timer = QTimer(self)
        self._timer.setInterval(80)
        self._timer.timeout.connect(self._poll_recv)

    def start_polling(self) -> None:
        self._timer.start()

    def stop_polling(self) -> None:
        self._timer.stop()

    def connect_session(self, host, port, user, password) -> bool:
        ok = self.session.connect(host, port, user, password)
        if ok:
            self.start_polling()
            self.output.appendPlainText(f'--- Connecté à {user}@{host}:{port} ---\n')
        else:
            self.output.appendPlainText(f'--- Échec: {self.session.last_error} ---\n')
        return ok

    def disconnect_session(self) -> None:
        self.stop_polling()
        self.session.close()
        self.output.appendPlainText('\n--- Déconnecté ---\n')

    def _on_send(self) -> None:
        text = self.input.text()
        if not text:
            return
        self.session.send(text + '\n')
        self.input.clear()

    def _poll_recv(self) -> None:
        if not self.session.connected:
            return
        data = self.session.recv(8192)
        if not data:
            return
        try:
            text = data.decode('utf-8', errors='replace')
        except Exception:
            text = repr(data)
        if self._stream is not None and self._screen is not None:
            try:
                self._stream.feed(text)
                rendered = '\n'.join(self._screen.display)
                self.output.setPlainText(rendered)
                self.output.moveCursor(QTextCursor.End)
                return
            except Exception:
                logger.debug('pyte feed failed', exc_info=True)
        self.output.moveCursor(QTextCursor.End)
        self.output.insertPlainText(text)
        self.output.moveCursor(QTextCursor.End)

    def shutdown(self) -> None:
        self.disconnect_session()


class TerminalMuxView(QWidget):
    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._panes: Dict[int, _SessionPane] = {}

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel('<b>Console Interactive</b>'))

        info = QLabel(
            "Terminal en temps réel (PTY) équivalent à PuTTY."
        )
        info.setWordWrap(True)
        info.setStyleSheet('color: #94A3B8;')
        layout.addWidget(info)

        conn = QGroupBox('Connexion')
        form = QFormLayout(conn)
        self.host_input = QLineEdit()
        self.host_input.setPlaceholderText('192.168.1.10')
        form.addRow('Hôte:', self.host_input)
        self.port_input = QSpinBox()
        self.port_input.setRange(1, 65535)
        self.port_input.setValue(22)
        form.addRow('Port:', self.port_input)
        self.user_input = QLineEdit()
        form.addRow("Nom d'utilisateur:", self.user_input)
        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.Password)
        form.addRow('Mot de passe:', self.password_input)
        self.split_check = QCheckBox('Diviser en 2 panneaux')
        form.addRow('', self.split_check)

        btn_row = QHBoxLayout()
        self.connect_btn = QPushButton('Connecter')
        self.connect_btn.clicked.connect(self._on_connect)
        btn_row.addWidget(self.connect_btn)
        self.disconnect_btn = QPushButton('Déconnecter')
        self.disconnect_btn.clicked.connect(self._on_disconnect)
        btn_row.addWidget(self.disconnect_btn)
        btn_row.addStretch()
        form.addRow(btn_row)
        layout.addWidget(conn)

        self.tabs = QTabWidget()
        self.tabs.setTabsClosable(True)
        self.tabs.tabCloseRequested.connect(self._on_close_tab)
        layout.addWidget(self.tabs, 1)

    def _on_connect(self) -> None:
        host = self.host_input.text().strip()
        user = self.user_input.text().strip()
        password = self.password_input.text()
        port = self.port_input.value()
        if not host or not user:
            QMessageBox.warning(self, 'Connexion', "Hôte et nom d'utilisateur requis.")
            return

        if self.split_check.isChecked():
            splitter = QSplitter(Qt.Horizontal)
            pane_a = _SessionPane()
            pane_b = _SessionPane()
            splitter.addWidget(pane_a)
            splitter.addWidget(pane_b)
            ok_a = pane_a.connect_session(host, port, user, password)
            # Second pane shares same credentials; user can reconnect independently later
            ok_b = pane_b.connect_session(host, port, user, password)
            title = f'{user}@{host} (×2)'
            idx = self.tabs.addTab(splitter, title)
            self._panes[idx] = pane_a  # primary for disconnect helper
            # Keep refs on the splitter
            splitter._sm_panes = (pane_a, pane_b)  # type: ignore[attr-defined]
            if not (ok_a or ok_b):
                QMessageBox.warning(self, 'Connexion', pane_a.session.last_error or 'Échec')
            return

        pane = _SessionPane()
        ok = pane.connect_session(host, port, user, password)
        title = f'{user}@{host}:{port}'
        idx = self.tabs.addTab(pane, title)
        self.tabs.setCurrentIndex(idx)
        self._panes[idx] = pane
        if not ok:
            QMessageBox.warning(self, 'Connexion', pane.session.last_error or 'Échec')

    def _iter_panes_for_tab(self, index: int):
        widget = self.tabs.widget(index)
        if widget is None:
            return
        panes = getattr(widget, '_sm_panes', None)
        if panes:
            for p in panes:
                yield p
            return
        if isinstance(widget, _SessionPane):
            yield widget

    def _on_disconnect(self) -> None:
        idx = self.tabs.currentIndex()
        if idx < 0:
            return
        for pane in self._iter_panes_for_tab(idx):
            pane.disconnect_session()

    def _on_close_tab(self, index: int) -> None:
        for pane in self._iter_panes_for_tab(index):
            pane.shutdown()
        self.tabs.removeTab(index)
        self._panes.pop(index, None)

    def shutdown(self) -> None:
        for i in range(self.tabs.count()):
            for pane in self._iter_panes_for_tab(i):
                pane.shutdown()
