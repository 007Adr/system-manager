"""Picture-in-Picture mini widget: a tiny always-on-top card showing live
CPU load and network latency/jitter, so the operator can keep an eye on
system health while `MainWindow` is hidden.

Sampling is deliberately cheap and thread-safe for the GUI thread:
- CPU% comes from ``psutil.cpu_percent(interval=None)``, a non-blocking
  call that reports the delta since the last call (no sleeping).
- Latency/jitter is read from the already-running background ping
  monitor (:func:`modules.network.latency.get_default_monitor`) — this
  widget never spawns its own ping subprocess.

Both are safe to call straight from a ``QTimer`` tick without a
``FuncWorker``.
"""
from __future__ import annotations

import json
import os
from typing import Optional

import psutil
from PySide6.QtCore import QPoint, Qt, QTimer, Signal
from PySide6.QtWidgets import QApplication, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from core.logging_config import get_logger
from core.paths import get_config_path
from modules.network.latency import get_default_monitor

logger = get_logger(__name__)

_CONFIG_FILE = get_config_path('pip_widget.json')

_WIDTH = 220
_HEIGHT = 90


def _load_position() -> Optional[QPoint]:
    try:
        if os.path.exists(_CONFIG_FILE):
            with open(_CONFIG_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
                x, y = data.get('x'), data.get('y')
                if isinstance(x, int) and isinstance(y, int):
                    return QPoint(x, y)
    except Exception:
        logger.debug('Could not load PiP widget position', exc_info=True)
    return None


def _save_position(pos: QPoint) -> None:
    try:
        with open(_CONFIG_FILE, 'w', encoding='utf-8') as f:
            json.dump({'x': pos.x(), 'y': pos.y()}, f)
    except Exception:
        logger.debug('Could not persist PiP widget position', exc_info=True)


class PipWidget(QWidget):
    """Frameless, always-on-top mini dashboard (CPU% + network latency).

    Emits :attr:`restore_requested` when the user asks to go back to the
    full `MainWindow` (close button or double-click), instead of reaching
    back into `MainWindow` directly, keeping this widget self-contained.
    """

    restore_requested = Signal()

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setWindowFlags(Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint | Qt.Tool)
        self.setAttribute(Qt.WA_TranslucentBackground, True)
        self.setFixedSize(_WIDTH, _HEIGHT)
        self.setMinimumSize(_WIDTH, _HEIGHT)

        self._drag_offset: Optional[QPoint] = None

        self._build_ui()
        self._restore_position()

        self._timer = QTimer(self)
        self._timer.setInterval(1000)
        self._timer.timeout.connect(self._refresh)
        self._timer.start()
        self._refresh()

    # --- UI ---------------------------------------------------------------

    def _build_ui(self) -> None:
        # Inline "Deep Space" styling (same palette as ui/styles/dark.qss)
        # kept self-contained so this widget looks right even if the
        # global QSS never loaded for some reason.
        self.setStyleSheet(
            """
            QWidget#pipCard {
                background-color: #0F172A;
                border: 1px solid #293548;
                border-radius: 12px;
            }
            QLabel#pipTitle {
                color: #94A3B8;
                font-size: 11px;
                font-weight: 600;
            }
            QLabel#pipMetric {
                color: #E2E8F0;
                font-size: 16px;
                font-weight: 700;
            }
            QPushButton#pipClose {
                background-color: transparent;
                border: none;
                color: #94A3B8;
                font-size: 13px;
                font-weight: 700;
                padding: 0px;
            }
            QPushButton#pipClose:hover {
                color: #F87171;
            }
            """
        )
        self.setObjectName('pipCard')

        outer = QVBoxLayout(self)
        outer.setContentsMargins(10, 8, 8, 8)
        outer.setSpacing(4)

        header = QHBoxLayout()
        title = QLabel('System Manager · PiP')
        title.setObjectName('pipTitle')
        header.addWidget(title)
        header.addStretch()
        close_btn = QPushButton('✕')
        close_btn.setObjectName('pipClose')
        close_btn.setFixedSize(18, 18)
        close_btn.setCursor(Qt.PointingHandCursor)
        close_btn.setToolTip('Restaurer la fenêtre principale')
        close_btn.clicked.connect(self._request_restore)
        header.addWidget(close_btn)
        outer.addLayout(header)

        self.cpu_label = QLabel('CPU: --%')
        self.cpu_label.setObjectName('pipMetric')
        outer.addWidget(self.cpu_label)

        self.latency_label = QLabel('Latence: -- ms')
        self.latency_label.setObjectName('pipMetric')
        outer.addWidget(self.latency_label)

        outer.addStretch()

    # --- live sampling ------------------------------------------------------

    def _refresh(self) -> None:
        try:
            cpu = psutil.cpu_percent(interval=None)
            self.cpu_label.setText(f'CPU: {cpu:.0f}%')
        except Exception:
            logger.debug('PiP widget: CPU sampling failed', exc_info=True)
            self.cpu_label.setText('CPU: N/A')

        try:
            monitor = get_default_monitor()
            targets = monitor.list_targets()
            if not targets:
                self.latency_label.setText('Latence: N/A')
            else:
                avg, jitter, _loss = monitor.get_stats(targets[0])
                if avg is None:
                    self.latency_label.setText('Latence: N/A')
                else:
                    self.latency_label.setText(f'Latence: {avg:.0f} ms (±{jitter:.0f})')
        except Exception:
            logger.debug('PiP widget: latency read failed', exc_info=True)
            self.latency_label.setText('Latence: N/A')

    # --- position persistence -----------------------------------------------

    def _restore_position(self) -> None:
        pos = _load_position()
        screen_geo = None
        try:
            screen = self.screen() or QApplication.primaryScreen()
            if screen is not None:
                screen_geo = screen.availableGeometry()
        except Exception:
            screen_geo = None

        if pos is None:
            if screen_geo is not None:
                # Default to the top-right corner, out of the way.
                pos = QPoint(screen_geo.right() - _WIDTH - 24, screen_geo.top() + 24)
            else:
                pos = QPoint(100, 100)

        pos = self._clamp_to_screen(pos, screen_geo)
        self.move(pos)

    def _clamp_to_screen(self, pos: QPoint, screen_geo) -> QPoint:
        if screen_geo is None:
            return pos
        x = min(max(pos.x(), screen_geo.left()), max(screen_geo.left(), screen_geo.right() - _WIDTH))
        y = min(max(pos.y(), screen_geo.top()), max(screen_geo.top(), screen_geo.bottom() - _HEIGHT))
        return QPoint(x, y)

    def _persist_current_position(self) -> None:
        try:
            _save_position(self.pos())
        except Exception:
            logger.debug('Could not save PiP widget position on move/close', exc_info=True)

    # --- dragging -------------------------------------------------------------

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.LeftButton:
            self._drag_offset = event.globalPosition().toPoint() - self.pos()
            event.accept()
        else:
            super().mousePressEvent(event)

    def mouseMoveEvent(self, event) -> None:
        if self._drag_offset is not None and event.buttons() & Qt.LeftButton:
            self.move(event.globalPosition().toPoint() - self._drag_offset)
            event.accept()
        else:
            super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event) -> None:
        if event.button() == Qt.LeftButton and self._drag_offset is not None:
            self._drag_offset = None
            self._persist_current_position()
        super().mouseReleaseEvent(event)

    def mouseDoubleClickEvent(self, event) -> None:
        if event.button() == Qt.LeftButton:
            self._request_restore()
        super().mouseDoubleClickEvent(event)

    # --- restore / close -----------------------------------------------------

    def _request_restore(self) -> None:
        self._persist_current_position()
        self.restore_requested.emit()

    def closeEvent(self, event) -> None:
        try:
            self._timer.stop()
        except Exception:
            pass
        self._persist_current_position()
        super().closeEvent(event)
