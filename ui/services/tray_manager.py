"""System tray integration: minimize-to-tray + native toast notifications.

Wraps QSystemTrayIcon behind a small, defensive API so the rest of the app
never has to worry about platforms/desktops where a tray is unavailable
(some Linux window managers report `isSystemTrayAvailable() == False`).
"""
import logging
import os

from PySide6.QtCore import QObject, Signal
from PySide6.QtGui import QIcon, QPixmap, QPainter, QColor, QFont
from PySide6.QtWidgets import QSystemTrayIcon, QMenu, QApplication
from PySide6.QtCore import Qt

from core.paths import get_resource_path

logger = logging.getLogger('system_manager.ui.tray')

_ICON_CANDIDATES = (
    get_resource_path('resources', 'icons', 'app_icon.png'),
    get_resource_path('resources', 'icons', 'app_icon.ico'),
    # Fallbacks when launched with cwd = project / onedir root
    os.path.join('resources', 'icons', 'app_icon.png'),
    os.path.join('resources', 'icons', 'app_icon.ico'),
)


def _build_fallback_icon() -> QIcon:
    """Draw a simple 'SM' badge icon so the tray always has something to show,
    even before/without a bundled resources/icons/app_icon.* asset."""
    size = 64
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    try:
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setBrush(QColor('#2f6fed'))
        painter.setPen(Qt.NoPen)
        painter.drawEllipse(2, 2, size - 4, size - 4)
        painter.setPen(QColor('white'))
        font = QFont('Segoe UI', 22, QFont.Bold)
        painter.setFont(font)
        painter.drawText(pixmap.rect(), Qt.AlignCenter, 'SM')
    finally:
        painter.end()
    return QIcon(pixmap)


def load_app_icon() -> QIcon:
    """Load the bundled app icon, or draw a simple fallback badge.

    Shared by the tray icon and the main window title-bar icon so both
    stay consistent even before/without a resources/icons/app_icon.* asset.
    """
    for candidate in _ICON_CANDIDATES:
        if os.path.exists(candidate):
            icon = QIcon(candidate)
            if not icon.isNull():
                return icon
    return _build_fallback_icon()


class TrayManager(QObject):
    """Manages the QSystemTrayIcon lifecycle and exposes simple Qt signals."""

    show_requested = Signal()
    quit_requested = Signal()

    LEVEL_TO_ICON = {
        'info': QSystemTrayIcon.Information,
        'warning': QSystemTrayIcon.Warning,
        'critical': QSystemTrayIcon.Critical,
    }

    def __init__(self, app_name: str = 'System Manager', parent=None):
        super().__init__(parent)
        self.app_name = app_name
        self.available = QSystemTrayIcon.isSystemTrayAvailable()
        self.tray_icon: QSystemTrayIcon = None

        if not self.available:
            logger.warning('System tray unavailable on this desktop environment; running without it.')
            return

        icon = load_app_icon()
        self.tray_icon = QSystemTrayIcon(icon)
        self.tray_icon.setToolTip(app_name)

        menu = QMenu()
        show_action = menu.addAction('Afficher la fenêtre')
        show_action.triggered.connect(self.show_requested.emit)
        menu.addSeparator()
        quit_action = menu.addAction('Quitter')
        quit_action.triggered.connect(self.quit_requested.emit)

        self.tray_icon.setContextMenu(menu)
        self.tray_icon.activated.connect(self._on_activated)
        self.tray_icon.show()

    def _on_activated(self, reason):
        if reason in (QSystemTrayIcon.Trigger, QSystemTrayIcon.DoubleClick):
            self.show_requested.emit()

    def notify(self, title: str, message: str, level: str = 'info', msecs: int = 6000):
        """Show a native toast/popup. No-op (logged) if tray is unavailable."""
        if not self.available or self.tray_icon is None:
            logger.info('[tray unavailable] %s: %s', title, message)
            return
        icon = self.LEVEL_TO_ICON.get(level, QSystemTrayIcon.Information)
        try:
            self.tray_icon.showMessage(title, message, icon, msecs)
        except Exception:
            logger.exception('Failed to show tray notification')

    def shutdown(self):
        if self.tray_icon is not None:
            try:
                self.tray_icon.hide()
            except Exception:
                pass
