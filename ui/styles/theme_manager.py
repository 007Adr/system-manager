"""Dark / light theme manager.

Applies a Fusion QPalette + QSS stylesheet to the whole QApplication and
persists the user's choice under the shared ~/.system_manager config
directory (see core.paths). Dark is the default, modern look.
"""
import json
import logging
import os

from PySide6.QtGui import QPalette, QColor
from PySide6.QtWidgets import QApplication

from core.paths import get_config_path

logger = logging.getLogger('system_manager.ui.theme')

_STYLES_DIR = os.path.dirname(__file__)
_SETTINGS_FILE = get_config_path('ui_settings.json')

VALID_THEMES = ('dark', 'light')
DEFAULT_THEME = 'dark'


def _read_qss(filename: str) -> str:
    path = os.path.join(_STYLES_DIR, filename)
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return f.read()
    except Exception:
        logger.debug('Could not read stylesheet %s', path, exc_info=True)
        return ''


def load_saved_theme() -> str:
    """Read the last applied theme; falls back to DEFAULT_THEME, never raises."""
    try:
        if os.path.exists(_SETTINGS_FILE):
            with open(_SETTINGS_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
                theme = data.get('theme')
                if theme in VALID_THEMES:
                    return theme
    except Exception:
        logger.debug('Could not load saved theme', exc_info=True)
    return DEFAULT_THEME


def save_theme(theme: str) -> None:
    if theme not in VALID_THEMES:
        return
    try:
        with open(_SETTINGS_FILE, 'w', encoding='utf-8') as f:
            json.dump({'theme': theme}, f)
    except Exception:
        logger.debug('Could not persist theme choice', exc_info=True)


def _dark_palette() -> QPalette:
    """"Deep Space" palette: slate-900 background, slate-800 surfaces,
    cyan accent — matches ui/styles/dark.qss."""
    p = QPalette()
    p.setColor(QPalette.Window, QColor(0x0F, 0x17, 0x2A))
    p.setColor(QPalette.WindowText, QColor(0xE2, 0xE8, 0xF0))
    p.setColor(QPalette.Base, QColor(0x13, 0x1C, 0x2E))
    p.setColor(QPalette.AlternateBase, QColor(0x1E, 0x29, 0x3B))
    p.setColor(QPalette.ToolTipBase, QColor(0x1E, 0x29, 0x3B))
    p.setColor(QPalette.ToolTipText, QColor(0xE2, 0xE8, 0xF0))
    p.setColor(QPalette.Text, QColor(0xE2, 0xE8, 0xF0))
    p.setColor(QPalette.Button, QColor(0x1E, 0x29, 0x3B))
    p.setColor(QPalette.ButtonText, QColor(0xE2, 0xE8, 0xF0))
    p.setColor(QPalette.BrightText, QColor(0xF8, 0x71, 0x71))
    p.setColor(QPalette.Link, QColor(0x22, 0xD3, 0xEE))
    p.setColor(QPalette.Highlight, QColor(0x22, 0xD3, 0xEE))
    p.setColor(QPalette.HighlightedText, QColor(0x0F, 0x17, 0x2A))
    p.setColor(QPalette.Disabled, QPalette.Text, QColor(0x47, 0x55, 0x69))
    p.setColor(QPalette.Disabled, QPalette.ButtonText, QColor(0x47, 0x55, 0x69))
    p.setColor(QPalette.Disabled, QPalette.WindowText, QColor(0x47, 0x55, 0x69))
    return p


def _light_palette() -> QPalette:
    p = QPalette()
    p.setColor(QPalette.Window, QColor(245, 246, 248))
    p.setColor(QPalette.WindowText, QColor(30, 30, 30))
    p.setColor(QPalette.Base, QColor(255, 255, 255))
    p.setColor(QPalette.AlternateBase, QColor(238, 239, 242))
    p.setColor(QPalette.ToolTipBase, QColor(255, 255, 225))
    p.setColor(QPalette.ToolTipText, QColor(30, 30, 30))
    p.setColor(QPalette.Text, QColor(30, 30, 30))
    p.setColor(QPalette.Button, QColor(236, 237, 240))
    p.setColor(QPalette.ButtonText, QColor(30, 30, 30))
    p.setColor(QPalette.BrightText, QColor(200, 0, 0))
    p.setColor(QPalette.Link, QColor(37, 99, 235))
    p.setColor(QPalette.Highlight, QColor(47, 111, 237))
    p.setColor(QPalette.HighlightedText, QColor(255, 255, 255))
    p.setColor(QPalette.Disabled, QPalette.Text, QColor(160, 160, 160))
    p.setColor(QPalette.Disabled, QPalette.ButtonText, QColor(160, 160, 160))
    p.setColor(QPalette.Disabled, QPalette.WindowText, QColor(160, 160, 160))
    return p


def apply_theme(app: QApplication, theme_name: str = DEFAULT_THEME) -> str:
    """Apply `theme_name` ('dark' or 'light') to the whole app and persist it.

    Returns the theme actually applied (falls back to DEFAULT_THEME on an
    invalid name).
    """
    if theme_name not in VALID_THEMES:
        theme_name = DEFAULT_THEME

    try:
        app.setStyle('Fusion')
    except Exception:
        logger.debug('Fusion style unavailable, keeping platform default', exc_info=True)

    app.setPalette(_dark_palette() if theme_name == 'dark' else _light_palette())

    stylesheet = _read_qss('stylesheet.qss') + '\n' + _read_qss(f'{theme_name}.qss')
    app.setStyleSheet(stylesheet)

    save_theme(theme_name)
    return theme_name


def toggle_theme(app: QApplication, current_theme: str) -> str:
    """Flip between dark/light and apply the new theme."""
    new_theme = 'light' if current_theme == 'dark' else 'dark'
    return apply_theme(app, new_theme)
