"""Centralized user-writable paths for the application.

All persisted configuration (theme preference, alert thresholds, latency
targets, window state, ...) lives under a single per-user directory so we
have one place that guarantees safe, non-fatal directory creation.

Windows: C:\\Users\\<user>\\.system_manager
Linux/macOS: /home/<user>/.system_manager

Bundled read-only assets (icons, images) for frozen (PyInstaller) builds
are resolved via ``get_resource_path`` — SQLite and user config are never
bundled; they are created on first run under the config directory.
"""
import os
import sys

APP_DIR_NAME = '.system_manager'


def get_resource_root() -> str:
    """Return the root that contains bundled ``resources/`` and ``ui/styles``.

    - Dev: repository root (parent of ``core/``).
    - Frozen (PyInstaller onedir/onefile): ``sys._MEIPASS`` (the ``_internal``
      folder in onedir layouts).
    """
    if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
        return sys._MEIPASS
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def get_resource_path(*parts: str) -> str:
    """Join ``parts`` under the bundled resource root."""
    return os.path.join(get_resource_root(), *parts)


def get_config_dir() -> str:
    """Return the per-user config directory, creating it if necessary.

    Uses os.makedirs(..., exist_ok=True) and never raises: on failure it
    falls back to a temp-like directory in the current working directory
    so the app can keep running without crashing.
    """
    path = os.path.join(os.path.expanduser('~'), APP_DIR_NAME)
    try:
        os.makedirs(path, exist_ok=True)
    except Exception:
        # Fallback: local ./.system_manager next to the app if the home
        # directory is not writable for any reason.
        path = os.path.join(os.getcwd(), APP_DIR_NAME)
        try:
            os.makedirs(path, exist_ok=True)
        except Exception:
            pass
    return path


def get_config_path(filename: str) -> str:
    """Return an absolute path for `filename` inside the config directory."""
    return os.path.join(get_config_dir(), filename)


def get_desktop_dir() -> str:
    """Return the user's Desktop folder, best-effort.

    Falls back to the home directory if "Desktop" doesn't exist (e.g. a
    localized/renamed folder such as "Bureau" on some systems, or a
    minimal environment without one). Never raises.
    """
    home = os.path.expanduser('~')
    path = os.path.join(home, 'Desktop')
    try:
        if os.path.isdir(path):
            return path
    except Exception:
        pass
    return home
