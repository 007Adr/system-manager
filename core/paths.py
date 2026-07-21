"""Centralized user-writable paths for the application.

All persisted configuration (theme preference, alert thresholds, latency
targets, window state, ...) lives under a single per-user directory so we
have one place that guarantees safe, non-fatal directory creation.

Windows: C:\\Users\\<user>\\.system_manager
Linux/macOS: /home/<user>/.system_manager
"""
import os

APP_DIR_NAME = '.system_manager'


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
