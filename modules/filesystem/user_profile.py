"""User profile helpers: username, home path, admin status."""
from dataclasses import dataclass
import getpass
import os
import sys
import ctypes
import logging

logger = logging.getLogger('system_manager.user_profile')


@dataclass
class UserProfile:
    username: str
    home_path: str
    desktop_path: str | None = None
    downloads_path: str | None = None
    documents_path: str | None = None
    is_admin: bool = False


def get_active_username() -> str:
    try:
        return getpass.getuser()
    except Exception:
        try:
            return os.environ.get('USERNAME') or os.environ.get('USER') or 'unknown'
        except Exception:
            return 'unknown'


def get_home_path() -> str:
    return os.path.expanduser('~')


def is_admin() -> bool:
    try:
        if sys.platform.startswith('win'):
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        else:
            return os.geteuid() == 0
    except Exception as e:
        logger.debug('is_admin check failed: %s', e)
        return False
