"""Resolve special user folders across OS and locales.

- Windows: use SHGetFolderPathW (CSIDL) via ctypes when available.
- Linux: parse ~/.config/user-dirs.dirs (XDG) and fall back to defaults.
- Fallback heuristics: search common folder names under the user home.
"""
from dataclasses import dataclass
import os
import sys
import ctypes
from ctypes import wintypes
import logging
from typing import Optional, Dict

from modules.filesystem.user_profile import UserProfile
from utils.cache_manager import cached

logger = logging.getLogger('system_manager.path_resolver')


# CSIDL constants for SHGetFolderPath
CSIDL_DESKTOP = 0x0000
CSIDL_PERSONAL = 0x0005        # My Documents
CSIDL_MYDOCUMENTS = CSIDL_PERSONAL
CSIDL_FAVORITES = 0x0006
CSIDL_COMMON_DOCUMENTS = 0x002e
CSIDL_APPDATA = 0x001a
CSIDL_LOCAL_APPDATA = 0x001c


def _sh_get_folder_path(csidl: int) -> Optional[str]:
    try:
        buf = ctypes.create_unicode_buffer(wintypes.MAX_PATH)
        # SHGetFolderPathW(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, LPWSTR pszPath)
        sh = ctypes.windll.shell32.SHGetFolderPathW
        res = sh(0, csidl, 0, 0, buf)
        if res == 0:
            return buf.value
    except Exception as e:
        logger.debug('SHGetFolderPathW failed: %s', e)
    return None


def _parse_xdg_user_dirs(home: str) -> Dict[str, str]:
    cfg = os.path.join(home, '.config', 'user-dirs.dirs')
    paths: Dict[str, str] = {}
    if os.path.exists(cfg):
        try:
            with open(cfg, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    if '=' in line:
                        key, val = line.split('=', 1)
                        key = key.strip()
                        val = val.strip().strip('"')
                        # replace $HOME
                        val = val.replace('$HOME', home)
                        paths[key] = val
        except Exception as e:
            logger.debug('Failed reading XDG user dirs: %s', e)
    return paths


def _heuristic_search(home: str) -> Dict[str, str]:
    # Look for common folder names in the home directory
    candidates = {
        'desktop': ['Desktop', 'Bureau'],
        'downloads': ['Downloads', 'Téléchargements'],
        'documents': ['Documents', 'Documents partagés']
    }
    found: Dict[str, str] = {}
    try:
        entries = os.listdir(home)
    except Exception:
        entries = []
    for key, names in candidates.items():
        for name in names:
            if name in entries:
                found[key] = os.path.join(home, name)
                break
    return found


@cached(ttl=60)
def resolve_user_paths() -> UserProfile:
    """Resolve paths for current active user and return UserProfile dataclass.

    Cached for 60s by default. Use cached decorator or call underlying functions for fresh values.
    """
    home = os.path.expanduser('~')
    username = os.path.basename(home.rstrip(os.sep))

    desktop = downloads = documents = None

    if sys.platform.startswith('win'):
        # Try SHGetFolderPath for standard locations
        try:
            desktop = _sh_get_folder_path(CSIDL_DESKTOP)
            documents = _sh_get_folder_path(CSIDL_PERSONAL)
            # Downloads has no CSIDL legacy constant; try known folder fallback
            # Common Downloads path under user profile
            if desktop and documents is None:
                documents = os.path.join(home, 'Documents')
            downloads = os.path.join(home, 'Downloads')
            # Validate existence
            if downloads and not os.path.exists(downloads):
                downloads = None
        except Exception:
            logger.debug('Exception while resolving Windows folders', exc_info=True)

    elif sys.platform.startswith('linux'):
        # XDG user dirs
        try:
            xdg = _parse_xdg_user_dirs(home)
            desktop = xdg.get('XDG_DESKTOP_DIR') or xdg.get('XDG_DESKTOP')
            downloads = xdg.get('XDG_DOWNLOAD_DIR') or xdg.get('XDG_DOWNLOADS')
            documents = xdg.get('XDG_DOCUMENTS_DIR') or xdg.get('XDG_DOCUMENTS')
            # ensure expansion
            for key in ('desktop', 'downloads', 'documents'):
                val = locals().get(key)
                if val and val.startswith('"') and val.endswith('"'):
                    locals()[key] = val.strip('"')
            # fallback to defaults if none
            if not desktop:
                desktop = os.path.join(home, 'Desktop')
            if not downloads:
                downloads = os.path.join(home, 'Downloads')
            if not documents:
                documents = os.path.join(home, 'Documents')
        except Exception:
            logger.debug('Exception while parsing XDG user dirs', exc_info=True)

    # Final heuristics if any path still missing
    heur = _heuristic_search(home)
    desktop = desktop or heur.get('desktop') or os.path.join(home, 'Desktop')
    downloads = downloads or heur.get('downloads') or os.path.join(home, 'Downloads')
    documents = documents or heur.get('documents') or os.path.join(home, 'Documents')

    # Normalize to absolute paths
    desktop = os.path.abspath(os.path.expanduser(desktop)) if desktop else None
    downloads = os.path.abspath(os.path.expanduser(downloads)) if downloads else None
    documents = os.path.abspath(os.path.expanduser(documents)) if documents else None

    # Determine admin status
    is_admin = False
    try:
        if sys.platform.startswith('win'):
            is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        else:
            is_admin = (os.geteuid() == 0)
    except Exception:
        is_admin = False

    profile = UserProfile(
        username=username,
        home_path=home,
        desktop_path=desktop,
        downloads_path=downloads,
        documents_path=documents,
        is_admin=is_admin
    )

    return profile
