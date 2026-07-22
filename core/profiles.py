"""Role profiles that gate visible sidebar views and destructive actions.

Three named profiles:

* ``database`` — « Base de Données » (Jasir): limited to dashboard,
  storage, performance, incidents; no destructive actions.
* ``sysadmin`` — « SysAdmin/Infra » (Ilyes / Raphael): full view set,
  destructive actions allowed (still composed with read-only guard).
* ``complet`` — « Complet »: every view + destructive (same as sysadmin
  for actions; kept distinct so UI can label it clearly).

Active profile key is persisted in ``~/.system_manager/profile.json``.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from core.logging_config import get_logger
from core.paths import get_config_path

logger = get_logger(__name__)

_SETTINGS_FILE = get_config_path('profile.json')

PROFILE_DATABASE = 'database'
PROFILE_SYSADMIN = 'sysadmin'
PROFILE_COMPLET = 'complet'

_ALL_VIEWS = [
    'dashboard',
    'command_center',
    'storage',
    'network',
    'routing',
    'security',
    'infrastructure',
    'hypervisor',
    'performance',
    'incidents',
    'deployment',
    'automation',
    'copilot',
]


@dataclass(frozen=True)
class Profile:
    key: str
    label: str
    description: str
    allowed_views: Tuple[str, ...]
    allow_destructive: bool


PROFILES: Dict[str, Profile] = {
    PROFILE_DATABASE: Profile(
        key=PROFILE_DATABASE,
        label='Base de Données',
        description='Profil Jasir — vues limitées (dashboard, stockage, perfs, historique).',
        allowed_views=('dashboard', 'storage', 'performance', 'incidents'),
        allow_destructive=False,
    ),
    PROFILE_SYSADMIN: Profile(
        key=PROFILE_SYSADMIN,
        label='SysAdmin / Infra',
        description='Profil Ilyes / Raphael — accès complet, actions destructives autorisées.',
        allowed_views=tuple(_ALL_VIEWS),
        allow_destructive=True,
    ),
    PROFILE_COMPLET: Profile(
        key=PROFILE_COMPLET,
        label='Complet',
        description='Accès total à toutes les vues et actions (superviseur).',
        allowed_views=tuple(_ALL_VIEWS),
        allow_destructive=True,
    ),
}

DEFAULT_PROFILE = PROFILE_COMPLET


def list_profiles() -> List[Profile]:
    return [PROFILES[k] for k in (PROFILE_DATABASE, PROFILE_SYSADMIN, PROFILE_COMPLET)]


def get_profile(key: Optional[str] = None) -> Profile:
    """Return the profile for ``key``, or the currently active one."""
    if key is None:
        key = get_active_profile_key()
    return PROFILES.get(key, PROFILES[DEFAULT_PROFILE])


def get_active_profile_key() -> str:
    try:
        if os.path.exists(_SETTINGS_FILE):
            with open(_SETTINGS_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
            key = (data or {}).get('profile')
            if key in PROFILES:
                return key
    except Exception:
        logger.debug('Could not load active profile', exc_info=True)
    return DEFAULT_PROFILE


def set_active_profile(key: str) -> Profile:
    """Persist and return the profile identified by ``key``.

    Raises:
        ValueError: if ``key`` is unknown.
    """
    if key not in PROFILES:
        raise ValueError(f'Profil inconnu: {key!r}')
    try:
        with open(_SETTINGS_FILE, 'w', encoding='utf-8') as f:
            json.dump({'profile': key}, f, indent=2)
    except Exception:
        logger.debug('Could not persist active profile', exc_info=True)
    logger.info('Active profile set to %s', key)
    return PROFILES[key]


def current_profile_allows_destructive() -> bool:
    return bool(get_profile().allow_destructive)


def is_view_allowed(view_key: str, profile_key: Optional[str] = None) -> bool:
    profile = get_profile(profile_key)
    return view_key in profile.allowed_views


def allowed_views(profile_key: Optional[str] = None) -> Tuple[str, ...]:
    return get_profile(profile_key).allowed_views
