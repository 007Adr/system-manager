"""Central read-only / kiosk guard for destructive actions."""
from __future__ import annotations

import hashlib
import json
import os
from typing import Optional

from core.logging_config import get_logger
from core.paths import get_config_path

logger = get_logger(__name__)

_SETTINGS_FILE = get_config_path("readonly.json")
_READ_ONLY_MESSAGE = (
    'Mode lecture seule actif : action destructive refusée. '
    'Désactivez le mode lecture seule depuis le menu Sécurité.'
)


class DestructiveBlockedError(PermissionError):
    def __init__(self, message: str = _READ_ONLY_MESSAGE):
        super().__init__(message)
        self.message = message


def _hash_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def _load_state() -> dict:
    try:
        if os.path.exists(_SETTINGS_FILE):
            with open(_SETTINGS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return data
    except Exception:
        logger.debug("Could not load readonly state", exc_info=True)
    return {"enabled": False, "password_hash": None}


def _save_state(state: dict) -> None:
    try:
        with open(_SETTINGS_FILE, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
    except Exception:
        logger.debug("Could not persist readonly state", exc_info=True)


def is_read_only() -> bool:
    return bool(_load_state().get("enabled"))


def enable_read_only(password: str) -> None:
    if not password or not str(password).strip():
        raise ValueError("Un mot de passe non vide est requis pour activer le mode lecture seule.")
    _save_state({"enabled": True, "password_hash": _hash_password(str(password))})
    logger.info("Read-only mode enabled")


def disable_read_only(password: str) -> bool:
    state = _load_state()
    if not state.get("enabled"):
        return True
    expected = state.get("password_hash")
    if not expected or _hash_password(str(password or "")) != expected:
        logger.warning("Failed attempt to disable read-only mode (bad password)")
        return False
    _save_state({"enabled": False, "password_hash": None})
    logger.info("Read-only mode disabled")
    return True


def verify_read_only_password(password: str) -> bool:
    expected = _load_state().get("password_hash")
    if not expected:
        return False
    return _hash_password(str(password or "")) == expected


def _profile_allows_destructive() -> bool:
    try:
        from core.profiles import current_profile_allows_destructive
        return bool(current_profile_allows_destructive())
    except Exception:
        return True


def is_destructive_allowed() -> bool:
    if is_read_only():
        return False
    return _profile_allows_destructive()


def check_destructive_allowed(action: Optional[str] = None) -> None:
    if is_read_only():
        logger.info("Blocked destructive action %s: read-only mode", action or "?")
        raise DestructiveBlockedError(_READ_ONLY_MESSAGE)
    if not _profile_allows_destructive():
        msg = (
            "Le profil actif n'autorise pas les actions destructives. "
            "Passez sur un profil SysAdmin/Infra ou Complet."
        )
        logger.info("Blocked destructive action %s: profile policy", action or "?")
        raise DestructiveBlockedError(msg)
