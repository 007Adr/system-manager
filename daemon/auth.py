"""Daemon token authentication and path helpers."""
from __future__ import annotations

import os
import secrets
import stat
from typing import Optional

from core.paths import get_config_dir, get_config_path
from daemon.protocol import AUTH_FAILED, AUTH_REQUIRED, RpcError

TOKEN_FILENAME = 'daemon.token'
RUN_DIR_NAME = 'run'
UNIX_SOCK_NAME = 'daemon.sock'
WINDOWS_PIPE_NAME = r'\\.\pipe\system-manager-daemon'


def get_run_dir() -> str:
    path = os.path.join(get_config_dir(), RUN_DIR_NAME)
    os.makedirs(path, exist_ok=True)
    return path


def get_unix_socket_path() -> str:
    return os.path.join(get_run_dir(), UNIX_SOCK_NAME)


def get_windows_pipe_name() -> str:
    return WINDOWS_PIPE_NAME


def get_token_path() -> str:
    return get_config_path(TOKEN_FILENAME)


def generate_token() -> str:
    return secrets.token_urlsafe(32)


def write_token(token: str) -> str:
    """Write token file with restrictive permissions (0600 on POSIX)."""
    path = get_token_path()
    # Avoid leaving an old world-readable file when overwriting.
    try:
        if os.path.exists(path):
            os.remove(path)
    except OSError:
        pass
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        os.write(fd, token.encode('utf-8'))
    finally:
        os.close(fd)
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    return path


def read_token() -> Optional[str]:
    path = get_token_path()
    try:
        with open(path, 'r', encoding='utf-8') as fh:
            value = fh.read().strip()
        return value or None
    except OSError:
        return None


def clear_token() -> None:
    try:
        os.remove(get_token_path())
    except OSError:
        pass


class TokenAuthenticator:
    """Validates Bearer tokens issued at daemon start."""

    def __init__(self, token: Optional[str] = None, *, persist: bool = True):
        """Create an authenticator.

        ``persist=True`` (default) writes the token to the shared
        ``daemon.token`` file so GUI clients can authenticate. Smoke /
        unit tests that spin up a short-lived in-process server MUST
        pass ``persist=False`` so they do not overwrite a live daemon's
        token and break IPC for the rest of the session.
        """
        self.token = token or generate_token()
        if persist:
            write_token(self.token)

    def require(self, presented: Optional[str]) -> None:
        if not presented:
            raise RpcError(AUTH_REQUIRED, 'Authorization Bearer token required')
        if not secrets.compare_digest(presented, self.token):
            raise RpcError(AUTH_FAILED, 'Invalid token')

    # --- Phase 4 RBAC stub -------------------------------------------------

    def authorize_actor(self, actor: Optional[str], method: str) -> None:
        """Stub for future auth.session / RBAC. Currently a no-op.

        When multi-user auth lands, validate ``actor`` against the session
        store and method ACLs here.
        """
        _ = (actor, method)
        return None
