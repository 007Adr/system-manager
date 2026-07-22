"""Interactive SSH PTY session (paramiko invoke_shell) for the terminal mux UI.

Timeouts are ZTNA-friendly (~20s) to tolerate Twingate/Tailscale latency.
"""
from __future__ import annotations

import socket
import threading
from typing import Optional

from core.logging_config import get_logger

logger = get_logger(__name__)

_CONNECT_TIMEOUT = 20.0
_BANNER_TIMEOUT = 20.0
_AUTH_TIMEOUT = 20.0
_KEEPALIVE = 30


class SSHPtySession:
    """Thin wrapper around a Paramiko interactive shell channel."""

    def __init__(self) -> None:
        self._client = None
        self._channel = None
        self._lock = threading.Lock()
        self.connected = False
        self.last_error = ''

    def connect(
        self,
        host: str,
        port: int = 22,
        username: str = '',
        password: Optional[str] = None,
        key_filename: Optional[str] = None,
        term: str = 'xterm',
        width: int = 120,
        height: int = 40,
        timeout: float = _CONNECT_TIMEOUT,
    ) -> bool:
        self.close()
        host = (host or '').strip()
        username = (username or '').strip()
        if not host or not username:
            self.last_error = "Hôte ou nom d'utilisateur manquant."
            return False
        try:
            import paramiko
        except ImportError:
            self.last_error = "Le paquet 'paramiko' n'est pas installé."
            return False

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=host,
                port=int(port),
                username=username,
                password=password or None,
                key_filename=key_filename or None,
                timeout=max(float(timeout), _CONNECT_TIMEOUT),
                banner_timeout=_BANNER_TIMEOUT,
                auth_timeout=_AUTH_TIMEOUT,
                allow_agent=False,
                look_for_keys=False,
            )
            transport = client.get_transport()
            if transport is not None:
                try:
                    transport.banner_timeout = _BANNER_TIMEOUT
                    transport.set_keepalive(_KEEPALIVE)
                except Exception:
                    pass
            channel = client.invoke_shell(term=term, width=width, height=height)
            channel.settimeout(0.0)
        except Exception as exc:
            self.last_error = str(exc)
            logger.warning('SSHPtySession connect failed: %s', exc)
            try:
                client.close()
            except Exception:
                pass
            return False

        with self._lock:
            self._client = client
            self._channel = channel
            self.connected = True
            self.last_error = ''
        return True

    def resize_pty(self, width: int, height: int) -> None:
        with self._lock:
            ch = self._channel
        if ch is None:
            return
        try:
            ch.resize_pty(width=max(1, int(width)), height=max(1, int(height)))
        except Exception:
            logger.debug('resize_pty failed', exc_info=True)

    def send(self, data: str) -> None:
        if not data:
            return
        with self._lock:
            ch = self._channel
        if ch is None:
            return
        try:
            ch.send(data)
        except Exception:
            logger.debug('SSHPtySession send failed', exc_info=True)

    def read_ready(self) -> bool:
        with self._lock:
            ch = self._channel
        if ch is None:
            return False
        try:
            return ch.recv_ready()
        except Exception:
            return False

    def recv(self, nbytes: int = 4096) -> bytes:
        with self._lock:
            ch = self._channel
        if ch is None:
            return b''
        try:
            if not ch.recv_ready():
                return b''
            return ch.recv(nbytes) or b''
        except socket.timeout:
            return b''
        except Exception:
            logger.debug('SSHPtySession recv failed', exc_info=True)
            return b''

    def close(self) -> None:
        with self._lock:
            ch = self._channel
            client = self._client
            self._channel = None
            self._client = None
            self.connected = False
        if ch is not None:
            try:
                ch.close()
            except Exception:
                pass
        if client is not None:
            try:
                client.close()
            except Exception:
                pass
