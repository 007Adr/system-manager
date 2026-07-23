"""JSON-RPC client over Unix socket / Windows named pipe."""
from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
from typing import Any, Dict, Optional

from daemon.auth import (
    get_token_path,
    get_unix_socket_path,
    get_windows_pipe_name,
    read_token,
)
from daemon.protocol import JSONRPC_VERSION

# Windows TCP fallback port used when pywin32 is missing on either side
_TCP_FALLBACK_PORT = 47321
_DEFAULT_TIMEOUT = 60.0


class DaemonError(RuntimeError):
    """RPC returned a JSON-RPC error object."""

    def __init__(self, code: int, message: str, data: Any = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


class DaemonUnavailable(ConnectionError):
    """Daemon endpoint not reachable or token missing."""


def daemon_mode_enabled() -> bool:
    """True when ``SM_USE_DAEMON`` is not explicitly disabled (default ON)."""
    flag = os.environ.get('SM_USE_DAEMON', '1').strip().lower()
    return flag not in ('0', 'false', 'no', 'off')


def should_use_daemon() -> bool:
    """Feature flag: ``SM_USE_DAEMON`` (default ON) + daemon reachable.

    Set ``SM_USE_DAEMON=0`` to force direct in-process module calls.
    """
    if not daemon_mode_enabled():
        return False
    return is_daemon_reachable()


def is_daemon_reachable(timeout: float = 1.5) -> bool:
    try:
        client = DaemonClient(timeout=timeout)
        client.call('system.health.ping', {}, actor='probe')
        return True
    except Exception:
        return False


class DaemonClient:
    """Synchronous JSON-RPC client (one connection per ``call``)."""

    def __init__(
        self,
        token: Optional[str] = None,
        timeout: float = _DEFAULT_TIMEOUT,
        actor: str = 'gui',
    ):
        self.timeout = timeout
        self.default_actor = actor
        self._token = token
        self._lock = threading.Lock()

    @property
    def token(self) -> str:
        if self._token:
            return self._token
        value = read_token()
        if not value:
            raise DaemonUnavailable(
                f'Token introuvable ({get_token_path()}). '
                'Démarrez le service System Manager (python -m daemon).'
            )
        return value

    def call(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        actor: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> Any:
        """Invoke ``method`` with ``params``; return the JSON-RPC ``result``."""
        payload = {
            'jsonrpc': JSONRPC_VERSION,
            'id': int(time.time() * 1000) % 1_000_000_000,
            'method': method,
            'params': dict(params or {}),
            'Authorization': f'Bearer {self.token}',
            'actor': actor or self.default_actor,
        }
        line = (json.dumps(payload, ensure_ascii=False) + '\n').encode('utf-8')
        with self._lock:
            raw = self._transact(line, timeout=timeout if timeout is not None else self.timeout)
        try:
            msg = json.loads(raw.decode('utf-8').strip())
        except Exception as exc:
            raise DaemonError(-32700, f'Invalid response: {exc}') from exc
        if 'error' in msg and msg['error']:
            err = msg['error'] or {}
            raise DaemonError(
                int(err.get('code') or -32603),
                str(err.get('message') or 'RPC error'),
                err.get('data'),
            )
        return msg.get('result')

    def ping(self) -> bool:
        try:
            result = self.call('system.health.ping', {}, actor='probe', timeout=2.0)
            data = (result or {}).get('data') if isinstance(result, dict) else None
            return bool(data and data.get('pong'))
        except Exception:
            return False

    # --- transport ---------------------------------------------------------

    def _transact(self, line: bytes, timeout: float) -> bytes:
        if sys.platform.startswith('win'):
            return self._transact_windows(line, timeout)
        return self._transact_unix(line, timeout)

    def _transact_unix(self, line: bytes, timeout: float) -> bytes:
        path = get_unix_socket_path()
        if not os.path.exists(path):
            raise DaemonUnavailable(f'Socket daemon absent: {path}')
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(path)
            sock.sendall(line)
            return self._recv_line(sock)
        except OSError as exc:
            raise DaemonUnavailable(str(exc)) from exc
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _transact_windows(self, line: bytes, timeout: float) -> bytes:
        pipe_name = get_windows_pipe_name()
        try:
            return self._transact_named_pipe(pipe_name, line, timeout)
        except DaemonUnavailable:
            # Fallback used when daemon runs without pywin32
            return self._transact_tcp('127.0.0.1', _TCP_FALLBACK_PORT, line, timeout)

    def _transact_named_pipe(self, pipe_name: str, line: bytes, timeout: float) -> bytes:
        try:
            import win32file  # type: ignore
            import win32pipe  # type: ignore
            import pywintypes  # type: ignore
        except ImportError:
            raise DaemonUnavailable('pywin32 required for named pipe client')

        deadline = time.monotonic() + timeout
        handle = None
        last_err: Optional[Exception] = None
        while time.monotonic() < deadline:
            try:
                handle = win32file.CreateFile(
                    pipe_name,
                    win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                    0,
                    None,
                    win32file.OPEN_EXISTING,
                    0,
                    None,
                )
                break
            except Exception as exc:  # pywintypes.error
                last_err = exc
                try:
                    win32pipe.WaitNamedPipe(pipe_name, 500)
                except Exception:
                    time.sleep(0.1)
        if handle is None:
            raise DaemonUnavailable(
                f'Named pipe indisponible ({pipe_name}): {last_err}'
            )
        try:
            win32file.WriteFile(handle, line)
            buf = b''
            while b'\n' not in buf:
                _hr, data = win32file.ReadFile(handle, 4096)
                if not data:
                    break
                buf += data
            return buf.split(b'\n', 1)[0] + b'\n'
        finally:
            try:
                win32file.CloseHandle(handle)
            except Exception:
                pass

    def _transact_tcp(self, host: str, port: int, line: bytes, timeout: float) -> bytes:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect((host, port))
            sock.sendall(line)
            return self._recv_line(sock)
        except OSError as exc:
            raise DaemonUnavailable(str(exc)) from exc
        finally:
            try:
                sock.close()
            except OSError:
                pass

    @staticmethod
    def _recv_line(sock: socket.socket) -> bytes:
        buf = b''
        while b'\n' not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
            if len(buf) > 1024 * 1024:
                break
        if not buf:
            raise DaemonUnavailable('Connexion fermée sans réponse')
        return buf.split(b'\n', 1)[0] + b'\n'


_client_singleton: Optional[DaemonClient] = None
_client_lock = threading.Lock()


def get_daemon_client() -> DaemonClient:
    global _client_singleton
    with _client_lock:
        if _client_singleton is None:
            _client_singleton = DaemonClient()
        return _client_singleton


def reset_daemon_client() -> None:
    global _client_singleton
    with _client_lock:
        _client_singleton = None
