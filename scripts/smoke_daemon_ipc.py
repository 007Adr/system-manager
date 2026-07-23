"""Smoke test: daemon IPC ping against a short-lived in-thread server."""
from __future__ import annotations

import os
import socket
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from daemon.auth import TokenAuthenticator
from daemon.protocol import JSONRPC_VERSION
from daemon.server import DaemonServer
from client.ipc_client import DaemonClient, daemon_mode_enabled, reset_daemon_client


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def main() -> int:
    print('imports_ok', JSONRPC_VERSION, 'daemon_mode', daemon_mode_enabled())

    # persist=False + private port: do not overwrite daemon.token nor steal 47321
    authn = TokenAuthenticator(persist=False)
    server = DaemonServer(authenticator=authn, enable_jobs=False)
    if sys.platform.startswith('win'):
        import client.ipc_client as ipc
        port = _free_port()
        ipc._TCP_FALLBACK_PORT = port
        server._start_tcp_loopback(port)
    else:
        threading.Thread(target=server.start, daemon=True).start()
    time.sleep(1.0)

    reset_daemon_client()
    client = DaemonClient(token=authn.token, timeout=8.0)
    result = client.call('system.health.ping', {'echo': 'smoke'})
    assert result['ok'] and result['data']['pong'] is True, result
    assert result['data']['echo'] == 'smoke', result
    print('ping_ok', result['data'])

    try:
        bad = DaemonClient(token='wrong-token', timeout=3.0)
        bad.call('system.health.ping', {})
        print('ERROR: expected auth rejection')
        return 1
    except Exception as exc:
        print('auth_rejected', type(exc).__name__, getattr(exc, 'code', None))

    server.stop()
    print('smoke_passed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
