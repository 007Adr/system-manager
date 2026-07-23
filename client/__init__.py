"""IPC client for the System Manager privileged daemon."""

from client.ipc_client import (
    DaemonClient,
    DaemonError,
    DaemonUnavailable,
    daemon_mode_enabled,
    get_daemon_client,
    is_daemon_reachable,
    should_use_daemon,
)

__all__ = [
    'DaemonClient',
    'DaemonError',
    'DaemonUnavailable',
    'daemon_mode_enabled',
    'get_daemon_client',
    'is_daemon_reachable',
    'should_use_daemon',
]
