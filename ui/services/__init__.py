"""UI background services (tray, alerts, daemon status)."""

from ui.services.daemon_status import (
    DaemonStatusService,
    create_status_label,
    degraded_message,
    get_daemon_status_service,
    privileged_actions_allowed,
)

__all__ = [
    'DaemonStatusService',
    'create_status_label',
    'degraded_message',
    'get_daemon_status_service',
    'privileged_actions_allowed',
]
