"""Daemon connectivity indicator for the tray / status bar (French UI)."""
from __future__ import annotations

from typing import Optional

from PySide6.QtCore import QObject, QTimer, Signal
from PySide6.QtWidgets import QLabel, QWidget

from client.ipc_client import is_daemon_reachable, should_use_daemon
from core.logging_config import get_logger

logger = get_logger(__name__)

MSG_CONNECTED = 'Daemon : connecté'
MSG_ABSENT = 'Daemon : absent'
MSG_DISABLED = 'Daemon : désactivé (SM_USE_DAEMON=0)'
MSG_DEGRADED = (
    'Service System Manager indisponible. '
    'Les actions privilégiées sont désactivées. '
    'Lancez le service (python -m daemon) ou SystemManagerDaemon.'
)


class DaemonStatusService(QObject):
    """Polls daemon reachability and emits French status strings."""

    status_changed = Signal(bool, str)  # connected, label

    def __init__(self, parent: Optional[QObject] = None, interval_ms: int = 5000):
        super().__init__(parent)
        self._connected = False
        self._label = MSG_ABSENT
        self._timer = QTimer(self)
        self._timer.setInterval(interval_ms)
        self._timer.timeout.connect(self.refresh)
        self._started = False

    @property
    def connected(self) -> bool:
        return self._connected

    @property
    def label(self) -> str:
        return self._label

    @property
    def degraded(self) -> bool:
        """True when privileged actions should be disabled in the GUI."""
        import os
        flag = os.environ.get('SM_USE_DAEMON', '1').strip().lower()
        if flag in ('0', 'false', 'no', 'off'):
            return False  # explicit direct mode — not "degraded"
        return not self._connected

    def start(self) -> None:
        if self._started:
            return
        self._started = True
        self.refresh()
        self._timer.start()

    def stop(self) -> None:
        self._timer.stop()
        self._started = False

    def refresh(self) -> None:
        import os
        flag = os.environ.get('SM_USE_DAEMON', '1').strip().lower()
        if flag in ('0', 'false', 'no', 'off'):
            connected = False
            label = MSG_DISABLED
        else:
            try:
                connected = is_daemon_reachable(timeout=1.0)
            except Exception:
                connected = False
            label = MSG_CONNECTED if connected else MSG_ABSENT
        if connected != self._connected or label != self._label:
            self._connected = connected
            self._label = label
            try:
                self.status_changed.emit(connected, label)
            except RuntimeError:
                pass


_service: Optional[DaemonStatusService] = None


def get_daemon_status_service(parent: Optional[QObject] = None) -> DaemonStatusService:
    global _service
    if _service is None:
        _service = DaemonStatusService(parent=parent)
    return _service


def create_status_label(parent: Optional[QWidget] = None) -> QLabel:
    """Small status-bar label wired to :class:`DaemonStatusService`."""
    label = QLabel(MSG_ABSENT, parent)
    label.setObjectName('daemonStatusLabel')
    svc = get_daemon_status_service(parent)
    svc.status_changed.connect(lambda _ok, text: label.setText(text))
    if not svc._started:
        svc.start()
    else:
        label.setText(svc.label)
    return label


def privileged_actions_allowed() -> bool:
    """Whether the GUI may dispatch privileged mutations.

    - ``SM_USE_DAEMON=0``: allowed (direct modules, legacy).
    - Default: allowed only when daemon is reachable.
    """
    import os
    flag = os.environ.get('SM_USE_DAEMON', '1').strip().lower()
    if flag in ('0', 'false', 'no', 'off'):
        return True
    # Prefer live check; fall back to cached service state
    svc = _service
    if svc is not None and svc._started:
        return svc.connected
    return should_use_daemon()


def degraded_message() -> str:
    return MSG_DEGRADED
