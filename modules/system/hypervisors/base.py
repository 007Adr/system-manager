"""Common interface + normalized types for hypervisor providers.

Design rules (aligned with ``modules/system/proxmox.py``):

- No provider method ever lets an exception escape: list-returning
  methods return ``[{'error': '<message français>'}]`` on failure,
  action methods return ``{'success': False, 'error': ...}``.
- All CLI probes go through :func:`run_cli` (argv list, enforced
  timeout, no shell, no console window on Windows).
- Statuses are normalized to ``'running' | 'stopped' | 'paused' |
  'unknown'`` so the UI renders them uniformly.
- Metrics (CPU %, RAM) are ``None`` when the provider cannot supply
  them (VBoxManage / vmrun); the UI displays ``—`` in that case.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from core.logging_config import get_logger

logger = get_logger(__name__)

VALID_ACTIONS = ('start', 'stop', 'reboot')


@dataclass
class HvDetection:
    """Result of a provider availability probe."""
    provider_id: str
    display_name: str
    available: bool
    version: Optional[str] = None
    requires_config: bool = False   # remote provider needing client-side credentials (Proxmox)
    detail: str = ''                # French, user-facing hint (why unavailable, limitations…)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class HvTarget:
    """A manageable target: a Proxmox cluster node, or the local host."""
    id: str
    name: str
    status: str = 'online'
    cpu_percent: Optional[float] = None
    mem_percent: Optional[float] = None
    mem_used_gb: Optional[float] = None
    mem_total_gb: Optional[float] = None
    disk_percent: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class HvVm:
    """A normalized VM/container row.

    ``id`` is provider-specific: Proxmox vmid, Hyper-V GUID, VirtualBox
    UUID, VMware .vmx path, libvirt domain name.
    """
    id: str
    name: str
    status: str                      # 'running' | 'stopped' | 'paused' | 'unknown'
    vm_type: str                     # 'qemu', 'lxc', 'hyperv', 'vbox', 'vmware', 'kvm'
    cpu_percent: Optional[float] = None
    mem_percent: Optional[float] = None
    mem_used_gb: Optional[float] = None
    mem_total_gb: Optional[float] = None
    extra: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def run_cli(args: List[str], timeout: float = 15.0) -> Tuple[int, str, str]:
    """Run an argv list and return ``(returncode, stdout, stderr)``.

    Never raises: launch failures and timeouts are translated into a
    ``returncode`` of ``-1`` with the message in ``stderr``, so provider
    code can stay linear (check rc, parse stdout).
    """
    from core.safe_subprocess import SubprocessError, run
    try:
        proc = run(args, timeout=timeout, check=False)
        return proc.returncode, proc.stdout or '', proc.stderr or ''
    except SubprocessError as e:
        return -1, '', str(e)
    except Exception as e:  # defensive: run_cli must never raise
        logger.debug('run_cli unexpected failure for %s', args, exc_info=True)
        return -1, '', str(e)


def error_list(message: str) -> List[Dict[str, Any]]:
    """Single-item error list, same shape as ``modules/system/proxmox.py``."""
    return [{'error': message}]


def action_error(message: str) -> Dict[str, Any]:
    return {'success': False, 'error': message}


def guard_destructive() -> Optional[Dict[str, Any]]:
    """Return an error dict if destructive actions are currently blocked
    (read-only mode / profile policy), else ``None``."""
    from core.destructive_guard import DestructiveBlockedError, check_destructive_allowed
    try:
        check_destructive_allowed('vm_action')
    except DestructiveBlockedError as e:
        return action_error(str(e))
    return None


class HypervisorProvider(ABC):
    """Common interface implemented by every provider.

    ``connection`` is only meaningful for remote providers (Proxmox):
    a dict with host/user/token_name/token_value/verify_ssl supplied by
    the client at call time — never persisted daemon-side. Local
    providers ignore it.
    """

    provider_id: str = ''
    display_name: str = ''

    @abstractmethod
    def detect(self) -> HvDetection:
        """Cheap availability probe (bounded CLI calls, no exception)."""

    @abstractmethod
    def list_targets(self, connection: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """Manageable targets as dicts (see :class:`HvTarget`), or
        ``[{'error': ...}]``."""

    @abstractmethod
    def list_vms(self, target: str, connection: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """VMs on ``target`` as dicts (see :class:`HvVm`), or
        ``[{'error': ...}]``."""

    @abstractmethod
    def vm_action(
        self,
        target: str,
        vm_id: str,
        action: str,
        vm_type: str = '',
        connection: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Start/stop/reboot; always returns ``{'success': bool, ...}``."""

    # --- shared helpers ---------------------------------------------------

    def _validate_action(self, action: str) -> Optional[Dict[str, Any]]:
        if action not in VALID_ACTIONS:
            return action_error(f'Action inconnue : {action}')
        return None

    def local_target(self) -> HvTarget:
        import socket
        try:
            hostname = socket.gethostname()
        except Exception:
            hostname = 'localhost'
        return HvTarget(id='local', name=hostname, status='online')
