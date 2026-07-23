"""Proxmox VE provider: thin adapter over ``modules/system/proxmox.py``.

Remote provider: nothing to detect on the local machine. The connection
(host/user/token_name/token_value/verify_ssl) is supplied by the client
in each call's ``connection`` param and is never stored daemon-side.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from core.logging_config import get_logger
from modules.system.hypervisors.base import (
    HvDetection,
    HvTarget,
    HvVm,
    HypervisorProvider,
    action_error,
    error_list,
)

logger = get_logger(__name__)

_NO_CONNECTION_MSG = (
    'Connexion Proxmox non configurée — renseignez hôte, utilisateur et token API.'
)


def _connection_fields(connection: Optional[Dict[str, Any]]):
    """Extract and validate the connection dict; returns ``None`` when
    incomplete (caller then returns a clean French error)."""
    if not isinstance(connection, dict):
        return None
    host = str(connection.get('host') or '')
    user = str(connection.get('user') or '')
    token_name = str(connection.get('token_name') or '')
    token_value = str(connection.get('token_value') or '')
    verify_ssl = bool(connection.get('verify_ssl', False))
    if not (host and user and token_name and token_value):
        return None
    return host, user, token_name, token_value, verify_ssl


class ProxmoxProvider(HypervisorProvider):
    provider_id = 'proxmox'
    display_name = 'Proxmox VE'

    def detect(self) -> HvDetection:
        # Remote API provider: always usable once configured client-side.
        return HvDetection(
            provider_id=self.provider_id,
            display_name=self.display_name,
            available=False,
            version=None,
            requires_config=True,
            detail='Hyperviseur distant — configurez la connexion (hôte + token API).',
        )

    def list_targets(self, connection: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        fields = _connection_fields(connection)
        if fields is None:
            return error_list(_NO_CONNECTION_MSG)
        host, user, token_name, token_value, verify_ssl = fields
        from modules.system.proxmox import list_nodes
        nodes = list_nodes(host, user, token_name, token_value, verify_ssl)
        if nodes and 'error' in nodes[0]:
            return nodes
        targets: List[Dict[str, Any]] = []
        for n in nodes:
            targets.append(HvTarget(
                id=str(n.get('node') or ''),
                name=str(n.get('node') or ''),
                status='online' if n.get('status') == 'online' else str(n.get('status') or 'unknown'),
                cpu_percent=n.get('cpu_percent'),
                mem_percent=n.get('mem_percent'),
                mem_used_gb=n.get('mem_used_gb'),
                mem_total_gb=n.get('mem_total_gb'),
                disk_percent=n.get('disk_percent'),
            ).to_dict())
        return targets

    def list_vms(self, target: str, connection: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        fields = _connection_fields(connection)
        if fields is None:
            return error_list(_NO_CONNECTION_MSG)
        if not target:
            return error_list('Aucun nœud Proxmox sélectionné.')
        host, user, token_name, token_value, verify_ssl = fields
        from modules.system.proxmox import list_vms
        raw = list_vms(host, user, token_name, token_value, target, verify_ssl)
        if raw and 'error' in raw[0]:
            return raw
        vms: List[Dict[str, Any]] = []
        for v in raw:
            vms.append(HvVm(
                id=str(v.get('vmid') if v.get('vmid') is not None else ''),
                name=str(v.get('name') or ''),
                status=str(v.get('status') or 'unknown'),
                vm_type=str(v.get('vm_type') or 'qemu'),
                cpu_percent=v.get('cpu_percent'),
                mem_percent=v.get('mem_percent'),
                mem_used_gb=v.get('mem_used_gb'),
                mem_total_gb=v.get('mem_total_gb'),
            ).to_dict())
        return vms

    def vm_action(
        self,
        target: str,
        vm_id: str,
        action: str,
        vm_type: str = '',
        connection: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        invalid = self._validate_action(action)
        if invalid is not None:
            return invalid
        fields = _connection_fields(connection)
        if fields is None:
            return action_error(_NO_CONNECTION_MSG)
        if not target:
            return action_error('Aucun nœud Proxmox sélectionné.')
        try:
            vmid = int(vm_id)
        except (TypeError, ValueError):
            return action_error(f'VMID Proxmox invalide : {vm_id!r}')
        host, user, token_name, token_value, verify_ssl = fields
        from modules.system.proxmox import vm_action
        # modules.system.proxmox.vm_action already runs check_destructive_allowed.
        return vm_action(
            host, user, token_name, token_value,
            target, vmid, vm_type or 'qemu', action, verify_ssl,
        )
