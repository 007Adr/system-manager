"""KVM/libvirt provider: ``virsh`` CLI (pas de binding python-libvirt).

Prévu pour les hôtes Linux (serveurs Debian, etc.) ; sur Windows le
binaire ``virsh`` est simplement absent → ``available: False``.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from core.logging_config import get_logger
from modules.system.hypervisors.base import (
    HvDetection,
    HvVm,
    HypervisorProvider,
    action_error,
    error_list,
    run_cli,
)

logger = get_logger(__name__)

# Domain names: letters/digits plus common separators (avoids argv abuse
# with option-looking values like '--something').
_DOMAIN_RE = re.compile(r'^[\w][\w.+-]*$')

_STATE_MAP = {
    'running': 'running',
    'idle': 'running',
    'shut off': 'stopped',
    'shutoff': 'stopped',
    'paused': 'paused',
    'pmsuspended': 'paused',
    'in shutdown': 'running',
    'crashed': 'stopped',
}


def _find_virsh() -> Optional[str]:
    import shutil
    return shutil.which('virsh')


class LibvirtProvider(HypervisorProvider):
    provider_id = 'libvirt'
    display_name = 'KVM / libvirt'

    def __init__(self) -> None:
        self._binary: Optional[str] = None

    def _virsh(self) -> Optional[str]:
        if self._binary is None:
            self._binary = _find_virsh() or ''
        return self._binary or None

    def detect(self) -> HvDetection:
        binary = self._virsh()
        if not binary:
            return HvDetection(
                provider_id=self.provider_id,
                display_name=self.display_name,
                available=False,
                detail="virsh introuvable (libvirt n'est pas installé sur cette machine).",
            )
        rc, out, _err = run_cli([binary, '--version'], timeout=10.0)
        version = (out or '').strip().splitlines()[0].strip() if rc == 0 and out.strip() else None
        return HvDetection(
            provider_id=self.provider_id,
            display_name=self.display_name,
            available=True,
            version=version,
        )

    def list_targets(self, connection: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        return [self.local_target().to_dict()]

    def list_vms(self, target: str, connection: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        binary = self._virsh()
        if not binary:
            return error_list("virsh introuvable (libvirt n'est pas installé sur cette machine).")
        rc, out, err = run_cli([binary, 'list', '--all'], timeout=20.0)
        if rc != 0:
            return error_list(f'Échec de « virsh list --all » : {(err or out).strip() or "erreur inconnue"}')

        # Table format:  Id   Name   State   (header + dashes, then rows)
        vms: List[Dict[str, Any]] = []
        for line in (out or '').splitlines()[2:]:
            line = line.strip()
            if not line:
                continue
            parts = line.split(None, 2)
            if len(parts) < 3:
                continue
            _dom_id, name, state = parts[0], parts[1], parts[2].strip().lower()
            vms.append(HvVm(
                id=name,
                name=name,
                status=_STATE_MAP.get(state, 'unknown'),
                vm_type='kvm',
            ).to_dict())
        vms.sort(key=lambda x: x['name'].lower())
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
        # Destructive guard is enforced centrally in registry.vm_action.
        binary = self._virsh()
        if not binary:
            return action_error("virsh introuvable (libvirt n'est pas installé sur cette machine).")
        domain = str(vm_id or '').strip()
        if not _DOMAIN_RE.match(domain):
            return action_error(f'Nom de domaine libvirt invalide : {domain!r}')

        verbs = {'start': 'start', 'stop': 'shutdown', 'reboot': 'reboot'}
        rc, out, err = run_cli([binary, verbs[action], domain], timeout=60.0)
        if rc != 0:
            message = (err or out or '').strip() or 'erreur inconnue'
            return action_error(f"Échec de l'action « {action} » via virsh : {message}")
        labels = {'start': 'Démarrage', 'stop': 'Arrêt (shutdown)', 'reboot': 'Redémarrage'}
        return {'success': True, 'message': f'{labels[action]} demandé avec succès (libvirt).'}
