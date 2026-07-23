"""VirtualBox provider: ``VBoxManage`` CLI.

Limitation connue : ``VBoxManage list vms`` ne fournit ni CPU ni RAM en
temps réel — les métriques sont donc ``None`` (affichées « — » dans
l'UI). Le statut est déduit de ``list runningvms`` (running/stopped).
"""
from __future__ import annotations

import os
import re
import sys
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

_VM_LINE_RE = re.compile(r'^"(.*)"\s+\{([0-9a-fA-F-]+)\}\s*$', re.MULTILINE)
_UUID_RE = re.compile(r'^[0-9a-fA-F-]{8,64}$')


def _find_vboxmanage() -> Optional[str]:
    import shutil
    found = shutil.which('VBoxManage')
    if found:
        return found
    if sys.platform.startswith('win'):
        for env in ('ProgramFiles', 'ProgramFiles(x86)'):
            base = os.environ.get(env)
            if base:
                candidate = os.path.join(base, 'Oracle', 'VirtualBox', 'VBoxManage.exe')
                if os.path.isfile(candidate):
                    return candidate
    return None


class VirtualBoxProvider(HypervisorProvider):
    provider_id = 'virtualbox'
    display_name = 'VirtualBox'

    def __init__(self) -> None:
        self._binary: Optional[str] = None

    def _vboxmanage(self) -> Optional[str]:
        if self._binary is None:
            self._binary = _find_vboxmanage() or ''
        return self._binary or None

    def detect(self) -> HvDetection:
        binary = self._vboxmanage()
        if not binary:
            return HvDetection(
                provider_id=self.provider_id,
                display_name=self.display_name,
                available=False,
                detail="VBoxManage introuvable (VirtualBox n'est pas installé).",
            )
        rc, out, _err = run_cli([binary, '--version'], timeout=10.0)
        version = (out or '').strip().splitlines()[0].strip() if rc == 0 and out.strip() else None
        return HvDetection(
            provider_id=self.provider_id,
            display_name=self.display_name,
            available=True,
            version=version,
            detail='Métriques CPU/RAM non fournies par VBoxManage.',
        )

    def list_targets(self, connection: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        return [self.local_target().to_dict()]

    def list_vms(self, target: str, connection: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        binary = self._vboxmanage()
        if not binary:
            return error_list("VBoxManage introuvable (VirtualBox n'est pas installé).")
        rc, out, err = run_cli([binary, 'list', 'vms'], timeout=20.0)
        if rc != 0:
            return error_list(f'Échec de « VBoxManage list vms » : {(err or out).strip() or "erreur inconnue"}')
        rc_run, out_run, _ = run_cli([binary, 'list', 'runningvms'], timeout=20.0)
        running_uuids = {uuid.lower() for _name, uuid in _VM_LINE_RE.findall(out_run or '')} if rc_run == 0 else set()

        vms: List[Dict[str, Any]] = []
        for name, uuid in _VM_LINE_RE.findall(out or ''):
            vms.append(HvVm(
                id=uuid,
                name=name,
                status='running' if uuid.lower() in running_uuids else 'stopped',
                vm_type='vbox',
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
        binary = self._vboxmanage()
        if not binary:
            return action_error("VBoxManage introuvable (VirtualBox n'est pas installé).")
        vm_id = str(vm_id or '').strip()
        if not _UUID_RE.match(vm_id):
            return action_error(f'UUID de VM VirtualBox invalide : {vm_id!r}')

        if action == 'start':
            args = [binary, 'startvm', vm_id, '--type', 'headless']
        elif action == 'stop':
            args = [binary, 'controlvm', vm_id, 'acpipowerbutton']
        else:  # reboot
            args = [binary, 'controlvm', vm_id, 'reset']
        rc, out, err = run_cli(args, timeout=60.0)
        if rc != 0:
            message = (err or out or '').strip() or 'erreur inconnue'
            return action_error(f"Échec de l'action « {action} » via VBoxManage : {message}")
        labels = {'start': 'Démarrage', 'stop': 'Arrêt (ACPI)', 'reboot': 'Redémarrage (reset)'}
        return {'success': True, 'message': f'{labels[action]} demandé avec succès (VirtualBox).'}
