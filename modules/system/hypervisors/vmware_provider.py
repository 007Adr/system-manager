"""VMware Workstation/Player provider: ``vmrun`` CLI.

Limitations connues de ``vmrun`` :

- ``vmrun list`` n'énumère que les VMs *en cours d'exécution* (chemins
  .vmx) — les VMs arrêtées ne sont pas listées ; l'inventaire complet
  nécessiterait de parcourir le disque.
- Aucune métrique CPU/RAM — colonnes affichées « — » dans l'UI.

ESXi/vCenter distant (pyvmomi) : extension future, hors périmètre.
"""
from __future__ import annotations

import os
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


def _find_vmrun() -> Optional[str]:
    import shutil
    found = shutil.which('vmrun')
    if found:
        return found
    if sys.platform.startswith('win'):
        for env in ('ProgramFiles(x86)', 'ProgramFiles'):
            base = os.environ.get(env)
            if not base:
                continue
            for product in ('VMware\\VMware Workstation', 'VMware\\VMware Player'):
                candidate = os.path.join(base, product, 'vmrun.exe')
                if os.path.isfile(candidate):
                    return candidate
    return None


class VMwareProvider(HypervisorProvider):
    provider_id = 'vmware_ws'
    display_name = 'VMware Workstation'

    def __init__(self) -> None:
        self._binary: Optional[str] = None

    def _vmrun(self) -> Optional[str]:
        if self._binary is None:
            self._binary = _find_vmrun() or ''
        return self._binary or None

    def detect(self) -> HvDetection:
        binary = self._vmrun()
        if not binary:
            return HvDetection(
                provider_id=self.provider_id,
                display_name=self.display_name,
                available=False,
                detail="vmrun introuvable (VMware Workstation/Player n'est pas installé).",
            )
        return HvDetection(
            provider_id=self.provider_id,
            display_name=self.display_name,
            available=True,
            detail='vmrun ne liste que les VMs démarrées ; pas de métriques CPU/RAM.',
        )

    def list_targets(self, connection: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        return [self.local_target().to_dict()]

    def list_vms(self, target: str, connection: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        binary = self._vmrun()
        if not binary:
            return error_list("vmrun introuvable (VMware Workstation/Player n'est pas installé).")
        rc, out, err = run_cli([binary, 'list'], timeout=30.0)
        if rc != 0:
            return error_list(f'Échec de « vmrun list » : {(err or out).strip() or "erreur inconnue"}')

        vms: List[Dict[str, Any]] = []
        for line in (out or '').splitlines():
            line = line.strip()
            # First line is "Total running VMs: N"; VM lines are .vmx paths.
            if not line or not line.lower().endswith('.vmx'):
                continue
            name = os.path.splitext(os.path.basename(line))[0]
            vms.append(HvVm(
                id=line,
                name=name,
                status='running',
                vm_type='vmware',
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
        binary = self._vmrun()
        if not binary:
            return action_error("vmrun introuvable (VMware Workstation/Player n'est pas installé).")
        vmx_path = str(vm_id or '').strip()
        if not vmx_path.lower().endswith('.vmx'):
            return action_error(f'Chemin .vmx VMware invalide : {vmx_path!r}')

        if action == 'start':
            args = [binary, 'start', vmx_path, 'nogui']
        elif action == 'stop':
            args = [binary, 'stop', vmx_path, 'soft']
        else:  # reboot
            args = [binary, 'reset', vmx_path, 'soft']
        rc, out, err = run_cli(args, timeout=120.0)
        if rc != 0:
            message = (err or out or '').strip() or 'erreur inconnue'
            return action_error(f"Échec de l'action « {action} » via vmrun : {message}")
        labels = {'start': 'Démarrage', 'stop': 'Arrêt (soft)', 'reboot': 'Redémarrage (soft)'}
        return {'success': True, 'message': f'{labels[action]} demandé avec succès (VMware).'}
