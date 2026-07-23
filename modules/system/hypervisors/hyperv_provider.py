"""Hyper-V provider (Windows): PowerShell ``Get-VM`` / ``Start-VM`` /
``Stop-VM`` / ``Restart-VM`` via subprocess.

Managing Hyper-V requires administrator rights — exactly the daemon's
role. In direct (non-daemon) mode the PowerShell errors are surfaced as
clean French messages instead of tracebacks.
"""
from __future__ import annotations

import json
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

# GUIDs only: prevents injection into the interpolated PowerShell command.
_GUID_RE = re.compile(r'^[0-9a-fA-F-]{8,64}$')

_STATE_MAP = {
    'running': 'running',
    'off': 'stopped',
    'paused': 'paused',
    'saved': 'paused',
    'starting': 'running',
    'stopping': 'running',
}

# One VM row per object so ConvertTo-Json output stays flat and predictable.
_LIST_VMS_PS = (
    "$vms = @(Get-VM | ForEach-Object { [pscustomobject]@{ "
    "Id = $_.Id.Guid; Name = $_.Name; State = [string]$_.State; "
    "CPUUsage = $_.CPUUsage; MemoryAssigned = $_.MemoryAssigned; "
    "MemoryDemand = $_.MemoryDemand } }); "
    "ConvertTo-Json -InputObject $vms -Compress"
)


def _powershell(command: str, timeout: float = 20.0):
    return run_cli(
        ['powershell', '-NoProfile', '-NonInteractive', '-Command', command],
        timeout=timeout,
    )


class HyperVProvider(HypervisorProvider):
    provider_id = 'hyperv'
    display_name = 'Hyper-V'

    def detect(self) -> HvDetection:
        if not sys.platform.startswith('win'):
            return HvDetection(
                provider_id=self.provider_id,
                display_name=self.display_name,
                available=False,
                detail='Hyper-V est disponible uniquement sous Windows.',
            )
        rc, out, err = run_cli(['sc', 'query', 'vmms'], timeout=8.0)
        if rc != 0:
            return HvDetection(
                provider_id=self.provider_id,
                display_name=self.display_name,
                available=False,
                detail="Le service Hyper-V (vmms) n'est pas installé sur cette machine.",
            )
        if 'RUNNING' not in out.upper():
            return HvDetection(
                provider_id=self.provider_id,
                display_name=self.display_name,
                available=False,
                detail='Le service Hyper-V (vmms) est présent mais arrêté.',
            )
        return HvDetection(
            provider_id=self.provider_id,
            display_name=self.display_name,
            available=True,
            detail='Service vmms en cours d\'exécution.',
        )

    def list_targets(self, connection: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        return [self.local_target().to_dict()]

    def list_vms(self, target: str, connection: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        rc, out, err = _powershell(_LIST_VMS_PS, timeout=30.0)
        if rc != 0:
            message = (err or out or '').strip()
            if 'accès' in message.lower() or 'denied' in message.lower() or 'unauthorized' in message.lower():
                return error_list(
                    'Accès refusé par Hyper-V : des droits administrateur sont requis '
                    '(lancez le daemon System Manager).'
                )
            return error_list(f'Échec de la commande PowerShell Get-VM : {message or "erreur inconnue"}')
        text = (out or '').strip()
        if not text:
            return []
        try:
            raw = json.loads(text)
        except ValueError:
            return error_list('Réponse PowerShell Get-VM illisible (JSON invalide).')
        if isinstance(raw, dict):
            raw = [raw]
        vms: List[Dict[str, Any]] = []
        for v in raw or []:
            if not isinstance(v, dict):
                continue
            assigned = float(v.get('MemoryAssigned') or 0)
            demand = float(v.get('MemoryDemand') or 0)
            cpu = v.get('CPUUsage')
            status = _STATE_MAP.get(str(v.get('State') or '').lower(), 'unknown')
            vms.append(HvVm(
                id=str(v.get('Id') or ''),
                name=str(v.get('Name') or ''),
                status=status,
                vm_type='hyperv',
                cpu_percent=float(cpu) if cpu is not None and status == 'running' else None,
                mem_percent=round(demand / assigned * 100, 1) if assigned and status == 'running' else None,
                mem_used_gb=round(demand / (1024 ** 3), 2) if demand else None,
                mem_total_gb=round(assigned / (1024 ** 3), 2) if assigned else None,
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
        vm_id = str(vm_id or '').strip()
        if not _GUID_RE.match(vm_id):
            return action_error(f'Identifiant de VM Hyper-V invalide : {vm_id!r}')

        verbs = {'start': 'Start-VM', 'stop': 'Stop-VM -Force', 'reboot': 'Restart-VM -Force'}
        command = f"Get-VM -Id '{vm_id}' | {verbs[action]}"
        rc, out, err = _powershell(command, timeout=60.0)
        if rc != 0:
            message = (err or out or '').strip() or 'erreur inconnue'
            return action_error(f"Échec de l'action « {action} » via Hyper-V : {message}")
        labels = {'start': 'Démarrage', 'stop': 'Arrêt', 'reboot': 'Redémarrage'}
        return {'success': True, 'message': f'{labels[action]} demandé avec succès (Hyper-V).'}
