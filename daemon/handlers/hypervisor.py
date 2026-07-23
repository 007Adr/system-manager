"""Generic hypervisor handlers (``system.hv.*``): detection, inventory
and lifecycle actions routed by ``provider_id`` through
``modules/system/hypervisors/registry``.

The Proxmox connection (host/user/token) travels in the ``connection``
param of each call and is never persisted daemon-side; audit entries
only record non-secret fields (provider, target, vm, action, host).
"""
from __future__ import annotations

from typing import Any, Dict, Optional

from daemon.handlers import audit, ok, pop_actor


def _connection(params: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    connection = params.get('connection')
    return connection if isinstance(connection, dict) else None


def hv_detect(params: Dict[str, Any]) -> Dict[str, Any]:
    from modules.system.hypervisors import registry

    pop_actor(params)
    return ok({'providers': registry.detect_all()})


def hv_list_targets(params: Dict[str, Any]) -> Dict[str, Any]:
    from modules.system.hypervisors import registry

    pop_actor(params)
    provider_id = str(params.get('provider_id') or '')
    return ok({'targets': registry.list_targets(provider_id, connection=_connection(params))})


def hv_list_vms(params: Dict[str, Any]) -> Dict[str, Any]:
    from modules.system.hypervisors import registry

    pop_actor(params)
    provider_id = str(params.get('provider_id') or '')
    target = str(params.get('target') or '')
    return ok({'vms': registry.list_vms(provider_id, target, connection=_connection(params))})


def hv_vm_action(params: Dict[str, Any]) -> Dict[str, Any]:
    from modules.system.hypervisors import registry

    actor = pop_actor(params)
    provider_id = str(params.get('provider_id') or '')
    target = str(params.get('target') or '')
    vm_id = str(params.get('vm_id') or '')
    vm_type = str(params.get('vm_type') or '')
    action = str(params.get('action') or '')
    connection = _connection(params)

    result = registry.vm_action(
        provider_id, target, vm_id, action,
        vm_type=vm_type, connection=connection,
    )
    audit(
        'system.hv.vm_action',
        actor=actor,
        target=f'{provider_id}:{target}:{vm_id}',
        details={
            'provider_id': provider_id,
            'target': target,
            'vm_id': vm_id,
            'vm_type': vm_type,
            'action': action,
            # never log credentials — only the non-secret host, when remote
            'host': (connection or {}).get('host'),
        },
        success=bool(result.get('success')),
        message=str(result.get('message') or result.get('error') or ''),
    )
    return ok(result)


def register(dispatcher) -> None:
    dispatcher.register('system.hv.detect', hv_detect, rate_limit=30, timeout=30.0)
    dispatcher.register('system.hv.list_targets', hv_list_targets, rate_limit=30, timeout=60.0)
    dispatcher.register('system.hv.list_vms', hv_list_vms, rate_limit=30, timeout=60.0)
    dispatcher.register('system.hv.vm_action', hv_vm_action, rate_limit=20, timeout=120.0)
