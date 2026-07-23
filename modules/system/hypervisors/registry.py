"""Provider registry: instantiate every provider, detect availability,
and route generic calls by ``provider_id``.

All public functions follow the house convention: they never raise —
list functions return ``[{'error': ...}]`` and :func:`vm_action`
returns ``{'success': False, 'error': ...}`` on any failure.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from core.logging_config import get_logger
from modules.system.hypervisors.base import HypervisorProvider, action_error, error_list, guard_destructive

logger = get_logger(__name__)

_providers_cache: Optional[Dict[str, HypervisorProvider]] = None
_hints_cache: Optional[tuple] = None  # (monotonic_ts, hints)
_HINTS_TTL_S = 30.0


def _build_providers() -> Dict[str, HypervisorProvider]:
    from modules.system.hypervisors.hyperv_provider import HyperVProvider
    from modules.system.hypervisors.libvirt_provider import LibvirtProvider
    from modules.system.hypervisors.proxmox_provider import ProxmoxProvider
    from modules.system.hypervisors.virtualbox_provider import VirtualBoxProvider
    from modules.system.hypervisors.vmware_provider import VMwareProvider

    providers: Dict[str, HypervisorProvider] = {}
    for cls in (ProxmoxProvider, HyperVProvider, VirtualBoxProvider, VMwareProvider, LibvirtProvider):
        try:
            instance = cls()
            providers[instance.provider_id] = instance
        except Exception:
            logger.exception('Failed to instantiate hypervisor provider %s', cls.__name__)
    return providers


def get_providers() -> Dict[str, HypervisorProvider]:
    global _providers_cache
    if _providers_cache is None:
        _providers_cache = _build_providers()
    return _providers_cache


def get_provider(provider_id: str) -> Optional[HypervisorProvider]:
    return get_providers().get(str(provider_id or ''))


def _local_service_hints() -> List[str]:
    """Names of hypervisor-category services already visible locally
    (passive detection) — used as a cheap enrichment hint, the real
    availability probe stays each provider's ``detect()``.

    Cached briefly: ``detect_local_services()`` walks listening ports /
    processes and is too heavy to re-run on every UI refresh.
    """
    global _hints_cache
    import time
    now = time.monotonic()
    if _hints_cache is not None:
        ts, hints = _hints_cache
        if (now - ts) < _HINTS_TTL_S:
            return list(hints)
    try:
        from modules.system.hypervisor import detect_local_services
        hints = sorted({s.name for s in detect_local_services() if s.category == 'hypervisor'})
    except Exception:
        logger.debug('Local hypervisor service hint scan failed', exc_info=True)
        hints = []
    _hints_cache = (now, hints)
    return list(hints)


def detect_all(include_hints: bool = True) -> List[Dict[str, Any]]:
    """Probe every provider; returns one dict per provider:
    ``{provider_id, display_name, available, version, requires_config, detail}``.

    A provider whose probe blows up is reported ``available: False``
    rather than aborting the whole detection.
    """
    hints = _local_service_hints() if include_hints else []
    results: List[Dict[str, Any]] = []
    for provider_id, provider in get_providers().items():
        try:
            detection = provider.detect().to_dict()
        except Exception as e:
            logger.exception('detect() failed for provider %s', provider_id)
            detection = {
                'provider_id': provider_id,
                'display_name': provider.display_name or provider_id,
                'available': False,
                'version': None,
                'requires_config': False,
                'detail': f'Échec de la détection : {e}',
            }
        results.append(detection)
    if hints:
        # Passive process-based hints enrich the message when a provider's
        # own CLI probe said "absent" but a matching service is running
        # (e.g. VirtualBox installed outside the standard paths).
        lowered_hints = [h.lower() for h in hints]
        for detection in results:
            if detection.get('available'):
                continue
            name = str(detection.get('display_name') or '').lower()
            keyword = name.split('/')[0].split()[0] if name else ''
            matched = [h for h, low in zip(hints, lowered_hints) if keyword and keyword in low]
            if matched:
                extra = f"Indice local : service « {matched[0]} » détecté."
                detail = str(detection.get('detail') or '')
                detection['detail'] = f'{detail} {extra}'.strip()
        logger.info('Local hypervisor service hints: %s', ', '.join(hints))
    return results


def list_targets(provider_id: str, connection: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    provider = get_provider(provider_id)
    if provider is None:
        return error_list(f'Fournisseur d\'hyperviseur inconnu : {provider_id!r}')
    try:
        return provider.list_targets(connection=connection)
    except Exception as e:
        logger.exception('list_targets failed for provider %s', provider_id)
        return error_list(f'Erreur interne du fournisseur {provider.display_name} : {e}')


def list_vms(provider_id: str, target: str, connection: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    provider = get_provider(provider_id)
    if provider is None:
        return error_list(f'Fournisseur d\'hyperviseur inconnu : {provider_id!r}')
    try:
        return provider.list_vms(target, connection=connection)
    except Exception as e:
        logger.exception('list_vms failed for provider %s', provider_id)
        return error_list(f'Erreur interne du fournisseur {provider.display_name} : {e}')


def vm_action(
    provider_id: str,
    target: str,
    vm_id: str,
    action: str,
    vm_type: str = '',
    connection: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    provider = get_provider(provider_id)
    if provider is None:
        return action_error(f'Fournisseur d\'hyperviseur inconnu : {provider_id!r}')
    # Central kill-switch: read-only mode / profile policy blocks every
    # provider's mutations (providers may re-check, harmless).
    blocked = guard_destructive()
    if blocked is not None:
        return blocked
    try:
        return provider.vm_action(target, vm_id, action, vm_type=vm_type, connection=connection)
    except Exception as e:
        logger.exception('vm_action failed for provider %s', provider_id)
        return action_error(f'Erreur interne du fournisseur {provider.display_name} : {e}')
