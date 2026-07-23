"""VPN / ZTNA RPC handlers (``network.vpn.*``)."""
from __future__ import annotations

import sys
from typing import Any, Dict

from daemon.handlers import audit, ok, pop_actor


def vpn_detect(params: Dict[str, Any]) -> Dict[str, Any]:
    from modules.network.ztna_control import detect_installed_vpns

    pop_actor(params)
    return ok({'vpns': detect_installed_vpns()})


def vpn_status(params: Dict[str, Any]) -> Dict[str, Any]:
    from modules.network.ztna_control import get_vpn_status

    pop_actor(params)
    client = params.get('client')
    client_s = str(client).strip() if client else None
    status = get_vpn_status(client_s)
    if client_s:
        return ok({'vpn': status})
    return ok({'vpns': status})


def vpn_set_active_domain(params: Dict[str, Any]) -> Dict[str, Any]:
    from modules.network.ztna_control import activate_domain

    actor = pop_actor(params)
    client = str(params.get('client') or '').strip()
    domain = str(params.get('domain') or params.get('network') or '').strip()
    success, message = activate_domain(client, domain)
    audit(
        'network.vpn.set_active_domain',
        actor=actor,
        target=f'{client}:{domain}',
        details={'client': client, 'domain': domain},
        success=bool(success),
        message=message or '',
    )
    return ok({'success': success, 'message': message, 'client': client, 'domain': domain})


def vpn_connect(params: Dict[str, Any]) -> Dict[str, Any]:
    from modules.network.ztna_control import connect

    actor = pop_actor(params)
    client = str(params.get('client') or '').strip()
    domain = params.get('domain') or params.get('network')
    domain_s = str(domain).strip() if domain else None
    success, message = connect(client, domain_s)
    audit(
        'network.vpn.connect',
        actor=actor,
        target=f'{client}:{domain_s or ""}',
        details={'client': client, 'domain': domain_s},
        success=bool(success),
        message=message or '',
    )
    return ok({'success': success, 'message': message, 'client': client, 'domain': domain_s})


def vpn_disconnect(params: Dict[str, Any]) -> Dict[str, Any]:
    from modules.network.ztna_control import disconnect

    actor = pop_actor(params)
    client = str(params.get('client') or '').strip()
    success, message = disconnect(client)
    audit(
        'network.vpn.disconnect',
        actor=actor,
        target=client,
        details={'client': client},
        success=bool(success),
        message=message or '',
    )
    return ok({'success': success, 'message': message, 'client': client})


def register(dispatcher) -> None:
    dispatcher.register('network.vpn.detect', vpn_detect, rate_limit=30, timeout=30.0)
    dispatcher.register('network.vpn.status', vpn_status, rate_limit=30, timeout=30.0)
    # Twingate Windows MSI reconfigure can take several minutes
    set_timeout = 300.0 if sys.platform.startswith('win') else 120.0
    dispatcher.register(
        'network.vpn.set_active_domain',
        vpn_set_active_domain,
        rate_limit=10,
        timeout=set_timeout,
    )
    dispatcher.register('network.vpn.connect', vpn_connect, rate_limit=15, timeout=90.0)
    dispatcher.register('network.vpn.disconnect', vpn_disconnect, rate_limit=15, timeout=60.0)
