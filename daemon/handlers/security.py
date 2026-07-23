"""Security privileged handlers (firewall mutations)."""
from __future__ import annotations

from typing import Any, Dict

from daemon.handlers import audit, ok, pop_actor


def _serialize_rules(profiles, rules):
    from dataclasses import asdict

    return {
        'profiles': [asdict(p) for p in profiles],
        'rules': [asdict(r) for r in rules],
    }


def firewall_list_rules(params: Dict[str, Any]) -> Dict[str, Any]:
    from modules.security.firewall import list_firewall_status_and_rules

    profiles, rules = list_firewall_status_and_rules()
    return ok(_serialize_rules(profiles, rules))


def firewall_block_ip(params: Dict[str, Any]) -> Dict[str, Any]:
    from modules.security.firewall import block_ip

    actor = pop_actor(params)
    ip = str(params.get('ip') or '').strip()
    result = block_ip(ip)
    audit(
        'security.firewall.block_ip',
        actor=actor,
        target=ip,
        details={'ip': ip},
        success=bool(result.success),
        message=result.message or '',
    )
    return ok({
        'success': result.success,
        'ip': result.ip,
        'message': result.message,
        'rule_name': result.rule_name,
    })


def firewall_set_rule_enabled(params: Dict[str, Any]) -> Dict[str, Any]:
    from modules.security.firewall import set_rule_enabled

    actor = pop_actor(params)
    name = str(params.get('name') or params.get('rule_name') or '')
    enabled = bool(params.get('enabled'))
    result = set_rule_enabled(name, enabled)
    audit(
        'security.firewall.set_rule_enabled',
        actor=actor,
        target=name,
        details={'enabled': enabled},
        success=bool(result.success),
        message=result.message or '',
    )
    return ok({
        'success': result.success,
        'ip': result.ip,
        'message': result.message,
        'rule_name': result.rule_name,
    })


def firewall_delete_rule(params: Dict[str, Any]) -> Dict[str, Any]:
    from modules.security.firewall import delete_rule

    actor = pop_actor(params)
    name = str(params.get('name') or params.get('rule_name') or '')
    result = delete_rule(name)
    audit(
        'security.firewall.delete_rule',
        actor=actor,
        target=name,
        success=bool(result.success),
        message=result.message or '',
    )
    return ok({
        'success': result.success,
        'ip': result.ip,
        'message': result.message,
        'rule_name': result.rule_name,
    })


def firewall_add_simple_rule(params: Dict[str, Any]) -> Dict[str, Any]:
    from modules.security.firewall import add_simple_rule

    actor = pop_actor(params)
    result = add_simple_rule(
        str(params.get('name') or ''),
        str(params.get('direction') or 'in'),
        str(params.get('action') or 'block'),
        str(params.get('protocol') or 'any'),
        str(params.get('local_port') or ''),
        str(params.get('remote_ip') or ''),
    )
    audit(
        'security.firewall.add_simple_rule',
        actor=actor,
        target=str(params.get('name') or ''),
        details=params,
        success=bool(result.success),
        message=result.message or '',
    )
    return ok({
        'success': result.success,
        'ip': result.ip,
        'message': result.message,
        'rule_name': result.rule_name,
    })


def firewall_reorder_rule(params: Dict[str, Any]) -> Dict[str, Any]:
    from modules.security.firewall import reorder_rule

    actor = pop_actor(params)
    name = str(params.get('name') or params.get('rule_name') or '')
    position = int(params.get('position') or params.get('row') or 0)
    result = reorder_rule(name, position)
    audit(
        'security.firewall.reorder_rule',
        actor=actor,
        target=name,
        details={'position': position},
        success=bool(result.success),
        message=result.message or '',
    )
    return ok({
        'success': result.success,
        'ip': result.ip,
        'message': result.message,
        'rule_name': result.rule_name,
    })


def register(dispatcher) -> None:
    dispatcher.register('security.firewall.list_rules', firewall_list_rules, rate_limit=30, timeout=30.0)
    dispatcher.register('security.firewall.block_ip', firewall_block_ip, rate_limit=30, timeout=30.0)
    dispatcher.register('security.firewall.set_rule_enabled', firewall_set_rule_enabled, rate_limit=30, timeout=30.0)
    dispatcher.register('security.firewall.delete_rule', firewall_delete_rule, rate_limit=20, timeout=30.0)
    dispatcher.register('security.firewall.add_simple_rule', firewall_add_simple_rule, rate_limit=20, timeout=30.0)
    dispatcher.register('security.firewall.reorder_rule', firewall_reorder_rule, rate_limit=30, timeout=30.0)
