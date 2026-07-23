"""Privileged operation helpers: prefer daemon RPC, fall back to in-process.

UI views call these instead of importing ``modules.*`` mutation APIs directly
when daemon mode is active. Read-only / degraded mode is handled by
:mod:`ui.services.daemon_status`.
"""
from __future__ import annotations

from typing import Any, Dict, Iterator, List, Optional, Tuple

from client.ipc_client import DaemonUnavailable, get_daemon_client, should_use_daemon
from core.logging_config import get_logger

logger = get_logger(__name__)


def _unwrap(result: Any) -> Any:
    """Handlers return ``{ok, data}``; unwrap ``data`` when present."""
    if isinstance(result, dict) and 'data' in result and 'ok' in result:
        return result['data']
    return result


def _call(
    method: str,
    params: Optional[Dict[str, Any]] = None,
    *,
    timeout: Optional[float] = None,
) -> Any:
    return _unwrap(get_daemon_client().call(method, params or {}, timeout=timeout))


# --- Firewall --------------------------------------------------------------

def firewall_list_rules():
    if should_use_daemon():
        data = _call('security.firewall.list_rules', {})
        from modules.security.firewall import FirewallProfile, FirewallRule
        profiles = [FirewallProfile(**p) for p in (data.get('profiles') or [])]
        rules = [FirewallRule(**r) for r in (data.get('rules') or [])]
        return profiles, rules
    from modules.security.firewall import list_firewall_status_and_rules
    return list_firewall_status_and_rules()


def firewall_block_ip(ip: str):
    from modules.security.firewall import FirewallActionResult, block_ip
    if should_use_daemon():
        data = _call('security.firewall.block_ip', {'ip': ip})
        return FirewallActionResult(
            success=bool(data.get('success')),
            ip=str(data.get('ip') or ip),
            message=str(data.get('message') or ''),
            rule_name=str(data.get('rule_name') or ''),
        )
    return block_ip(ip)


def firewall_set_rule_enabled(name: str, enabled: bool):
    from modules.security.firewall import FirewallActionResult, set_rule_enabled
    if should_use_daemon():
        data = _call('security.firewall.set_rule_enabled', {'name': name, 'enabled': enabled})
        return FirewallActionResult(
            success=bool(data.get('success')),
            message=str(data.get('message') or ''),
            rule_name=str(data.get('rule_name') or name),
        )
    return set_rule_enabled(name, enabled)


def firewall_delete_rule(name: str):
    from modules.security.firewall import FirewallActionResult, delete_rule
    if should_use_daemon():
        data = _call('security.firewall.delete_rule', {'name': name})
        return FirewallActionResult(
            success=bool(data.get('success')),
            message=str(data.get('message') or ''),
            rule_name=str(data.get('rule_name') or name),
        )
    return delete_rule(name)


def firewall_add_simple_rule(name, direction, action, protocol, local_port, remote_ip):
    from modules.security.firewall import FirewallActionResult, add_simple_rule
    if should_use_daemon():
        data = _call('security.firewall.add_simple_rule', {
            'name': name, 'direction': direction, 'action': action,
            'protocol': protocol, 'local_port': local_port, 'remote_ip': remote_ip,
        })
        return FirewallActionResult(
            success=bool(data.get('success')),
            message=str(data.get('message') or ''),
            rule_name=str(data.get('rule_name') or name),
        )
    return add_simple_rule(name, direction, action, protocol, local_port, remote_ip)


def firewall_reorder_rule(name: str, position: int):
    from modules.security.firewall import FirewallActionResult, reorder_rule
    if should_use_daemon():
        data = _call('security.firewall.reorder_rule', {'name': name, 'position': position})
        return FirewallActionResult(
            success=bool(data.get('success')),
            message=str(data.get('message') or ''),
            rule_name=str(data.get('rule_name') or name),
        )
    return reorder_rule(name, position)


# --- Process ---------------------------------------------------------------

def process_kill_pid(pid: int, escalate_after: float = 2.0):
    from modules.system.process_control import ProcessActionResult, kill_pid
    if should_use_daemon():
        data = _call('system.process.kill_pid', {'pid': pid, 'escalate_after': escalate_after})
        return ProcessActionResult(
            success=bool(data.get('success')),
            pid=int(data.get('pid') if data.get('pid') is not None else pid),
            name=data.get('name'),
            error=data.get('error'),
        )
    return kill_pid(pid, escalate_after=escalate_after)


def process_kill_tree(pid: int):
    from modules.system.process_control import TreeActionResult, kill_process_tree
    if should_use_daemon():
        data = _call('system.process.kill_tree', {'pid': pid})
        return TreeActionResult(
            success=bool(data.get('success')),
            root_pid=data.get('root_pid'),
            killed_count=int(data.get('killed_count') or 0),
            failed=list(data.get('failed') or []),
        )
    return kill_process_tree(pid)


# --- Cleaner ---------------------------------------------------------------

def cleaner_run_full_cleanup(dry_run: bool = False) -> Dict[str, Any]:
    if should_use_daemon():
        return _call('system.cleaner.run_full_cleanup', {'dry_run': dry_run}) or {}
    from modules.system.cleaner import run_full_cleanup
    return run_full_cleanup(dry_run=dry_run)


def cleaner_clean_temp_files(dry_run: bool = True) -> Dict[str, Any]:
    if should_use_daemon():
        return _call('system.cleaner.clean_temp_files', {'dry_run': dry_run}) or {}
    from modules.system.cleaner import clean_temp_files
    return clean_temp_files(dry_run=dry_run)


# --- Proxmox / SSH ---------------------------------------------------------

def proxmox_vm_action(
    host, user, token_name, token_value, node, vmid, vm_type, action, verify_ssl=False,
) -> Dict[str, Any]:
    if should_use_daemon():
        return _call('system.proxmox.vm_action', {
            'host': host, 'user': user, 'token_name': token_name,
            'token_value': token_value, 'node': node, 'vmid': vmid,
            'vm_type': vm_type, 'action': action, 'verify_ssl': verify_ssl,
        }) or {}
    from modules.system.proxmox import vm_action
    return vm_action(host, user, token_name, token_value, node, vmid, vm_type, action, verify_ssl)


# --- Hyperviseurs (couche agnostique system.hv.*) ---------------------------

def hv_detect() -> List[Dict[str, Any]]:
    """Detected hypervisor providers:
    ``[{provider_id, display_name, available, version, requires_config, detail}]``."""
    if should_use_daemon():
        data = _call('system.hv.detect', {}) or {}
        return list(data.get('providers') or [])
    from modules.system.hypervisors import registry
    return registry.detect_all()


def hv_list_targets(provider_id: str, connection: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    if should_use_daemon():
        data = _call('system.hv.list_targets', {
            'provider_id': provider_id, 'connection': connection,
        }) or {}
        return list(data.get('targets') or [])
    from modules.system.hypervisors import registry
    return registry.list_targets(provider_id, connection=connection)


def hv_list_vms(provider_id: str, target: str, connection: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    if should_use_daemon():
        data = _call('system.hv.list_vms', {
            'provider_id': provider_id, 'target': target, 'connection': connection,
        }) or {}
        return list(data.get('vms') or [])
    from modules.system.hypervisors import registry
    return registry.list_vms(provider_id, target, connection=connection)


def hv_vm_action(
    provider_id: str,
    target: str,
    vm_id: str,
    action: str,
    vm_type: str = '',
    connection: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    if should_use_daemon():
        return _call('system.hv.vm_action', {
            'provider_id': provider_id, 'target': target, 'vm_id': vm_id,
            'action': action, 'vm_type': vm_type, 'connection': connection,
        }) or {}
    from modules.system.hypervisors import registry
    return registry.vm_action(provider_id, target, vm_id, action, vm_type=vm_type, connection=connection)


def ssh_run_commands(
    host: str,
    port: int,
    username: str,
    password: Optional[str],
    commands: List[str],
    key_filename: Optional[str] = None,
    stop_flag=None,
) -> Iterator[Tuple[str, str, Optional[int]]]:
    """Yields ``(command, output, exit_status)`` like ``ssh_client.run_commands``.

    Via daemon the stream is collected server-side then replayed.
    ``stop_flag`` is honoured only in direct (non-daemon) mode.
    """
    if should_use_daemon():
        data = _call('system.ssh.run_commands', {
            'host': host, 'port': port, 'username': username,
            'password': password, 'commands': commands,
            'key_filename': key_filename,
        }) or {}
        for item in data.get('items') or []:
            yield (
                str(item.get('command') or ''),
                str(item.get('output') or ''),
                item.get('exit_status'),
            )
        return
    from modules.network.ssh_client import run_commands
    yield from run_commands(
        host, port, username, password, commands,
        key_filename=key_filename,
        stop_flag=stop_flag,
    )


# --- VPN / ZTNA (network.vpn.*) --------------------------------------------

def vpn_detect() -> List[Dict[str, Any]]:
    """``[{id, label, installed, service_running, connected, active_domain,
    domains, capabilities, detail, binary_path}, ...]``."""
    if should_use_daemon():
        data = _call('network.vpn.detect', {}) or {}
        return list(data.get('vpns') or [])
    from modules.network.ztna_control import detect_installed_vpns
    return detect_installed_vpns()


def vpn_status(client: Optional[str] = None) -> Any:
    """One status dict when ``client`` is set; otherwise the full list."""
    if should_use_daemon():
        params: Dict[str, Any] = {}
        if client:
            params['client'] = client
        data = _call('network.vpn.status', params) or {}
        if client:
            return data.get('vpn') or {}
        return list(data.get('vpns') or [])
    from modules.network.ztna_control import get_vpn_status
    return get_vpn_status(client)


def vpn_set_active_domain(client: str, domain: str) -> Dict[str, Any]:
    """Switch active domain/profile. Twingate on Windows may take minutes."""
    import sys
    if should_use_daemon():
        timeout = 300.0 if (
            str(client).lower() == 'twingate' and sys.platform.startswith('win')
        ) else 120.0
        return _call(
            'network.vpn.set_active_domain',
            {'client': client, 'domain': domain},
            timeout=timeout,
        ) or {}
    from modules.network.ztna_control import activate_domain
    success, message = activate_domain(client, domain)
    return {'success': success, 'message': message, 'client': client, 'domain': domain}


def vpn_connect(client: str, domain: Optional[str] = None) -> Dict[str, Any]:
    if should_use_daemon():
        params: Dict[str, Any] = {'client': client}
        if domain:
            params['domain'] = domain
        return _call('network.vpn.connect', params) or {}
    from modules.network.ztna_control import connect
    success, message = connect(client, domain)
    return {'success': success, 'message': message, 'client': client, 'domain': domain}


def vpn_disconnect(client: str) -> Dict[str, Any]:
    if should_use_daemon():
        return _call('network.vpn.disconnect', {'client': client}) or {}
    from modules.network.ztna_control import disconnect
    success, message = disconnect(client)
    return {'success': success, 'message': message, 'client': client}
