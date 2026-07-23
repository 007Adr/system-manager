"""System privileged handlers (process, cleaner, Proxmox, SSH)."""
from __future__ import annotations

from typing import Any, Dict, List

from daemon.handlers import audit, ok, pop_actor


def process_kill_pid(params: Dict[str, Any]) -> Dict[str, Any]:
    from modules.system.process_control import kill_pid

    actor = pop_actor(params)
    pid = int(params.get('pid'))
    escalate_after = float(params.get('escalate_after', 2.0))
    result = kill_pid(pid, escalate_after=escalate_after)
    audit(
        'system.process.kill_pid',
        actor=actor,
        target=str(pid),
        details={'pid': pid, 'name': result.name},
        success=bool(result.success),
        message=result.error or '',
    )
    return ok({
        'success': result.success,
        'pid': result.pid,
        'name': result.name,
        'error': result.error,
    })


def process_kill_tree(params: Dict[str, Any]) -> Dict[str, Any]:
    from modules.system.process_control import kill_process_tree

    actor = pop_actor(params)
    pid = int(params.get('pid'))
    result = kill_process_tree(pid)
    audit(
        'system.process.kill_tree',
        actor=actor,
        target=str(pid),
        details={'killed_count': result.killed_count, 'failed': result.failed},
        success=bool(result.success),
        message='',
    )
    return ok({
        'success': result.success,
        'root_pid': result.root_pid,
        'killed_count': result.killed_count,
        'failed': result.failed,
    })


def cleaner_run_full_cleanup(params: Dict[str, Any]) -> Dict[str, Any]:
    from modules.system.cleaner import run_full_cleanup

    actor = pop_actor(params)
    dry_run = bool(params.get('dry_run', False))
    result = run_full_cleanup(dry_run=dry_run)
    audit(
        'system.cleaner.run_full_cleanup',
        actor=actor,
        details={'dry_run': dry_run},
        success=bool(result.get('success', True)),
        message=str(result.get('message') or ''),
        dry_run=dry_run,
    )
    return ok(result)


def cleaner_clean_temp_files(params: Dict[str, Any]) -> Dict[str, Any]:
    from modules.system.cleaner import clean_temp_files

    actor = pop_actor(params)
    dry_run = bool(params.get('dry_run', True))
    result = clean_temp_files(dry_run=dry_run)
    audit(
        'system.cleaner.clean_temp_files',
        actor=actor,
        details={'dry_run': dry_run},
        success=True,
        message=str(result.get('message') or ''),
        dry_run=dry_run,
    )
    return ok(result)


def proxmox_vm_action(params: Dict[str, Any]) -> Dict[str, Any]:
    from modules.system.proxmox import vm_action

    actor = pop_actor(params)
    result = vm_action(
        str(params.get('host') or ''),
        str(params.get('user') or ''),
        str(params.get('token_name') or ''),
        str(params.get('token_value') or ''),
        str(params.get('node') or ''),
        int(params.get('vmid')),
        str(params.get('vm_type') or 'qemu'),
        str(params.get('action') or 'start'),
        verify_ssl=bool(params.get('verify_ssl', False)),
    )
    audit(
        'system.proxmox.vm_action',
        actor=actor,
        target=f"{params.get('vm_type')}:{params.get('vmid')}",
        details={
            'action': params.get('action'),
            'host': params.get('host'),
            'node': params.get('node'),
        },
        success=bool(result.get('success')),
        message=str(result.get('message') or result.get('error') or ''),
    )
    return ok(result)


def ssh_run_commands(params: Dict[str, Any]) -> Dict[str, Any]:
    """Execute SSH commands and return collected yields (non-streaming for RPC)."""
    from modules.network.ssh_client import run_commands

    actor = pop_actor(params)
    host = str(params.get('host') or '')
    port = int(params.get('port') or 22)
    username = str(params.get('username') or params.get('user') or '')
    password = params.get('password')
    key_filename = params.get('key_filename')
    commands = params.get('commands') or []
    if isinstance(commands, str):
        commands = [commands]
    commands = [str(c) for c in commands]

    items: List[Dict[str, Any]] = []
    ok_all = True
    try:
        for command, output, exit_status in run_commands(
            host, port, username, password, commands, key_filename=key_filename,
        ):
            items.append({
                'command': command,
                'output': output,
                'exit_status': exit_status,
            })
            if command == '<connexion>' and exit_status is None:
                # may still be success message; leave ok_all as-is unless error-like
                if output and any(w in output.lower() for w in ('refus', 'erreur', 'manquant', 'échoué', 'echec')):
                    ok_all = False
            elif exit_status not in (0, None):
                ok_all = False
    except Exception as exc:
        ok_all = False
        items.append({'command': '<erreur>', 'output': str(exc), 'exit_status': None})

    audit(
        'system.ssh.run_commands',
        actor=actor,
        target=f'{username}@{host}:{port}',
        details={'commands': commands, 'count': len(items)},
        success=ok_all,
        message='',
    )
    return ok({'success': ok_all, 'items': items})


def register(dispatcher) -> None:
    dispatcher.register('system.process.kill_pid', process_kill_pid, rate_limit=30, timeout=30.0)
    dispatcher.register('system.process.kill_tree', process_kill_tree, rate_limit=15, timeout=60.0)
    dispatcher.register('system.cleaner.run_full_cleanup', cleaner_run_full_cleanup, rate_limit=5, timeout=180.0)
    dispatcher.register('system.cleaner.clean_temp_files', cleaner_clean_temp_files, rate_limit=10, timeout=120.0)
    dispatcher.register('system.proxmox.vm_action', proxmox_vm_action, rate_limit=20, timeout=60.0)
    dispatcher.register('system.ssh.run_commands', ssh_run_commands, rate_limit=10, timeout=300.0)
