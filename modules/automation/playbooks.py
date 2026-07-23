"""YAML playbooks: load, Jinja2-render, and execute steps (SSH / Proxmox /
firewall / local_cmd) with optional dry-run.

Playbook directory: ``get_config_path('playbooks')``. Sample YAML files are
created on first run via :func:`ensure_sample_playbooks`.
"""
from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Tuple

from core.logging_config import get_logger
from core.paths import get_config_path

logger = get_logger(__name__)

_PLAYBOOKS_DIR = get_config_path('playbooks')

try:
    import yaml as _yaml
except ImportError:  # pragma: no cover
    _yaml = None  # type: ignore[assignment]

try:
    from jinja2 import Template as _JinjaTemplate
except ImportError:  # pragma: no cover
    _JinjaTemplate = None  # type: ignore[assignment,misc]


def _playbooks_dir() -> str:
    path = _PLAYBOOKS_DIR
    try:
        os.makedirs(path, exist_ok=True)
    except OSError:
        logger.debug('Could not create playbooks dir %s', path, exc_info=True)
    return path


def ensure_sample_playbooks() -> None:
    """Create 1–2 sample YAML playbooks if the directory is empty / missing."""
    directory = _playbooks_dir()
    try:
        existing = [f for f in os.listdir(directory) if f.endswith(('.yml', '.yaml'))]
    except OSError:
        existing = []
    if existing:
        return

    samples = {
        'restart_ssh_hint.yaml': """\
name: restart_ssh_hint
description: Suggestion — vérifier le service SSH distant (observe/suggest).
mode_default: suggest
zone: lan
steps:
  - type: ssh
    host: "{{ host }}"
    user: "{{ user }}"
    commands:
      - "systemctl status sshd || service ssh status || echo 'SSH check'"
""",
        'block_suspicious_ip.yaml': """\
name: block_suspicious_ip
description: Bloquer une IP suspecte via le pare-feu local.
mode_default: suggest
zone: security
steps:
  - type: firewall
    action: block_ip
    ip: "{{ ip }}"
""",
    }
    for filename, content in samples.items():
        path = os.path.join(directory, filename)
        try:
            with open(path, 'w', encoding='utf-8') as f:
                f.write(content)
        except OSError:
            logger.warning('Failed to write sample playbook %s', path, exc_info=True)


def _render(value: Any, context: Dict[str, Any]) -> Any:
    if not isinstance(value, str):
        if isinstance(value, list):
            return [_render(v, context) for v in value]
        if isinstance(value, dict):
            return {k: _render(v, context) for k, v in value.items()}
        return value
    if _JinjaTemplate is None:
        # Naive {{ key }} substitution when Jinja2 is missing.
        out = value
        for key, val in (context or {}).items():
            out = out.replace('{{ ' + str(key) + ' }}', str(val))
            out = out.replace('{{' + str(key) + '}}', str(val))
        return out
    try:
        return _JinjaTemplate(value).render(**(context or {}))
    except Exception:
        logger.debug('Jinja2 render failed for %r', value, exc_info=True)
        return value


def _audit(action: str, details: Optional[dict] = None, dry_run: bool = False,
           success: bool = True, message: str = '', target: str = '') -> None:
    try:
        from modules.security.audit_logger import log_audit
        log_audit(
            action,
            details=details or {},
            actor='playbook',
            target=target,
            dry_run=dry_run,
            success=success,
            message=message,
        )
    except Exception:
        logger.debug('log_audit failed', exc_info=True)


def load_playbooks() -> List[Dict[str, Any]]:
    """Load all YAML playbooks from the config playbooks directory."""
    ensure_sample_playbooks()
    if _yaml is None:
        logger.warning('PyYAML not installed; cannot load playbooks')
        return []

    directory = _playbooks_dir()
    results: List[Dict[str, Any]] = []
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return []

    for name in names:
        if not name.endswith(('.yml', '.yaml')):
            continue
        path = os.path.join(directory, name)
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = _yaml.safe_load(f)
            if not isinstance(data, dict):
                continue
            data.setdefault('name', os.path.splitext(name)[0])
            data['_file'] = name
            results.append(data)
        except Exception:
            logger.warning('Failed to load playbook %s', path, exc_info=True)
    return results


def _exec_ssh(step: Dict[str, Any], context: Dict[str, Any], dry_run: bool,
              messages: List[str]) -> bool:
    host = step.get('host') or context.get('host') or ''
    user = step.get('user') or context.get('user') or ''
    password = step.get('password') or context.get('password')
    key = step.get('key') or context.get('key') or context.get('key_filename')
    port = int(step.get('port') or context.get('port') or 22)
    commands = step.get('commands') or []
    if isinstance(commands, str):
        commands = [commands]
    commands = [str(c) for c in commands if str(c).strip()]

    if not host or not user or (not password and not key):
        messages.append(
            f'SSH ignoré ({host or "?"}@{user or "?"}): host/user/password ou clé manquants dans le contexte.'
        )
        return True

    if dry_run:
        messages.append(f'[dry-run] SSH {user}@{host}:{port} → {commands}')
        return True

    try:
        from client.privileged import ssh_run_commands
    except Exception as exc:
        messages.append(f'SSH indisponible: {exc}')
        return False

    ok = True
    for command, output, exit_status in ssh_run_commands(
        host, port, user, password, commands, key_filename=key,
    ):
        messages.append(f'SSH {command}: exit={exit_status}\n{output}')
        if exit_status not in (0, None) and command != '<connexion>':
            ok = False
        if command == '<connexion>' and exit_status is None and 'réuss' not in (output or '').lower():
            # connection-level failure messages
            if 'refus' in (output or '').lower() or 'erreur' in (output or '').lower() or 'manquant' in (output or '').lower():
                ok = False
    return ok


def _exec_proxmox(step: Dict[str, Any], context: Dict[str, Any], dry_run: bool,
                  messages: List[str]) -> bool:
    action = (step.get('action') or 'start').lower()
    vmid = step.get('vmid') or context.get('vmid')
    node = step.get('node') or context.get('node')
    vm_type = step.get('vm_type') or context.get('vm_type') or 'qemu'

    host = step.get('host') or context.get('proxmox_host') or context.get('host')
    user = step.get('user') or context.get('proxmox_user') or context.get('user')
    token_name = step.get('token_name') or context.get('token_name')
    token_value = step.get('token_value') or context.get('token_value')
    verify_ssl = bool(step.get('verify_ssl', context.get('verify_ssl', False)))

    if not all([host, user, token_name, token_value, node, vmid]):
        messages.append(
            'Proxmox ignoré: connexion (host/user/token) ou node/vmid manquants dans le contexte.'
        )
        return True

    if dry_run:
        messages.append(f'[dry-run] Proxmox {action} {vm_type} {vmid} on {node}@{host}')
        return True

    try:
        from client.privileged import proxmox_vm_action
        result = proxmox_vm_action(
            str(host), str(user), str(token_name), str(token_value),
            str(node), int(vmid), str(vm_type), action, verify_ssl=verify_ssl,
        )
    except Exception as exc:
        messages.append(f'Proxmox échec: {exc}')
        return False

    if result.get('success'):
        messages.append(result.get('message') or f'Proxmox {action} OK')
        return True
    messages.append(result.get('error') or 'Proxmox action échouée')
    return False


def _exec_firewall(step: Dict[str, Any], context: Dict[str, Any], dry_run: bool,
                   messages: List[str]) -> bool:
    action = (step.get('action') or 'block_ip').lower()
    ip = step.get('ip') or context.get('ip') or ''
    if not ip:
        messages.append('Firewall ignoré: IP manquante.')
        return True
    if action != 'block_ip':
        messages.append(f'Action firewall non supportée: {action}')
        return False
    if dry_run:
        messages.append(f'[dry-run] Firewall block_ip {ip}')
        return True
    try:
        from client.privileged import firewall_block_ip
        result = firewall_block_ip(str(ip))
    except Exception as exc:
        messages.append(f'Firewall échec: {exc}')
        return False
    messages.append(result.message or ('OK' if result.success else 'Échec'))
    return bool(result.success)


def _exec_local_cmd(step: Dict[str, Any], context: Dict[str, Any], dry_run: bool,
                    messages: List[str]) -> bool:
    cmd = step.get('command') or step.get('cmd') or ''
    if isinstance(cmd, list):
        argv = [str(x) for x in cmd]
    else:
        argv = str(cmd).split()
    if not argv:
        messages.append('local_cmd ignoré: commande vide.')
        return True
    if dry_run:
        messages.append(f'[dry-run] local_cmd {" ".join(argv)}')
        return True
    try:
        from core.safe_subprocess import run as safe_run
        result = safe_run(argv, timeout=float(step.get('timeout', 30)))
        messages.append(f'local_cmd exit={result.returncode}\n{result.stdout or ""}{result.stderr or ""}')
        return result.returncode == 0
    except Exception as exc:
        messages.append(f'local_cmd échec: {exc}')
        return False


def run_playbook(
    name: str,
    context: Optional[Dict[str, Any]] = None,
    dry_run: bool = True,
) -> Tuple[bool, List[str]]:
    """Execute a named playbook. Returns ``(success, messages)``."""
    context = dict(context or {})
    messages: List[str] = []
    playbooks = load_playbooks()
    playbook = next((p for p in playbooks if p.get('name') == name), None)
    if playbook is None:
        msg = f'Playbook introuvable: {name}'
        _audit('playbook.run', {'name': name}, dry_run=dry_run, success=False, message=msg, target=name)
        return False, [msg]

    steps = playbook.get('steps') or []
    if not isinstance(steps, list):
        msg = f'Playbook {name}: steps invalides'
        _audit('playbook.run', {'name': name}, dry_run=dry_run, success=False, message=msg, target=name)
        return False, [msg]

    messages.append(
        f"Exécution playbook '{name}' "
        f"({'dry-run' if dry_run else 'apply'}) — {len(steps)} étape(s)."
    )
    overall_ok = True
    for idx, raw_step in enumerate(steps):
        if not isinstance(raw_step, dict):
            messages.append(f'Étape {idx + 1}: format invalide, ignorée.')
            continue
        step = _render(raw_step, context)
        step_type = str(step.get('type') or '').lower()
        messages.append(f'--- Étape {idx + 1} ({step_type}) ---')
        if step_type == 'ssh':
            ok = _exec_ssh(step, context, dry_run, messages)
        elif step_type == 'proxmox':
            ok = _exec_proxmox(step, context, dry_run, messages)
        elif step_type == 'firewall':
            ok = _exec_firewall(step, context, dry_run, messages)
        elif step_type == 'local_cmd':
            ok = _exec_local_cmd(step, context, dry_run, messages)
        else:
            messages.append(f'Type d\'étape inconnu: {step_type}')
            ok = False
        if not ok:
            overall_ok = False

    _audit(
        'playbook.run',
        {'name': name, 'steps': len(steps), 'dry_run': dry_run},
        dry_run=dry_run,
        success=overall_ok,
        message='; '.join(messages[-3:]),
        target=name,
    )
    return overall_ok, messages
