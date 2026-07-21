"""Firewall inspection utilities for Windows and Linux.
"""
from dataclasses import dataclass
from typing import List, Optional
import subprocess
import sys
import logging
import json

from core.destructive_guard import DestructiveBlockedError, check_destructive_allowed
from core.safe_subprocess import SubprocessError, run as safe_run, validate_ip

logger = logging.getLogger('system_manager.security.firewall')


@dataclass
class FirewallProfile:
    name: str
    enabled: bool


@dataclass
class FirewallActionResult:
    """Result of a mutating firewall action (`block_ip` and rule editors).
    Never raised by callers — this is designed to be returned straight out
    of a `FuncWorker` so the UI thread can render `message` directly."""
    success: bool
    ip: str = ''
    message: str = ''
    rule_name: str = ''


@dataclass
class FirewallRule:
    name: str
    display_name: Optional[str]
    enabled: Optional[bool]
    direction: Optional[str]
    action: Optional[str]
    profile: Optional[str]
    protocol: Optional[str]
    local_port: Optional[str]
    remote_port: Optional[str]
    program: Optional[str]


def _windows_profiles_and_rules() -> (List[FirewallProfile], List[FirewallRule]):
    profiles: List[FirewallProfile] = []
    rules: List[FirewallRule] = []
    try:
        # profiles via PowerShell Get-NetFirewallProfile
        ps_prof = "Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json"
        prof_proc = subprocess.run(['powershell', '-NoProfile', '-Command', ps_prof], capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=5)
        prof_out = prof_proc.stdout.strip()
        if prof_out:
            parsed = json.loads(prof_out)
            items = parsed if isinstance(parsed, list) else [parsed]
            for it in items:
                profiles.append(FirewallProfile(name=it.get('Name'), enabled=bool(it.get('Enabled'))))
    except Exception as e:
        logger.debug('Get-NetFirewallProfile failed: %s', e)

    try:
        ps_rules = (
            "Get-NetFirewallRule | Select-Object Name,DisplayName,Enabled,Direction,Action,Profile,Protocol,LocalPort,RemotePort,Program | ConvertTo-Json"
        )
        proc = subprocess.run(['powershell', '-NoProfile', '-Command', ps_rules], capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=8)
        out = proc.stdout.strip()
        if out:
            parsed = json.loads(out)
            items = parsed if isinstance(parsed, list) else [parsed]
            for it in items:
                rules.append(FirewallRule(
                    name=it.get('Name'),
                    display_name=it.get('DisplayName'),
                    enabled=bool(it.get('Enabled')) if it.get('Enabled') is not None else None,
                    direction=it.get('Direction'),
                    action=it.get('Action'),
                    profile=it.get('Profile'),
                    protocol=it.get('Protocol'),
                    local_port=it.get('LocalPort'),
                    remote_port=it.get('RemotePort'),
                    program=it.get('Program')
                ))
    except Exception as e:
        logger.debug('Get-NetFirewallRule failed: %s', e)

    return profiles, rules


def _linux_profiles_and_rules() -> (List[FirewallProfile], List[FirewallRule]):
    profiles: List[FirewallProfile] = []
    rules: List[FirewallRule] = []
    # try ufw
    try:
        proc = subprocess.run(['ufw', 'status', 'verbose'], capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=4)
        out = proc.stdout.strip()
        if out:
            # parse lines to find 'Status: active' and rules lines
            enabled = 'Status: active' in out
            profiles.append(FirewallProfile(name='ufw', enabled=enabled))
            # capture rule-like lines
            for line in out.splitlines():
                if 'ALLOW' in line or 'DENY' in line or 'ALLOW IN' in line or 'DENY IN' in line:
                    parts = line.split()
                    # naive mapping
                    rules.append(FirewallRule(name=line.strip(), display_name=line.strip(), enabled=None, direction=None, action=None, profile=None, protocol=None, local_port=None, remote_port=None, program=None))
            return profiles, rules
    except Exception:
        pass
    # fallback iptables
    try:
        proc = subprocess.run(['iptables', '-L', '-n', '-v'], capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=4)
        out = proc.stdout.strip()
        if out:
            profiles.append(FirewallProfile(name='iptables', enabled=True))
            # naive: each chain header and rule lines appended
            for line in out.splitlines():
                if line.startswith('Chain'):
                    rules.append(FirewallRule(name=line.strip(), display_name=line.strip(), enabled=None, direction=None, action=None, profile=None, protocol=None, local_port=None, remote_port=None, program=None))
            return profiles, rules
    except Exception:
        pass

    return profiles, rules


def list_firewall_status_and_rules():
    if sys.platform.startswith('win'):
        return _windows_profiles_and_rules()
    else:
        return _linux_profiles_and_rules()


def _guard(action: str) -> Optional[FirewallActionResult]:
    try:
        check_destructive_allowed(action)
    except DestructiveBlockedError as e:
        return FirewallActionResult(success=False, message=str(e))
    return None


def set_rule_enabled(rule_name: str, enabled: bool) -> FirewallActionResult:
    """Enable or disable an existing firewall rule by name."""
    blocked = _guard('set_rule_enabled')
    if blocked is not None:
        return blocked
    name = (rule_name or '').strip()
    if not name:
        return FirewallActionResult(success=False, message='Nom de règle vide.')

    if sys.platform.startswith('win'):
        state = 'yes' if enabled else 'no'
        try:
            result = safe_run([
                'netsh', 'advfirewall', 'firewall', 'set', 'rule',
                f'name={name}', f'new', f'enable={state}',
            ], timeout=15.0)
        except SubprocessError as e:
            return FirewallActionResult(success=False, rule_name=name, message=str(e))
        if result.returncode != 0:
            err = (result.stderr or result.stdout or '').strip()
            return FirewallActionResult(
                success=False, rule_name=name,
                message=err or f'netsh a échoué (code {result.returncode})',
            )
        verb = 'activée' if enabled else 'désactivée'
        return FirewallActionResult(
            success=True, rule_name=name,
            message=f'Règle « {name} » {verb}.',
        )

    # Linux ufw: enable/disable by rule number isn't reliable by name; try
    # iptables comment-less best-effort via ufw status numbered is out of
    # scope — report honestly.
    return FirewallActionResult(
        success=False, rule_name=name,
        message='Activation/désactivation par nom non supportée hors Windows (netsh).',
    )


def delete_rule(rule_name: str) -> FirewallActionResult:
    """Delete a firewall rule by name."""
    blocked = _guard('delete_rule')
    if blocked is not None:
        return blocked
    name = (rule_name or '').strip()
    if not name:
        return FirewallActionResult(success=False, message='Nom de règle vide.')

    if sys.platform.startswith('win'):
        try:
            result = safe_run([
                'netsh', 'advfirewall', 'firewall', 'delete', 'rule',
                f'name={name}',
            ], timeout=15.0)
        except SubprocessError as e:
            return FirewallActionResult(success=False, rule_name=name, message=str(e))
        if result.returncode != 0:
            err = (result.stderr or result.stdout or '').strip()
            return FirewallActionResult(
                success=False, rule_name=name,
                message=err or f'netsh a échoué (code {result.returncode})',
            )
        return FirewallActionResult(success=True, rule_name=name, message=f'Règle « {name} » supprimée.')

    try:
        result = safe_run(['ufw', 'delete', 'allow', name], timeout=15.0)
        if result.returncode == 0:
            return FirewallActionResult(success=True, rule_name=name, message=f'Règle ufw « {name} » supprimée.')
    except SubprocessError:
        pass
    return FirewallActionResult(
        success=False, rule_name=name,
        message='Suppression de règle non supportée ou règle introuvable sur cette plateforme.',
    )


def add_simple_rule(
    name: str,
    direction: str = 'in',
    action: str = 'block',
    protocol: str = 'any',
    local_port: str = '',
    remote_ip: str = '',
) -> FirewallActionResult:
    """Create a simple named firewall rule (Windows netsh / Linux ufw)."""
    blocked = _guard('add_simple_rule')
    if blocked is not None:
        return blocked
    name = (name or '').strip()
    if not name:
        return FirewallActionResult(success=False, message='Nom de règle requis.')

    direction = (direction or 'in').lower()
    action = (action or 'block').lower()
    protocol = (protocol or 'any').lower()
    if direction not in ('in', 'out'):
        return FirewallActionResult(success=False, rule_name=name, message='Direction invalide (in/out).')
    if action not in ('allow', 'block', 'deny'):
        return FirewallActionResult(success=False, rule_name=name, message='Action invalide (allow/block).')
    if action == 'deny':
        action = 'block'

    if remote_ip:
        try:
            remote_ip = validate_ip(remote_ip)
        except ValueError as e:
            return FirewallActionResult(success=False, rule_name=name, message=str(e))

    if sys.platform.startswith('win'):
        argv = [
            'netsh', 'advfirewall', 'firewall', 'add', 'rule',
            f'name={name}', f'dir={direction}', f'action={action}',
        ]
        if protocol and protocol != 'any':
            argv.append(f'protocol={protocol}')
        if local_port:
            argv.append(f'localport={local_port}')
        if remote_ip:
            argv.append(f'remoteip={remote_ip}')
        try:
            result = safe_run(argv, timeout=15.0)
        except SubprocessError as e:
            return FirewallActionResult(success=False, rule_name=name, message=str(e))
        if result.returncode != 0:
            err = (result.stderr or result.stdout or '').strip()
            return FirewallActionResult(
                success=False, rule_name=name,
                message=err or f'netsh a échoué (code {result.returncode})',
            )
        return FirewallActionResult(success=True, rule_name=name, message=f'Règle « {name} » créée.')

    # Linux ufw
    ufw_action = 'allow' if action == 'allow' else 'deny'
    argv = ['ufw', ufw_action]
    if direction == 'in':
        argv.append('in')
    else:
        argv.append('out')
    if local_port:
        argv.extend(['to', 'any', 'port', str(local_port)])
    if remote_ip:
        argv.extend(['from', remote_ip])
    try:
        result = safe_run(argv, timeout=15.0)
    except SubprocessError as e:
        return FirewallActionResult(success=False, rule_name=name, message=str(e))
    if result.returncode != 0:
        err = (result.stderr or result.stdout or '').strip()
        return FirewallActionResult(success=False, rule_name=name, message=err or 'ufw a échoué')
    return FirewallActionResult(success=True, rule_name=name, message=f'Règle ufw créée ({name}).')


def reorder_rule(rule_name: str, new_index: int) -> FirewallActionResult:
    """Attempt to reorder a firewall rule.

    Windows Firewall (WFAS) does not expose a stable public priority API for
    arbitrary named rules via netsh — rule evaluation order is not a simple
    drag-and-drop list. This helper therefore reports the limitation honestly
    instead of silently no-oping.
    """
    blocked = _guard('reorder_rule')
    if blocked is not None:
        return blocked
    name = (rule_name or '').strip()
    if sys.platform.startswith('win'):
        return FirewallActionResult(
            success=False,
            rule_name=name,
            message=(
                'Réordonnancement non supporté sur Windows : le pare-feu '
                'avancé (WFAS) n\'expose pas d\'API publique de priorité '
                'utilisable via netsh pour un glisser-déposer de règles.'
            ),
        )
    # iptables -I can move by deleting+reinserting, but without a reliable
    # rule number mapping from our display name we refuse rather than guess.
    return FirewallActionResult(
        success=False,
        rule_name=name,
        message=(
            f'Réordonnancement non supporté de façon fiable pour « {name} » '
            f'(index {new_index}). Utilisez ufw/iptables manuellement.'
        ),
    )


def block_ip(ip: str) -> FirewallActionResult:
    """Block inbound traffic from `ip` at the OS firewall level (used by
    the "Bloquer l'IP" context-menu action).

    Windows: adds a named `netsh advfirewall firewall add rule` blocking
    *inbound* traffic from the address (scope deliberately kept to inbound
    to stay tight — outbound blocking isn't added here).
    Linux: prepends a `ufw insert 1 deny from <ip>` rule when `ufw` is
    available, otherwise falls back to `iptables -I INPUT -s <ip> -j DROP`.

    Unlike the read-only helpers above (which still use raw `subprocess`
    for consistency with their existing behaviour), this is new,
    destructive surface, so it goes exclusively through
    `core.safe_subprocess.run` (list-args, `shell=False`, enforced
    timeout) and validates `ip` first so nothing unvalidated ever reaches
    argv. Never raises: this is meant to run inside a `FuncWorker`, so
    every failure mode is reported back via :class:`FirewallActionResult`
    instead of raising into the background thread.
    """
    blocked = _guard('block_ip')
    if blocked is not None:
        blocked.ip = str(ip)
        return blocked

    try:
        clean_ip = validate_ip(ip)
    except ValueError as e:
        logger.warning('block_ip called with invalid ip %r: %s', ip, e)
        return FirewallActionResult(success=False, ip=str(ip), message=str(e))

    rule_name = f'SystemManager-Block-{clean_ip}'

    if sys.platform.startswith('win'):
        try:
            result = safe_run([
                'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                f'name={rule_name}', 'dir=in', 'action=block',
                f'remoteip={clean_ip}',
            ], timeout=10.0)
        except SubprocessError as e:
            logger.warning('block_ip: netsh failed for %s: %s', clean_ip, e)
            return FirewallActionResult(success=False, ip=clean_ip, message=str(e))
        if result.returncode != 0:
            err = result.stderr.strip() or result.stdout.strip()
            logger.warning('block_ip: netsh exited %s for %s: %s', result.returncode, clean_ip, err)
            return FirewallActionResult(success=False, ip=clean_ip, message=err or f'netsh a échoué (code {result.returncode})')
        logger.info('block_ip: blocked inbound traffic from %s via netsh rule %s', clean_ip, rule_name)
        return FirewallActionResult(success=True, ip=clean_ip, message=f"Trafic entrant depuis {clean_ip} bloqué (règle « {rule_name} »).")

    # Linux: prefer ufw when present (simpler, respects existing ufw
    # policy ordering); fall back to a direct iptables DROP rule.
    try:
        result = safe_run(['ufw', 'insert', '1', 'deny', 'from', clean_ip], timeout=10.0)
    except SubprocessError as e:
        logger.debug('block_ip: ufw not usable for %s (%s), falling back to iptables', clean_ip, e)
        result = None

    if result is not None:
        if result.returncode != 0:
            err = result.stderr.strip() or result.stdout.strip()
            logger.warning('block_ip: ufw exited %s for %s: %s', result.returncode, clean_ip, err)
            return FirewallActionResult(success=False, ip=clean_ip, message=err or f'ufw a échoué (code {result.returncode})')
        logger.info('block_ip: blocked inbound traffic from %s via ufw', clean_ip)
        return FirewallActionResult(success=True, ip=clean_ip, message=f'Trafic entrant depuis {clean_ip} bloqué (ufw).')

    try:
        result = safe_run(['iptables', '-I', 'INPUT', '-s', clean_ip, '-j', 'DROP'], timeout=10.0)
    except SubprocessError as e:
        logger.warning('block_ip: iptables failed for %s: %s', clean_ip, e)
        return FirewallActionResult(success=False, ip=clean_ip, message=str(e))
    if result.returncode != 0:
        err = result.stderr.strip() or result.stdout.strip()
        logger.warning('block_ip: iptables exited %s for %s: %s', result.returncode, clean_ip, err)
        return FirewallActionResult(success=False, ip=clean_ip, message=err or f'iptables a échoué (code {result.returncode})')
    logger.info('block_ip: blocked inbound traffic from %s via iptables', clean_ip)
    return FirewallActionResult(success=True, ip=clean_ip, message=f'Trafic entrant depuis {clean_ip} bloqué (iptables).')
