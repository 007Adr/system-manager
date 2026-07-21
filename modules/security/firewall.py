"""Firewall inspection utilities for Windows and Linux.
"""
from dataclasses import dataclass
from typing import List, Optional
import subprocess
import sys
import logging
import json

logger = logging.getLogger('system_manager.security.firewall')


@dataclass
class FirewallProfile:
    name: str
    enabled: bool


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
