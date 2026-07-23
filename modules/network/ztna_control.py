"""Unified ZTNA / VPN detection and active-domain control.

Public surface (never raises — always returns structured data or
``(success, message)``):

* ``detect_installed_vpns()`` / ``get_vpn_status()`` — WireGuard, Tailscale,
  Twingate (+ OpenVPN read-only).
* ``activate_domain()`` / ``connect()`` / ``disconnect()``.
* Compat wrappers: ``detect_ztna_clients``, ``list_domains``,
  ``ZtnaClientInfo``, ``is_twingate_running``.

Twingate Windows hot-swap (admin daemon path): stop service → write Tenant
in ``Twingate.dll.config`` → silent MSI reinstall with ``NETWORK=`` using the
bundled installer under ``Program Files\\Twingate`` → restart service.
Linux: ``twingate stop`` → ``twingate config network <name>`` → ``twingate start``.
"""
from __future__ import annotations

import glob
import os
import re
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from core.destructive_guard import DestructiveBlockedError, check_destructive_allowed
from core.logging_config import get_logger

logger = get_logger(__name__)

_SUBPROCESS_TIMEOUT = 12.0
_TWINGATE_MSI_TIMEOUT = 240.0
_SERVICE_WAIT_S = 45.0

_CLIENT_IDS = ('wireguard', 'tailscale', 'twingate', 'openvpn')
_LABELS = {
    'wireguard': 'WireGuard',
    'tailscale': 'Tailscale',
    'twingate': 'Twingate (ZTNA)',
    'openvpn': 'OpenVPN',
}


# ---------------------------------------------------------------------------
# Low-level helpers
# ---------------------------------------------------------------------------

def _which(*names: str) -> str:
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return ''


def _run(
    cmd: List[str],
    *,
    timeout: float = _SUBPROCESS_TIMEOUT,
    env: Optional[Dict[str, str]] = None,
) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding='utf-8',
        errors='ignore',
        timeout=timeout,
        env=env,
    )


def _safe_run(
    cmd: List[str],
    *,
    timeout: float = _SUBPROCESS_TIMEOUT,
) -> Tuple[int, str, str]:
    try:
        proc = _run(cmd, timeout=timeout)
        return int(proc.returncode), (proc.stdout or ''), (proc.stderr or '')
    except (subprocess.SubprocessError, OSError) as exc:
        logger.debug('subprocess failed: %s', cmd, exc_info=True)
        return 1, '', str(exc)


def _process_running(needle: str) -> Tuple[bool, str]:
    try:
        import psutil
    except ImportError:
        return False, ''
    needle_l = needle.lower()
    for proc in psutil.process_iter(['name', 'exe']):
        try:
            name = (proc.info.get('name') or '').lower()
            exe = proc.info.get('exe') or ''
            if needle_l in name or needle_l in exe.lower():
                return True, exe or name
        except Exception:
            continue
    return False, ''


def _service_status_windows(service_name: str) -> str:
    """Return 'running' | 'stopped' | 'unknown'."""
    code, out, _ = _safe_run(['sc', 'query', service_name])
    blob = (out or '').upper()
    if 'RUNNING' in blob:
        return 'running'
    if 'STOPPED' in blob:
        return 'stopped'
    if code != 0 and not blob.strip():
        return 'unknown'
    return 'unknown'


def _service_control_windows(service_name: str, action: str) -> Tuple[bool, str]:
    """action: start|stop. Best-effort with wait."""
    action = action.lower()
    if action not in ('start', 'stop'):
        return False, f'Action service invalide: {action}'
    code, out, err = _safe_run(['sc', action, service_name], timeout=30.0)
    deadline = time.monotonic() + _SERVICE_WAIT_S
    wanted = 'running' if action == 'start' else 'stopped'
    while time.monotonic() < deadline:
        if _service_status_windows(service_name) == wanted:
            return True, f'Service {service_name} {wanted}.'
        time.sleep(0.5)
    # sc start/stop can return non-zero when already in desired state
    if _service_status_windows(service_name) == wanted:
        return True, f'Service {service_name} {wanted}.'
    detail = (err or out or '').strip() or f'code {code}'
    return False, f'Échec {action} {service_name}: {detail}'


def _empty_status(client_id: str, **overrides: Any) -> Dict[str, Any]:
    base: Dict[str, Any] = {
        'id': client_id,
        'label': _LABELS.get(client_id, client_id),
        'installed': False,
        'service_running': False,
        'connected': False,
        'active_domain': None,
        'domains': [],
        'capabilities': {
            'connect': False,
            'disconnect': False,
            'switch_domain': False,
            'list_domains': False,
        },
        'detail': '',
        'binary_path': '',
    }
    base.update(overrides)
    return base


def _guard_destructive(action: str) -> Optional[Tuple[bool, str]]:
    try:
        check_destructive_allowed(action)
    except DestructiveBlockedError as exc:
        return False, str(exc)
    except Exception as exc:
        logger.debug('destructive guard failed open for %s: %s', action, exc)
    return None


# ---------------------------------------------------------------------------
# WireGuard
# ---------------------------------------------------------------------------

def _wireguard_binary() -> str:
    if sys.platform.startswith('win'):
        path = _which('wireguard.exe')
        if path:
            return path
        default = r'C:\Program Files\WireGuard\wireguard.exe'
        return default if os.path.isfile(default) else ''
    return _which('wg-quick', 'wg')


def _wireguard_config_dir() -> str:
    if sys.platform.startswith('win'):
        return r'C:\Program Files\WireGuard\Data\Configurations'
    return '/etc/wireguard'


def _list_wireguard_profiles() -> List[str]:
    directory = _wireguard_config_dir()
    profiles: List[str] = []
    try:
        for path in glob.glob(os.path.join(directory, '*.conf*')):
            name = os.path.basename(path)
            for suffix in ('.conf.dpapi', '.conf'):
                if name.endswith(suffix):
                    name = name[: -len(suffix)]
                    break
            if name and name not in profiles:
                profiles.append(name)
    except OSError:
        logger.debug('Failed to list WireGuard profiles in %s', directory, exc_info=True)
    return sorted(profiles)


def _wireguard_active_interfaces() -> List[str]:
    active: List[str] = []
    if sys.platform.startswith('win'):
        # Tunnel services named WireGuardTunnel$<profile>
        code, out, _ = _safe_run(['sc', 'query', 'type=', 'service', 'state=', 'all'])
        if code == 0:
            for line in (out or '').splitlines():
                if 'WireGuardTunnel$' in line:
                    # SERVICE_NAME: WireGuardTunnel$profile
                    parts = line.split('WireGuardTunnel$', 1)
                    if len(parts) == 2:
                        name = parts[1].strip()
                        if name:
                            active.append(name)
        return active
    wg = _which('wg')
    if not wg:
        return []
    code, out, _ = _safe_run([wg, 'show', 'interfaces'])
    if code == 0 and out.strip():
        active.extend(out.strip().split())
    return active


def _status_wireguard() -> Dict[str, Any]:
    binary = _wireguard_binary()
    installed = bool(binary) and (os.path.isfile(binary) if sys.platform.startswith('win') else True)
    if not installed and sys.platform.startswith('win'):
        installed = os.path.isdir(r'C:\Program Files\WireGuard')
    domains = _list_wireguard_profiles() if installed else []
    active = _wireguard_active_interfaces() if installed else []
    connected = bool(active)
    active_domain = active[0] if active else None
    svc_running = connected
    if sys.platform.startswith('win') and active:
        svc_running = any(
            _service_status_windows(f'WireGuardTunnel${p}') == 'running' for p in active
        ) or connected
    caps = {
        'connect': installed and bool(domains),
        'disconnect': installed,
        'switch_domain': installed and bool(domains),
        'list_domains': installed,
    }
    detail = ''
    if installed:
        detail = f'{len(domains)} profil(s)'
        if active_domain:
            detail += f', actif: {active_domain}'
    else:
        detail = 'Non installé'
    return _empty_status(
        'wireguard',
        installed=installed,
        service_running=svc_running,
        connected=connected,
        active_domain=active_domain,
        domains=domains,
        capabilities=caps,
        detail=detail,
        binary_path=binary or '',
    )


def _activate_wireguard(profile: str) -> Tuple[bool, str]:
    profiles = _list_wireguard_profiles()
    if profile not in profiles:
        return False, f"Profil WireGuard '{profile}' introuvable dans {_wireguard_config_dir()}."

    if sys.platform.startswith('win'):
        wg_exe = _wireguard_binary()
        if not wg_exe or not os.path.isfile(wg_exe):
            return False, 'wireguard.exe introuvable. Installez WireGuard pour Windows.'
        for other in profiles:
            if other != profile:
                _safe_run([wg_exe, '/uninstalltunnelservice', other], timeout=30.0)
        conf_path = os.path.join(_wireguard_config_dir(), f'{profile}.conf.dpapi')
        if not os.path.isfile(conf_path):
            conf_path = os.path.join(_wireguard_config_dir(), f'{profile}.conf')
        code, out, err = _safe_run([wg_exe, '/installtunnelservice', conf_path], timeout=30.0)
        if code == 0:
            return True, f"Tunnel WireGuard '{profile}' activé."
        return False, (
            f"Échec activation (code {code}). Droits administrateur requis ? "
            f"{(err or out).strip()}"
        )

    wg_quick = _which('wg-quick')
    if not wg_quick:
        return False, 'wg-quick introuvable. Installez WireGuard (wireguard-tools).'
    for other in profiles:
        if other != profile:
            _safe_run([wg_quick, 'down', other], timeout=30.0)
    code, out, err = _safe_run([wg_quick, 'up', profile], timeout=30.0)
    if code == 0:
        return True, f"Tunnel WireGuard '{profile}' activé."
    return False, f"Échec activation (code {code}). Droits root requis ? {(err or out).strip()}"


def _disconnect_wireguard() -> Tuple[bool, str]:
    active = _wireguard_active_interfaces()
    profiles = active or _list_wireguard_profiles()
    if not profiles and not active:
        return True, 'Aucun tunnel WireGuard actif.'
    if sys.platform.startswith('win'):
        wg_exe = _wireguard_binary()
        if not wg_exe:
            return False, 'wireguard.exe introuvable.'
        ok_any = False
        last = ''
        for p in (active or profiles):
            code, out, err = _safe_run([wg_exe, '/uninstalltunnelservice', p], timeout=30.0)
            if code == 0:
                ok_any = True
            else:
                last = (err or out).strip()
        if ok_any or not active:
            return True, 'Tunnel(s) WireGuard désactivé(s).'
        return False, f'Échec déconnexion WireGuard: {last}'
    wg_quick = _which('wg-quick')
    if not wg_quick:
        return False, 'wg-quick introuvable.'
    for p in (active or profiles):
        _safe_run([wg_quick, 'down', p], timeout=30.0)
    return True, 'Tunnel(s) WireGuard désactivé(s).'


# ---------------------------------------------------------------------------
# Tailscale
# ---------------------------------------------------------------------------

def _tailscale_binary() -> str:
    path = _which('tailscale', 'tailscale.exe')
    if path:
        return path
    if sys.platform.startswith('win'):
        for candidate in (
            r'C:\Program Files\Tailscale\tailscale.exe',
            os.path.expandvars(r'%ProgramFiles%\Tailscale\tailscale.exe'),
        ):
            if candidate and os.path.isfile(candidate):
                return candidate
    return ''


def _list_tailscale_accounts() -> List[str]:
    ts_bin = _tailscale_binary()
    if not ts_bin:
        return []
    code, out, _ = _safe_run([ts_bin, 'switch', '--list'])
    if code != 0 or not out.strip():
        return []
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    accounts: List[str] = []
    for line in lines[1:] if lines else []:
        parts = line.split()
        if len(parts) > 1:
            accounts.append(parts[1])
        elif parts:
            accounts.append(parts[0])
    return [a for a in accounts if a]


def _tailscale_status_blob() -> str:
    ts_bin = _tailscale_binary()
    if not ts_bin:
        return ''
    code, out, _ = _safe_run([ts_bin, 'status', '--json'], timeout=8.0)
    if code == 0 and out.strip():
        return out
    code, out, _ = _safe_run([ts_bin, 'status'], timeout=8.0)
    return out if code == 0 else ''


def _status_tailscale() -> Dict[str, Any]:
    binary = _tailscale_binary()
    running, _ = _process_running('tailscale')
    if sys.platform.startswith('win'):
        svc = _service_status_windows('Tailscale')
        svc_running = svc == 'running' or running
    else:
        svc_running = running
        # systemd unit common name
        code, out, _ = _safe_run(['systemctl', 'is-active', 'tailscaled'])
        if code == 0 and 'active' in (out or ''):
            svc_running = True
    installed = bool(binary) or svc_running or running
    domains = _list_tailscale_accounts() if installed else []
    connected = False
    active_domain: Optional[str] = None
    blob = _tailscale_status_blob() if installed else ''
    if blob:
        try:
            import json
            data = json.loads(blob)
            backend = str(data.get('BackendState') or '')
            connected = backend.lower() == 'running'
            cd = data.get('CurrentTailnet') or data.get('Self') or {}
            if isinstance(cd, dict):
                active_domain = cd.get('Name') or cd.get('MagicDNSSuffix') or None
            if not active_domain and isinstance(data.get('MagicDNSSuffix'), str):
                active_domain = data['MagicDNSSuffix']
        except Exception:
            # plain text status: first line often has hostname + IPs when up
            connected = 'offline' not in blob.lower() and bool(blob.strip())
            if 'Logged out' in blob:
                connected = False
    caps = {
        'connect': installed,
        'disconnect': installed,
        # Switch is available whenever Tailscale is installed; domains may
        # still be empty until `tailscale switch --list` returns accounts.
        'switch_domain': installed,
        'list_domains': installed,
    }
    detail = 'Non installé'
    if installed:
        detail = 'Service actif' if svc_running else 'Installé'
        if connected:
            detail = f"Connecté{(' — ' + active_domain) if active_domain else ''}"
    return _empty_status(
        'tailscale',
        installed=installed,
        service_running=svc_running,
        connected=connected,
        active_domain=active_domain,
        domains=domains,
        capabilities=caps,
        detail=detail,
        binary_path=binary or '',
    )


def _activate_tailscale(account: str) -> Tuple[bool, str]:
    ts_bin = _tailscale_binary()
    if not ts_bin:
        return False, 'Client Tailscale introuvable sur ce système.'
    code, out, err = _safe_run([ts_bin, 'switch', account], timeout=60.0)
    if code == 0:
        return True, f"Compte/tailnet Tailscale basculé vers '{account}'."
    # Some builds use login instead of switch for first account
    code2, out2, err2 = _safe_run([ts_bin, 'up'], timeout=60.0)
    if code2 == 0 and not account:
        return True, 'Tailscale connecté (up).'
    detail = (err or out or err2 or out2 or '').strip() or f'code {code}'
    return False, f'Échec du switch Tailscale: {detail}'


def _connect_tailscale(domain: Optional[str] = None) -> Tuple[bool, str]:
    ts_bin = _tailscale_binary()
    if not ts_bin:
        return False, 'Client Tailscale introuvable.'
    if domain:
        return _activate_tailscale(domain)
    code, out, err = _safe_run([ts_bin, 'up'], timeout=60.0)
    if code == 0:
        return True, 'Tailscale connecté.'
    return False, f"Échec Tailscale up: {(err or out).strip() or code}"


def _disconnect_tailscale() -> Tuple[bool, str]:
    ts_bin = _tailscale_binary()
    if not ts_bin:
        return False, 'Client Tailscale introuvable.'
    code, out, err = _safe_run([ts_bin, 'down'], timeout=30.0)
    if code == 0:
        return True, 'Tailscale déconnecté.'
    return False, f"Échec Tailscale down: {(err or out).strip() or code}"


# ---------------------------------------------------------------------------
# Twingate
# ---------------------------------------------------------------------------

def _twingate_standard_paths() -> List[str]:
    paths: List[str] = []
    if sys.platform.startswith('win'):
        for base in (
            os.environ.get('ProgramFiles', r'C:\Program Files'),
            os.environ.get('ProgramFiles(x86)', r'C:\Program Files (x86)'),
            os.environ.get('LOCALAPPDATA', ''),
        ):
            if not base:
                continue
            paths.append(os.path.join(base, 'Twingate', 'Twingate.exe'))
            paths.append(os.path.join(base, 'Twingate', 'Twingate.Service.exe'))
            paths.append(os.path.join(base, 'Twingate', 'twingate.exe'))
    elif sys.platform == 'darwin':
        paths.append('/Applications/Twingate.app/Contents/MacOS/Twingate')
    else:
        paths.extend(['/usr/bin/twingate', '/usr/local/bin/twingate'])
    return paths


def is_twingate_running() -> Tuple[bool, str]:
    """Public: ``(running, exe_or_name)`` for topology / UI."""
    return _process_running('twingate')


def _resolve_twingate_binary() -> str:
    tg_bin = _which('twingate', 'twingate.exe')
    if tg_bin:
        return tg_bin
    for candidate in _twingate_standard_paths():
        if os.path.isfile(candidate):
            return candidate
    running, exe = is_twingate_running()
    if running and exe and os.path.isfile(exe):
        return exe
    return ''


def _twingate_install_dir() -> str:
    binary = _resolve_twingate_binary()
    if binary:
        return os.path.dirname(binary)
    if sys.platform.startswith('win'):
        default = os.path.join(os.environ.get('ProgramFiles', r'C:\Program Files'), 'Twingate')
        if os.path.isdir(default):
            return default
    return ''


def _twingate_msi_path() -> str:
    install_dir = _twingate_install_dir()
    if not install_dir:
        return ''
    candidate = os.path.join(install_dir, 'TwingateWindowsInstaller.msi')
    return candidate if os.path.isfile(candidate) else ''


def _twingate_dll_config_path() -> str:
    install_dir = _twingate_install_dir()
    if not install_dir:
        return ''
    path = os.path.join(install_dir, 'Twingate.dll.config')
    return path if os.path.isfile(path) else ''


def _normalize_twingate_network(network: str) -> str:
    """Accept 'amad' or 'amad.twingate.com' → subdomain for NETWORK=."""
    network = (network or '').strip()
    if not network:
        return ''
    lowered = network.lower()
    if lowered.endswith('.twingate.com'):
        return network[: -len('.twingate.com')]
    # strip scheme/path if user pasted a URL
    lowered = re.sub(r'^https?://', '', lowered)
    lowered = lowered.split('/')[0]
    if lowered.endswith('.twingate.com'):
        return lowered[: -len('.twingate.com')]
    return network.split('.')[0] if '.' in network and 'twingate' in network.lower() else network


def _read_twingate_tenant_from_config() -> Optional[str]:
    path = _twingate_dll_config_path()
    if not path:
        return None
    try:
        tree = ET.parse(path)
        root = tree.getroot()
        for add in root.findall('.//appSettings/add'):
            if (add.get('key') or '') == 'Tenant':
                value = (add.get('value') or '').strip()
                return value or None
    except Exception:
        logger.debug('Failed reading Twingate.dll.config Tenant', exc_info=True)
    return None


def _write_twingate_tenant_config(network: str) -> Tuple[bool, str]:
    path = _twingate_dll_config_path()
    if not path:
        return False, 'Twingate.dll.config introuvable.'
    try:
        tree = ET.parse(path)
        root = tree.getroot()
        app_settings = root.find('appSettings')
        if app_settings is None:
            app_settings = ET.SubElement(root, 'appSettings')
        tenant_el = None
        for add in app_settings.findall('add'):
            if (add.get('key') or '') == 'Tenant':
                tenant_el = add
                break
        if tenant_el is None:
            tenant_el = ET.SubElement(app_settings, 'add')
            tenant_el.set('key', 'Tenant')
        # Prefer FQDN form used by the client
        fqdn = network if '.' in network else f'{network}.twingate.com'
        tenant_el.set('value', fqdn)
        tree.write(path, encoding='utf-8', xml_declaration=True)
        return True, f'Tenant écrit dans {path} ({fqdn}).'
    except Exception as exc:
        logger.debug('Failed writing Twingate Tenant', exc_info=True)
        return False, f'Écriture Twingate.dll.config impossible: {exc}'


_TWINGATE_INFRA_SUBDOMAINS = frozenset({
    'www', 'binaries', 'get', 'docs', 'help', 'api', 'sentry', 'status',
    'support', 'blog', 'cdn', 'static', 'assets', 'auth', 'login',
    'controller', 'connector', 'nexus', 'autoupdate',
})


def _is_plausible_twingate_network(name: str) -> bool:
    n = (name or '').lower().strip()
    if not n or n in _TWINGATE_INFRA_SUBDOMAINS:
        return False
    if n.startswith('relays') or n.startswith('connector') or n.startswith('cdn'):
        return False
    return True


def _detect_twingate_active_domain() -> Optional[str]:
    tenant = _read_twingate_tenant_from_config()
    if tenant and _is_plausible_twingate_network(_normalize_twingate_network(tenant)):
        return _normalize_twingate_network(tenant)

    # Parse recent service / client logs for https://<sub>.twingate.com
    log_candidates: List[str] = []
    if sys.platform.startswith('win'):
        log_candidates.extend([
            r'C:\ProgramData\Twingate\logs\Twingate.Service.log',
            os.path.expandvars(r'%LOCALAPPDATA%\Twingate\logs\Twingate.log'),
        ])
    else:
        log_candidates.extend([
            '/var/log/twingate/twingate.log',
            os.path.expanduser('~/.twingate/logs/twingate.log'),
        ])
    # Prefer controller API host (tenant network), not relay CDN hosts
    api_pattern = re.compile(
        r'https?://([a-zA-Z0-9_-]+)\.twingate\.com/api/', re.I,
    )
    any_pattern = re.compile(r'https?://([a-zA-Z0-9_-]+)\.twingate\.com', re.I)
    for path in log_candidates:
        if not path or not os.path.isfile(path):
            continue
        try:
            with open(path, 'r', encoding='utf-8', errors='ignore') as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                fh.seek(max(0, size - 65536), os.SEEK_SET)
                chunk = fh.read()
            api_matches = [m for m in api_pattern.findall(chunk) if _is_plausible_twingate_network(m)]
            if api_matches:
                return api_matches[-1]
            matches = [m for m in any_pattern.findall(chunk) if _is_plausible_twingate_network(m)]
            if matches:
                return matches[-1]
        except OSError:
            continue

    # Linux CLI status
    tg = _which('twingate')
    if tg and not sys.platform.startswith('win'):
        code, out, _ = _safe_run([tg, 'status'])
        if code == 0 and out:
            m = api_pattern.search(out) or any_pattern.search(out)
            if m and _is_plausible_twingate_network(m.group(1)):
                return _normalize_twingate_network(m.group(1))
            m2 = re.search(r'network[:\s]+([a-zA-Z0-9_-]+)', out, re.I)
            if m2 and _is_plausible_twingate_network(m2.group(1)):
                return _normalize_twingate_network(m2.group(1))
    return None


def _remembered_twingate_domains() -> List[str]:
    """Best-effort domain list (config + remembered local list)."""
    domains: List[str] = []
    active = _detect_twingate_active_domain()
    if active:
        domains.append(active)
    # Optional user-managed list next to app config
    try:
        from core.paths import get_config_path
        path = get_config_path('twingate_networks.json')
        if os.path.isfile(path):
            import json
            with open(path, 'r', encoding='utf-8') as fh:
                data = json.load(fh)
            items = data if isinstance(data, list) else (data.get('networks') if isinstance(data, dict) else [])
            for item in items or []:
                name = _normalize_twingate_network(str(item))
                if name and name not in domains:
                    domains.append(name)
    except Exception:
        logger.debug('twingate_networks.json unavailable', exc_info=True)
    return domains


def _persist_twingate_domain(network: str) -> None:
    try:
        from core.paths import get_config_path
        import json
        path = get_config_path('twingate_networks.json')
        networks: List[str] = []
        if os.path.isfile(path):
            with open(path, 'r', encoding='utf-8') as fh:
                data = json.load(fh)
            raw = data if isinstance(data, list) else (data.get('networks') if isinstance(data, dict) else [])
            networks = [_normalize_twingate_network(str(x)) for x in (raw or []) if x]
        name = _normalize_twingate_network(network)
        if name and name not in networks:
            networks.append(name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8') as fh:
            json.dump({'networks': networks}, fh, indent=2)
    except Exception:
        logger.debug('Failed persisting twingate network list', exc_info=True)


def _status_twingate() -> Dict[str, Any]:
    binary = _resolve_twingate_binary()
    running, exe = is_twingate_running()
    installed = bool(binary) or running or bool(_twingate_install_dir())
    if sys.platform.startswith('win'):
        svc = _service_status_windows('Twingate.Service')
        svc_running = svc == 'running' or running
    else:
        svc_running = running
        code, out, _ = _safe_run(['systemctl', 'is-active', 'twingate'])
        if code == 0 and 'active' in (out or ''):
            svc_running = True
    active_domain = _detect_twingate_active_domain() if installed else None
    domains = _remembered_twingate_domains() if installed else []
    # Connected ≈ process/service up (ZTNA may not expose a classic iface)
    connected = bool(svc_running and (running or active_domain))
    if sys.platform.startswith('win') and svc_running:
        connected = True
    # User veto: switch_domain MUST stay true on Windows when installed
    switch_domain = bool(installed)
    caps = {
        'connect': installed,
        'disconnect': installed,
        'switch_domain': switch_domain,
        'list_domains': installed,  # manual + remembered; may be empty
    }
    detail = 'Non installé'
    if installed:
        detail = 'Service actif' if svc_running else 'Installé'
        if active_domain:
            detail = f"Réseau: {active_domain}" + (' (connecté)' if connected else '')
        elif connected:
            detail = 'Connecté (réseau non détecté)'
    return _empty_status(
        'twingate',
        installed=installed,
        service_running=svc_running,
        connected=connected,
        active_domain=active_domain,
        domains=domains,
        capabilities=caps,
        detail=detail,
        binary_path=binary or exe or '',
    )


def _twingate_stop_windows() -> None:
    _service_control_windows('Twingate.Service', 'stop')
    try:
        import psutil
        for proc in psutil.process_iter(['name', 'pid']):
            try:
                name = (proc.info.get('name') or '').lower()
                if 'twingate' in name and 'service' not in name:
                    proc.terminate()
            except Exception:
                continue
        time.sleep(1.0)
    except ImportError:
        pass


def _activate_twingate_windows(network: str) -> Tuple[bool, str]:
    network = _normalize_twingate_network(network)
    if not network:
        return False, 'Nom de réseau Twingate vide.'
    if not _twingate_install_dir():
        return False, 'Client Twingate introuvable (Program Files\\Twingate).'

    steps: List[str] = []
    _twingate_stop_windows()
    steps.append('service arrêté')

    ok_cfg, msg_cfg = _write_twingate_tenant_config(network)
    steps.append(msg_cfg if ok_cfg else f'config: {msg_cfg}')

    msi = _twingate_msi_path()
    if msi:
        # Official silent reconfigure: NETWORK= subdomain (or FQDN)
        cmd = [
            'msiexec.exe', '/i', msi,
            f'NETWORK={network}',
            '/qn', '/norestart',
        ]
        code, out, err = _safe_run(cmd, timeout=_TWINGATE_MSI_TIMEOUT)
        if code == 0:
            steps.append(f'MSI NETWORK={network} OK')
        else:
            # Non-zero is common on "repair" with same version; still try restart
            steps.append(
                f'MSI code {code}: {(err or out).strip()[:200] or "repair/reinstall"}'
            )
    else:
        steps.append('MSI local absent — bascule via config Tenant uniquement')

    ok_start, msg_start = _service_control_windows('Twingate.Service', 'start')
    steps.append(msg_start)
    # Launch GUI so user can finish SSO if needed
    gui = os.path.join(_twingate_install_dir(), 'Twingate.exe')
    if os.path.isfile(gui):
        try:
            subprocess.Popen(  # noqa: S603 — fixed install path
                [gui],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            steps.append('UI Twingate lancée')
        except OSError as exc:
            steps.append(f'lancement UI: {exc}')

    _persist_twingate_domain(network)
    # Success if service is up after reconfigure; SSO may still be required
    if ok_start or _service_status_windows('Twingate.Service') == 'running':
        return True, (
            f"Réseau Twingate basculé vers '{network}'. "
            'Une authentification SSO peut être demandée. '
            f"Étapes: {'; '.join(steps)}"
        )
    return False, (
        f"Bascule Twingate vers '{network}' incomplète (service non démarré). "
        f"Étapes: {'; '.join(steps)}"
    )


def _activate_twingate_linux(network: str) -> Tuple[bool, str]:
    network = _normalize_twingate_network(network)
    tg = _which('twingate')
    if not tg:
        return False, 'CLI twingate introuvable.'
    _safe_run([tg, 'stop'], timeout=30.0)
    # Prefer sudo when available for config write
    sudo = _which('sudo')
    config_cmd = [tg, 'config', 'network', network]
    if sudo:
        code, out, err = _safe_run([sudo, '-n'] + config_cmd, timeout=30.0)
        if code != 0:
            code, out, err = _safe_run(config_cmd, timeout=30.0)
    else:
        code, out, err = _safe_run(config_cmd, timeout=30.0)
    if code != 0:
        return False, f"twingate config network a échoué: {(err or out).strip() or code}"
    code2, out2, err2 = _safe_run([tg, 'start'], timeout=60.0)
    _persist_twingate_domain(network)
    if code2 == 0:
        return True, f"Réseau Twingate basculé vers '{network}' (stop/config/start)."
    return False, f"Config OK mais twingate start a échoué: {(err2 or out2).strip() or code2}"


def _activate_twingate(network: str) -> Tuple[bool, str]:
    if sys.platform.startswith('win'):
        return _activate_twingate_windows(network)
    if sys.platform.startswith('linux'):
        return _activate_twingate_linux(network)
    # macOS / other: best-effort CLI shapes
    tg = _resolve_twingate_binary()
    if not tg:
        return False, 'Client Twingate introuvable.'
    for cmd in (
        [tg, 'config', 'network', network],
        [tg, 'auth', network],
        [tg, 'start', '--network', network],
    ):
        code, out, err = _safe_run(cmd, timeout=60.0)
        if code == 0:
            _persist_twingate_domain(network)
            return True, f"Commande Twingate réussie ({' '.join(cmd[1:])})."
    return False, 'Basculement Twingate non supporté de façon fiable sur cette plateforme.'


def _connect_twingate(domain: Optional[str] = None) -> Tuple[bool, str]:
    if domain:
        return _activate_twingate(domain)
    if sys.platform.startswith('win'):
        ok, msg = _service_control_windows('Twingate.Service', 'start')
        gui = os.path.join(_twingate_install_dir() or '', 'Twingate.exe')
        if os.path.isfile(gui):
            try:
                subprocess.Popen([gui], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except OSError:
                pass
        return ok, msg if ok else f'Démarrage Twingate: {msg}'
    tg = _which('twingate') or _resolve_twingate_binary()
    if not tg:
        return False, 'Client Twingate introuvable.'
    code, out, err = _safe_run([tg, 'start'], timeout=60.0)
    if code == 0:
        return True, 'Twingate démarré.'
    return False, f"Échec twingate start: {(err or out).strip() or code}"


def _disconnect_twingate() -> Tuple[bool, str]:
    if sys.platform.startswith('win'):
        _twingate_stop_windows()
        if _service_status_windows('Twingate.Service') != 'running':
            return True, 'Twingate arrêté.'
        return False, 'Impossible d’arrêter Twingate.Service (droits admin ?).'
    tg = _which('twingate') or _resolve_twingate_binary()
    if not tg:
        return False, 'Client Twingate introuvable.'
    code, out, err = _safe_run([tg, 'stop'], timeout=30.0)
    if code == 0:
        return True, 'Twingate arrêté.'
    return False, f"Échec twingate stop: {(err or out).strip() or code}"


# ---------------------------------------------------------------------------
# OpenVPN (read-only)
# ---------------------------------------------------------------------------

def _status_openvpn() -> Dict[str, Any]:
    binary = _which('openvpn', 'openvpn.exe')
    running, exe = _process_running('openvpn')
    installed = bool(binary) or running
    if sys.platform.startswith('win') and not installed:
        for base in (
            os.environ.get('ProgramFiles', r'C:\Program Files'),
            os.environ.get('ProgramFiles(x86)', r'C:\Program Files (x86)'),
        ):
            if base and os.path.isdir(os.path.join(base, 'OpenVPN')):
                installed = True
                binary = binary or os.path.join(base, 'OpenVPN', 'bin', 'openvpn.exe')
                break
    return _empty_status(
        'openvpn',
        installed=installed,
        service_running=running,
        connected=running,
        active_domain=None,
        domains=[],
        capabilities={
            'connect': False,
            'disconnect': False,
            'switch_domain': False,
            'list_domains': False,
        },
        detail='Lecture seule — pas de contrôle scripté' if installed else 'Non installé',
        binary_path=binary or exe or '',
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def detect_installed_vpns() -> List[Dict[str, Any]]:
    """Return status dicts for WireGuard, Tailscale, Twingate, OpenVPN."""
    try:
        return [
            _status_wireguard(),
            _status_tailscale(),
            _status_twingate(),
            _status_openvpn(),
        ]
    except Exception as exc:
        logger.exception('detect_installed_vpns failed')
        return [
            _empty_status(cid, detail=f'Erreur détection: {exc}')
            for cid in _CLIENT_IDS
        ]


def get_vpn_status(client: Optional[str] = None) -> Any:
    """If ``client`` is set, return one status dict; else the full list."""
    try:
        if not client:
            return detect_installed_vpns()
        client = str(client).lower().strip()
        builders = {
            'wireguard': _status_wireguard,
            'tailscale': _status_tailscale,
            'twingate': _status_twingate,
            'openvpn': _status_openvpn,
        }
        fn = builders.get(client)
        if not fn:
            return _empty_status(client or 'unknown', detail=f'Client inconnu: {client}')
        return fn()
    except Exception as exc:
        logger.exception('get_vpn_status failed')
        return _empty_status(client or 'unknown', detail=f'Erreur: {exc}')


def list_domains(client: str) -> List[str]:
    """List switchable domains/profiles for the given client key."""
    try:
        status = get_vpn_status(client)
        if isinstance(status, dict):
            return list(status.get('domains') or [])
        return []
    except Exception:
        logger.debug('list_domains failed', exc_info=True)
        return []


def activate_domain(client: str, domain: str) -> Tuple[bool, str]:
    """Best-effort activation of ``domain`` on ``client``. Never raises."""
    domain = (domain or '').strip()
    if not domain:
        return False, 'Nom de domaine/profil vide.'
    blocked = _guard_destructive(f'vpn.activate_domain:{client}')
    if blocked is not None:
        return blocked
    try:
        client = (client or '').lower().strip()
        if client == 'wireguard':
            return _activate_wireguard(domain)
        if client == 'tailscale':
            return _activate_tailscale(domain)
        if client == 'twingate':
            return _activate_twingate(domain)
        if client == 'openvpn':
            return False, 'OpenVPN est en lecture seule (pas de bascule scriptée).'
        return False, f'Client ZTNA inconnu: {client}'
    except Exception as exc:
        logger.exception('Unexpected error activating ZTNA domain %r on %r', domain, client)
        return False, f'Erreur inattendue: {exc}'


def connect(client: str, domain: Optional[str] = None) -> Tuple[bool, str]:
    blocked = _guard_destructive(f'vpn.connect:{client}')
    if blocked is not None:
        return blocked
    try:
        client = (client or '').lower().strip()
        if client == 'wireguard':
            if not domain:
                profiles = _list_wireguard_profiles()
                if not profiles:
                    return False, 'Aucun profil WireGuard à connecter.'
                domain = profiles[0]
            return _activate_wireguard(domain)
        if client == 'tailscale':
            return _connect_tailscale(domain)
        if client == 'twingate':
            return _connect_twingate(domain)
        if client == 'openvpn':
            return False, 'OpenVPN est en lecture seule.'
        return False, f'Client VPN inconnu: {client}'
    except Exception as exc:
        logger.exception('vpn.connect failed')
        return False, f'Erreur inattendue: {exc}'


def disconnect(client: str) -> Tuple[bool, str]:
    blocked = _guard_destructive(f'vpn.disconnect:{client}')
    if blocked is not None:
        return blocked
    try:
        client = (client or '').lower().strip()
        if client == 'wireguard':
            return _disconnect_wireguard()
        if client == 'tailscale':
            return _disconnect_tailscale()
        if client == 'twingate':
            return _disconnect_twingate()
        if client == 'openvpn':
            return False, 'OpenVPN est en lecture seule.'
        return False, f'Client VPN inconnu: {client}'
    except Exception as exc:
        logger.exception('vpn.disconnect failed')
        return False, f'Erreur inattendue: {exc}'


# ---------------------------------------------------------------------------
# Compat wrappers (existing UI / palette)
# ---------------------------------------------------------------------------

@dataclass
class ZtnaClientInfo:
    client: str
    label: str
    available: bool
    binary_path: str = ''


def detect_ztna_clients() -> List[ZtnaClientInfo]:
    """Compat: map unified status → ``ZtnaClientInfo`` (WG/TS/TG only)."""
    try:
        out: List[ZtnaClientInfo] = []
        for status in detect_installed_vpns():
            cid = status.get('id')
            if cid not in ('wireguard', 'tailscale', 'twingate'):
                continue
            label = str(status.get('label') or cid)
            if status.get('connected'):
                label = f'{label} — connecté'
            elif status.get('installed'):
                label = f'{label} — installé'
            out.append(ZtnaClientInfo(
                client=str(cid),
                label=label,
                available=bool(status.get('installed')),
                binary_path=str(status.get('binary_path') or ''),
            ))
        return out
    except Exception:
        logger.exception('detect_ztna_clients failed')
        return []
