"""ZTNA / VPN client active-domain control.

Reading tunnel status is handled by ``modules/network/interfaces.py``
(WireGuard dump, endpoint, handshake age, routed IPs). This module adds
*write* capability: switching the active domain/profile of whichever ZTNA
or VPN client is detected on the machine, driven from the UI.

Design notes (read before "fixing" a command that looks wrong):

- **WireGuard**: fully scriptable via the public ``wg``/``wg-quick``
  (Linux/macOS) or ``wireguard.exe`` (Windows) CLIs. Profiles are simply
  the ``.conf`` files in the platform's configuration directory; we bring
  the previous tunnel down before bringing the new one up so only one is
  active at a time.
- **Tailscale**: the official CLI exposes ``tailscale switch <account>``
  to change the logged-in tailnet ("domain") without logging out, which
  maps directly to "changer le domaine actif".
- **Twingate**: the consumer/desktop client does not publish a stable,
  documented CLI contract for scripting network switches (unlike
  WireGuard/Tailscale). We still detect its presence and surface a
  best-effort ``twingate`` CLI invocation when available, but callers
  MUST treat failures here as expected/likely on many installs rather
  than a bug — this is intentionally defensive rather than silently
  pretending to succeed.

Every public function is best-effort: it never raises, always returns a
``(success, message)`` tuple (or an empty list) so the UI can display a
clear, honest outcome instead of crashing on an environment we can't
fully control.
"""
from __future__ import annotations

import glob
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from typing import List, Tuple

from core.logging_config import get_logger

logger = get_logger(__name__)

_SUBPROCESS_TIMEOUT = 8.0


@dataclass
class ZtnaClientInfo:
    client: str          # 'wireguard' | 'tailscale' | 'twingate'
    label: str
    available: bool
    binary_path: str = ''


def _which(*names: str) -> str:
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return ''


def detect_ztna_clients() -> List[ZtnaClientInfo]:
    """Best-effort detection of installed ZTNA/VPN clients supporting
    scriptable domain/profile switching."""
    clients: List[ZtnaClientInfo] = []

    wg_bin = _which('wg-quick', 'wg') if not sys.platform.startswith('win') else _which('wireguard.exe')
    if not wg_bin and sys.platform.startswith('win'):
        default_path = r'C:\Program Files\WireGuard\wireguard.exe'
        if os.path.isfile(default_path):
            wg_bin = default_path
    clients.append(ZtnaClientInfo(client='wireguard', label='WireGuard', available=bool(wg_bin), binary_path=wg_bin))

    ts_bin = _which('tailscale', 'tailscale.exe')
    clients.append(ZtnaClientInfo(client='tailscale', label='Tailscale', available=bool(ts_bin), binary_path=ts_bin))

    tg_bin = _which('twingate', 'twingate.exe')
    clients.append(ZtnaClientInfo(client='twingate', label='Twingate (ZTNA)', available=bool(tg_bin), binary_path=tg_bin))

    return clients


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


def _list_tailscale_accounts() -> List[str]:
    ts_bin = _which('tailscale', 'tailscale.exe')
    if not ts_bin:
        return []
    try:
        proc = subprocess.run(
            [ts_bin, 'switch', '--list'], capture_output=True, text=True,
            encoding='utf-8', errors='ignore', timeout=_SUBPROCESS_TIMEOUT,
        )
        lines = [line.strip() for line in (proc.stdout or '').splitlines() if line.strip()]
        # Skip a possible header line ("ID  Tailnet  Account").
        accounts = [line.split()[1] if len(line.split()) > 1 else line for line in lines[1:]] if lines else []
        return [a for a in accounts if a]
    except (subprocess.SubprocessError, OSError):
        logger.debug('tailscale switch --list failed', exc_info=True)
        return []


def list_domains(client: str) -> List[str]:
    """List switchable domains/profiles for the given client key."""
    if client == 'wireguard':
        return _list_wireguard_profiles()
    if client == 'tailscale':
        return _list_tailscale_accounts()
    if client == 'twingate':
        # No stable "list networks" CLI contract; the user names the
        # network manually when activating.
        return []
    return []


def activate_domain(client: str, domain: str) -> Tuple[bool, str]:
    """Best-effort activation of ``domain`` on ``client``. Always returns a
    ``(success, message)`` tuple; never raises."""
    domain = (domain or '').strip()
    if not domain:
        return False, 'Nom de domaine/profil vide.'

    try:
        if client == 'wireguard':
            return _activate_wireguard(domain)
        if client == 'tailscale':
            return _activate_tailscale(domain)
        if client == 'twingate':
            return _activate_twingate(domain)
        return False, f"Client ZTNA inconnu: {client}"
    except Exception as exc:  # last-resort guard: this runs off the UI thread
        logger.exception('Unexpected error activating ZTNA domain %r on %r', domain, client)
        return False, f'Erreur inattendue: {exc}'


def _run(cmd: List[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, capture_output=True, text=True, encoding='utf-8', errors='ignore',
        timeout=_SUBPROCESS_TIMEOUT,
    )


def _activate_wireguard(profile: str) -> Tuple[bool, str]:
    profiles = _list_wireguard_profiles()
    if profile not in profiles:
        return False, f"Profil WireGuard '{profile}' introuvable dans {_wireguard_config_dir()}."

    if sys.platform.startswith('win'):
        wg_exe = _which('wireguard.exe') or r'C:\Program Files\WireGuard\wireguard.exe'
        if not os.path.isfile(wg_exe):
            return False, 'wireguard.exe introuvable. Installez WireGuard pour Windows.'
        # Bring down any currently active tunnel service, then install/start the target.
        for other in profiles:
            if other != profile:
                _run([wg_exe, '/uninstalltunnelservice', other])
        conf_path = os.path.join(_wireguard_config_dir(), f'{profile}.conf.dpapi')
        if not os.path.isfile(conf_path):
            conf_path = os.path.join(_wireguard_config_dir(), f'{profile}.conf')
        proc = _run([wg_exe, '/installtunnelservice', conf_path])
        if proc.returncode == 0:
            return True, f"Tunnel WireGuard '{profile}' activé."
        return False, f"Échec activation (code {proc.returncode}). Droits administrateur requis ? {proc.stderr.strip()}"

    wg_quick = _which('wg-quick')
    if not wg_quick:
        return False, 'wg-quick introuvable. Installez WireGuard (wireguard-tools).'
    for other in profiles:
        if other != profile:
            _run([wg_quick, 'down', other])
    proc = _run([wg_quick, 'up', profile])
    if proc.returncode == 0:
        return True, f"Tunnel WireGuard '{profile}' activé."
    return False, f"Échec activation (code {proc.returncode}). Droits root requis ? {proc.stderr.strip()}"


def _activate_tailscale(account: str) -> Tuple[bool, str]:
    ts_bin = _which('tailscale', 'tailscale.exe')
    if not ts_bin:
        return False, 'Client Tailscale introuvable sur ce système.'
    proc = _run([ts_bin, 'switch', account])
    if proc.returncode == 0:
        return True, f"Compte/tailnet Tailscale basculé vers '{account}'."
    stderr = (proc.stderr or proc.stdout or '').strip()
    return False, f"Échec du switch Tailscale: {stderr or 'code ' + str(proc.returncode)}"


def _activate_twingate(network: str) -> Tuple[bool, str]:
    tg_bin = _which('twingate', 'twingate.exe')
    if not tg_bin:
        return False, ('Client Twingate introuvable. Le CLI Twingate ne publie pas de '
                        "contrat stable pour changer de réseau par script sur toutes les "
                        "versions ; utilisez l'application Twingate si cette action échoue.")
    # Best-effort: recent Twingate CLIs support `twingate auth <network>` /
    # `twingate start --network <network>`. We try the more common form and
    # report the raw outcome honestly rather than assuming success.
    proc = _run([tg_bin, 'auth', network])
    if proc.returncode == 0:
        return True, f"Commande Twingate exécutée pour le réseau '{network}'."
    stderr = (proc.stderr or proc.stdout or '').strip()
    return False, (f"Le CLI Twingate a refusé la commande ({stderr or proc.returncode}). "
                    "Selon la version installée, le changement de réseau doit parfois "
                    "être effectué depuis l'application Twingate elle-même.")
