"""Shared service/port classification signatures.

Centralizes the process-name and port-number heuristics used to categorize
a running service as a web server, database, remote-access/tunnel endpoint,
container runtime or hypervisor. Used by both:

- ``modules/system/hypervisor.py`` (local service detection + LAN scan), and
- ``ui/views/security_view.py`` (zero-latency category filters on the
  listening-ports audit table).

Keeping a single source of truth avoids the two call sites drifting apart
over time.
"""
from __future__ import annotations

from typing import Dict, Optional, Tuple

Category = str  # one of: 'web', 'database', 'remote_access', 'container', 'hypervisor', 'unknown'

CATEGORY_LABELS: Dict[Category, str] = {
    'web': 'Serveur Web',
    'database': 'Base de données',
    'remote_access': 'Accès distant / Tunnel',
    'container': 'Conteneur',
    'hypervisor': 'Hyperviseur',
    'unknown': 'Inconnu',
}

# process name fragment (lowercase) -> (category, friendly label)
PROCESS_SIGNATURES: Dict[str, Tuple[Category, str]] = {
    'nginx': ('web', 'Nginx (serveur web)'),
    'httpd': ('web', 'Apache HTTP Server'),
    'apache2': ('web', 'Apache HTTP Server'),
    'caddy': ('web', 'Caddy (serveur web)'),
    'iisexpress': ('web', 'IIS Express'),
    'w3wp': ('web', 'IIS Worker Process'),
    'mysqld': ('database', 'MySQL / MariaDB'),
    'mariadbd': ('database', 'MariaDB'),
    'postgres': ('database', 'PostgreSQL'),
    'mongod': ('database', 'MongoDB'),
    'redis-server': ('database', 'Redis'),
    'sqlservr': ('database', 'Microsoft SQL Server'),
    'sshd': ('remote_access', 'Serveur SSH'),
    'teamviewer': ('remote_access', 'TeamViewer'),
    'anydesk': ('remote_access', 'AnyDesk'),
    'vncserver': ('remote_access', 'VNC Server'),
    'tvnserver': ('remote_access', 'TightVNC Server'),
    'winvnc': ('remote_access', 'VNC Server'),
    'rdpclip': ('remote_access', 'RDP (session active)'),
    'wireguard': ('remote_access', 'WireGuard'),
    'wg-quick': ('remote_access', 'WireGuard'),
    'twingate': ('remote_access', 'Twingate (ZTNA)'),
    'tailscale': ('remote_access', 'Tailscale'),
    'zerotier': ('remote_access', 'ZeroTier'),
    'openvpn': ('remote_access', 'OpenVPN'),
    'docker': ('container', 'Docker Engine'),
    'dockerd': ('container', 'Docker Engine'),
    'containerd': ('container', 'containerd'),
    'com.docker.backend': ('container', 'Docker Desktop'),
    'vmware-authd': ('hypervisor', 'VMware Workstation/Player'),
    'vmware-hostd': ('hypervisor', 'VMware ESXi Host Daemon'),
    'vmnat': ('hypervisor', 'VMware NAT Service'),
    'vboxsvc': ('hypervisor', 'VirtualBox'),
    'virtualboxvm': ('hypervisor', 'VirtualBox VM'),
    'vmms': ('hypervisor', 'Hyper-V Virtual Machine Management'),
    'vmcompute': ('hypervisor', 'Hyper-V Host Compute Service'),
    'qemu-system': ('hypervisor', 'QEMU/KVM'),
    'pvedaemon': ('hypervisor', 'Proxmox VE Daemon'),
    'pveproxy': ('hypervisor', 'Proxmox VE Web Proxy'),
}

PORT_SIGNATURES: Dict[int, Tuple[Category, str]] = {
    22: ('remote_access', 'SSH'),
    80: ('web', 'HTTP'),
    443: ('web', 'HTTPS'),
    3306: ('database', 'MySQL / MariaDB'),
    5432: ('database', 'PostgreSQL'),
    27017: ('database', 'MongoDB'),
    6379: ('database', 'Redis'),
    1433: ('database', 'Microsoft SQL Server'),
    3389: ('remote_access', 'RDP'),
    5900: ('remote_access', 'VNC'),
    51820: ('remote_access', 'WireGuard'),
    1194: ('remote_access', 'OpenVPN'),
    2375: ('container', 'Docker (non-TLS)'),
    2376: ('container', 'Docker (TLS)'),
    8006: ('hypervisor', 'Proxmox VE Web UI'),
    902: ('hypervisor', 'VMware ESXi Auth Daemon'),
    5985: ('remote_access', 'WinRM (HTTP)'),
    5986: ('remote_access', 'WinRM (HTTPS)'),
}


def classify(process_name: Optional[str], port: Optional[int]) -> Tuple[Category, str]:
    """Best-effort (category, friendly label) for a process/port pair.

    Falls back to ``('unknown', 'Inconnu')`` when no signature matches;
    never raises.
    """
    name = (process_name or '').lower()
    for sig, info in PROCESS_SIGNATURES.items():
        if sig in name:
            return info
    if port is not None and port in PORT_SIGNATURES:
        return PORT_SIGNATURES[port]
    return 'unknown', CATEGORY_LABELS['unknown']
