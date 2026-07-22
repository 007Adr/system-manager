"""Active Proxmox VE API control: authenticate against a real Proxmox VE
cluster's REST API (via ``proxmoxer``), list nodes/VMs/LXC containers, and
dispatch Start/Stop/Reboot lifecycle actions.

This is a *different*, complementary module to
``modules/system/hypervisor.py``: that module passively fingerprints
hypervisor-like hosts on the local machine/LAN (no credentials, no
control), while this one actively authenticates against a Proxmox VE
API endpoint the user has explicitly configured, to actually manage it.

Security note on ``verify_ssl`` (default ``False`` here): most home-lab
Proxmox VE installs run on the self-signed certificate generated at
first boot, which any TLS client rejects by default. Disabling
certificate verification accepts a MITM risk on the local network in
exchange for zero-friction setup — acceptable for a typical trusted
home LAN, but callers with a properly CA-signed certificate on their
Proxmox host should pass ``verify_ssl=True``.

This module is Qt-free and performs no subprocess calls. Every public
function is designed to run inside a ``ui.workers.FuncWorker`` (off the
Qt GUI thread) and is defensive about connection/auth/timeout/SSL
errors: they are always translated into clean, user-friendly messages
instead of letting a raw traceback leak up to the UI layer.
"""
from __future__ import annotations

import socket
from dataclasses import dataclass
from typing import Any, Dict, List, Literal, Optional

from core.destructive_guard import DestructiveBlockedError, check_destructive_allowed
from core.logging_config import get_logger

logger = get_logger(__name__)

_REQUEST_TIMEOUT = 8  # seconds; keeps the UI responsive against an unreachable/firewalled host

VmType = Literal['qemu', 'lxc']
VmAction = Literal['start', 'stop', 'reboot']


@dataclass
class ProxmoxConnectionParams:
    """Connection parameters for a Proxmox VE API endpoint.

    Token-based auth (``token_name``/``token_value``) is preferred over
    password auth: API tokens can be scoped and revoked independently of
    the user's own login, and never trip 2FA prompts. See the module
    docstring for the ``verify_ssl`` security tradeoff.
    """
    host: str
    user: str
    token_name: str
    token_value: str
    verify_ssl: bool = False


def _disable_insecure_warning() -> None:
    """When the user knowingly disables SSL verification for a
    self-signed home-lab certificate, don't spam urllib3's
    InsecureRequestWarning on every single call."""
    try:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    except Exception:
        pass


def _friendly_error(exc: Exception, host: str) -> str:
    """Translate a raw proxmoxer/requests/socket exception into a clean,
    French, user-facing message. Never leaks a raw traceback."""
    try:
        import requests
    except ImportError:
        requests = None  # pragma: no cover - requests is a proxmoxer dependency

    if requests is not None:
        if isinstance(exc, requests.exceptions.SSLError):
            return (
                f"Erreur SSL en contactant {host} (certificat non reconnu). "
                "Si vous utilisez un certificat auto-signé, désactivez la vérification SSL."
            )
        if isinstance(exc, (requests.exceptions.ConnectTimeout, requests.exceptions.ReadTimeout, socket.timeout)):
            return f"Délai de connexion dépassé en contactant {host}. Vérifiez l'adresse et le port (8006)."
        if isinstance(exc, requests.exceptions.ConnectionError):
            return f"Connexion refusée ou hôte injoignable : {host}. Vérifiez l'adresse, le port et le réseau."
        if isinstance(exc, requests.exceptions.HTTPError):
            status = getattr(getattr(exc, 'response', None), 'status_code', None)
            if status == 401:
                return "Authentification refusée : vérifiez l'utilisateur, le nom et la valeur du token."
            if status == 403:
                return "Accès refusé : ce compte/token n'a pas les permissions nécessaires."
            return f"Erreur HTTP {status or ''} lors de la communication avec {host}.".strip()

    msg = str(exc) or exc.__class__.__name__
    lowered = msg.lower()
    if '401' in msg or 'authentication' in lowered:
        return "Authentification refusée : vérifiez l'utilisateur, le nom et la valeur du token."
    if 'timed out' in lowered or 'timeout' in lowered:
        return f"Délai de connexion dépassé en contactant {host}."
    return f"Erreur de connexion à {host} : {msg}"


def _get_client(host: str, user: str, token_name: str, token_value: str, verify_ssl: bool = False):
    """Build a ``ProxmoxAPI`` client. Raises the raw underlying exception
    on failure; callers are responsible for translating it via
    :func:`_friendly_error`."""
    try:
        from proxmoxer import ProxmoxAPI
    except ImportError as e:
        raise ImportError(
            "Le paquet 'proxmoxer' n'est pas installé (ou incomplet dans le build). "
            f"Détail: {e}"
        ) from e

    if verify_ssl is False:
        _disable_insecure_warning()

    return ProxmoxAPI(
        host,
        user=user,
        token_name=token_name,
        token_value=token_value,
        verify_ssl=verify_ssl,
        timeout=_REQUEST_TIMEOUT,
    )


def test_connection(host: str, user: str, token_name: str, token_value: str, verify_ssl: bool = False) -> bool:
    """Validate that these credentials can authenticate against ``host``
    and perform at least one authenticated call. Returns ``True``/``False``
    rather than raising, so the settings UI can call this directly from a
    ``FuncWorker`` and just check the boolean result.
    """
    try:
        client = _get_client(host, user, token_name, token_value, verify_ssl)
        client.version.get()
        return True
    except ImportError as e:
        logger.error("Proxmoxer indisponible: %s", e)
        return False
    except Exception as e:
        logger.info('Proxmox test_connection failed for host=%s: %s', host, _friendly_error(e, host))
        return False


def list_nodes(host: str, user: str, token_name: str, token_value: str, verify_ssl: bool = False) -> List[Dict[str, Any]]:
    """Return the cluster's nodes with name/status/cpu/mem usage.

    Never raises: on any failure, returns a single-item list with an
    ``error`` key so the UI can render a clear message instead of a
    blank/crashed table.
    """
    try:
        client = _get_client(host, user, token_name, token_value, verify_ssl)
        raw_nodes = client.nodes.get()
    except ImportError as e:
        return [{'error': f"Le paquet 'proxmoxer' n'est pas installé (ou incomplet dans le build) : {e}"}]
    except Exception as e:
        return [{'error': _friendly_error(e, host)}]

    nodes: List[Dict[str, Any]] = []
    for n in raw_nodes or []:
        maxmem = n.get('maxmem') or 0
        mem = n.get('mem') or 0
        maxdisk = n.get('maxdisk') or 0
        disk = n.get('disk') or 0
        nodes.append({
            'node': n.get('node', ''),
            'status': n.get('status', 'unknown'),
            'cpu_percent': round((n.get('cpu') or 0) * 100, 1),
            'mem_percent': round((mem / maxmem) * 100, 1) if maxmem else None,
            'mem_used_gb': round(mem / (1024 ** 3), 2) if mem else 0.0,
            'mem_total_gb': round(maxmem / (1024 ** 3), 2) if maxmem else 0.0,
            'disk_percent': round((disk / maxdisk) * 100, 1) if maxdisk else None,
            'uptime': n.get('uptime'),
        })
    return nodes


def list_vms(host: str, user: str, token_name: str, token_value: str, node: str, verify_ssl: bool = False) -> List[Dict[str, Any]]:
    """Return VMs (QEMU) and LXC containers on ``node``, combined into one
    list, each item tagged with ``vm_type`` ('qemu' or 'lxc') so the UI
    can dispatch the right lifecycle call per row.

    Never raises: on any failure, returns a single-item list with an
    ``error`` key.
    """
    try:
        client = _get_client(host, user, token_name, token_value, verify_ssl)
        node_api = client.nodes(node)
        raw_qemu = node_api.qemu.get()
        raw_lxc = node_api.lxc.get()
    except ImportError as e:
        return [{'error': f"Le paquet 'proxmoxer' n'est pas installé (ou incomplet dans le build) : {e}"}]
    except Exception as e:
        return [{'error': _friendly_error(e, host)}]

    vms: List[Dict[str, Any]] = []
    for vm_type, raw_list in (('qemu', raw_qemu), ('lxc', raw_lxc)):
        for v in raw_list or []:
            maxmem = v.get('maxmem') or 0
            mem = v.get('mem') or 0
            vms.append({
                'vmid': v.get('vmid'),
                'name': v.get('name', ''),
                'status': v.get('status', 'unknown'),
                'vm_type': vm_type,
                'cpu_percent': round((v.get('cpu') or 0) * 100, 1),
                'mem_percent': round((mem / maxmem) * 100, 1) if maxmem else None,
                'mem_used_gb': round(mem / (1024 ** 3), 2) if mem else 0.0,
                'mem_total_gb': round(maxmem / (1024 ** 3), 2) if maxmem else 0.0,
                'uptime': v.get('uptime'),
            })
    vms.sort(key=lambda x: (x['vm_type'], x['vmid'] or 0))
    return vms


def vm_action(
    host: str, user: str, token_name: str, token_value: str,
    node: str, vmid: int, vm_type: VmType, action: VmAction, verify_ssl: bool = False,
) -> Dict[str, Any]:
    """Dispatch a Start/Stop/Reboot lifecycle action against a VM or LXC
    container. Always returns a ``{'success': bool, 'message'|'error': str}``
    dict — this runs inside a ``FuncWorker``, so it must never raise.
    """
    try:
        check_destructive_allowed('vm_action')
    except DestructiveBlockedError as e:
        return {'success': False, 'error': str(e)}

    if action not in ('start', 'stop', 'reboot'):
        return {'success': False, 'error': f'Action inconnue: {action}'}
    if vm_type not in ('qemu', 'lxc'):
        return {'success': False, 'error': f'Type de VM inconnu: {vm_type}'}

    try:
        client = _get_client(host, user, token_name, token_value, verify_ssl)
        node_api = client.nodes(node)
        guest_api = node_api.qemu(vmid) if vm_type == 'qemu' else node_api.lxc(vmid)
        status_api = guest_api.status
        if action == 'start':
            result = status_api.start.post()
        elif action == 'stop':
            result = status_api.stop.post()
        else:
            result = status_api.reboot.post()
        return {
            'success': True,
            'message': f"Action '{action}' envoyée avec succès pour {vm_type} {vmid}.",
            'task_id': result,
        }
    except ImportError as e:
        return {'success': False, 'error': f"Le paquet 'proxmoxer' n'est pas installé (ou incomplet dans le build) : {e}"}
    except Exception as e:
        logger.info('Proxmox vm_action %s on %s %s failed: %s', action, vm_type, vmid, e)
        return {'success': False, 'error': _friendly_error(e, host)}
