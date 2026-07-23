"""Live command-center topology snapshot (Qt-free).

Builds a flat nodes/edges graph from real local state only:
active VPN interfaces / Twingate process, ARP/LAN via topology scan,
and Proxmox hypervisors reachable with vault credentials (running VMs).

No inactive ZTNA stubs, no synthetic gateways, no SSH saved-host edges.
"""
from __future__ import annotations

import json
import socket
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from core.logging_config import get_logger
from core.paths import get_config_path

logger = get_logger(__name__)

# WireGuard handshake older than this is treated as stale (not "up").
_WG_HANDSHAKE_MAX_AGE_S = 300.0


def _node(
    id_: str,
    label: str,
    kind: str,
    status: str = 'up',
    *,
    ip: Any = None,
    mac: Any = None,
    vendor: Any = None,
    meta: Optional[Dict[str, Any]] = None,
    **extra: Any,
) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        'id': id_,
        'label': label,
        'kind': kind,
        'status': status,
        'ip': ip,
        'mac': mac,
        'vendor': vendor,
        'meta': meta if meta is not None else {},
    }
    data.update(extra)
    return data


def _edge(
    id_: str,
    source: str,
    target: str,
    kind: str = 'link',
    metric: Any = None,
) -> Dict[str, Any]:
    return {
        'id': id_,
        'source': source,
        'target': target,
        'kind': kind,
        'metric': metric,
    }


def _empty_snapshot(errors: List[str], *, source: str = 'daemon') -> Dict[str, Any]:
    return {
        'version': 1,
        'generated_at': time.time(),
        'source': source,
        'local': {'hostname': '', 'ips': []},
        'nodes': [],
        'edges': [],
        'errors': list(errors),
    }


def _local_ips() -> List[str]:
    ips: List[str] = []
    try:
        from modules.network.topology import _default_gateway, _local_ip_hint
        hint = _local_ip_hint(_default_gateway())
        if hint:
            ips.append(hint)
    except Exception:
        logger.debug('local IP hint failed', exc_info=True)
    if not ips:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(0.5)
                sock.connect(('8.8.8.8', 80))
                ips.append(sock.getsockname()[0])
        except OSError:
            pass
    # Deduplicate while preserving order
    seen: Set[str] = set()
    out: List[str] = []
    for ip in ips:
        if ip and ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def _build_local_node() -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """Return (local_node_or_None, local_summary)."""
    try:
        hostname = socket.gethostname() or ''
    except OSError:
        hostname = ''
    ips = _local_ips()
    summary = {'hostname': hostname, 'ips': ips}
    if not hostname and not ips:
        return None, summary
    primary = ips[0] if ips else None
    node = _node(
        'local:host',
        'Cette machine',
        'local',
        'up',
        ip=primary,
        mac=None,
        vendor=None,
        meta={'hostname': hostname, 'ips': ips},
    )
    return node, summary


def _client_from_hint(type_hint: Optional[str], name: str) -> str:
    blob = f'{type_hint or ""} {name}'.lower()
    if 'wireguard' in blob or blob.strip().startswith('wg') or ' wg' in f' {blob}':
        return 'wireguard'
    if 'twingate' in blob:
        return 'twingate'
    if 'tailscale' in blob:
        return 'tailscale'
    if 'openvpn' in blob:
        return 'openvpn'
    if type_hint:
        return str(type_hint).lower()
    return 'vpn'


def _tailscale_process_running() -> Tuple[bool, str]:
    try:
        import psutil
    except ImportError:
        return False, ''
    for proc in psutil.process_iter(['name', 'exe']):
        try:
            name = (proc.info.get('name') or '').lower()
            exe = proc.info.get('exe') or ''
            if 'tailscale' in name or 'tailscale' in exe.lower():
                return True, exe or name
        except Exception:
            continue
    return False, ''


def _collect_vpn_ztna_nodes() -> Tuple[List[Dict[str, Any]], List[str]]:
    """Active VPN ifaces + Twingate/Tailscale only when truly present."""
    nodes: List[Dict[str, Any]] = []
    errors: List[str] = []
    seen_ids: Set[str] = set()
    seen_clients: Set[str] = set()

    try:
        from modules.network.interfaces import list_interfaces
        ifaces = list_interfaces(include_bandwidth=False)
    except Exception as exc:
        logger.debug('list_interfaces failed for topology snapshot', exc_info=True)
        errors.append(f'Interfaces VPN: {exc}')
        ifaces = []

    for iface in ifaces or []:
        if not getattr(iface, 'is_vpn', False):
            continue
        if not getattr(iface, 'is_up', False):
            continue
        name = getattr(iface, 'name', '') or 'vpn'
        hint = getattr(iface, 'type_hint', None)
        client = _client_from_hint(hint, name)
        handshake = getattr(iface, 'vpn_last_handshake_secs', None)
        if client == 'wireguard' and handshake is not None:
            try:
                if float(handshake) > _WG_HANDSHAKE_MAX_AGE_S:
                    continue
            except (TypeError, ValueError):
                pass

        if client in ('wireguard', 'openvpn') or (client not in ('twingate', 'tailscale')):
            nid = f'ztna:{client}:{name}'
        else:
            nid = f'ztna:{client}'
        if nid in seen_ids:
            continue
        ipv4 = getattr(iface, 'ipv4', None) or []
        ip = ipv4[0] if ipv4 else None
        label = {
            'wireguard': f'WireGuard {name}',
            'twingate': 'Twingate',
            'tailscale': 'Tailscale',
            'openvpn': f'OpenVPN {name}',
        }.get(client, f'{client} {name}')
        meta: Dict[str, Any] = {
            'client': client,
            'iface': name,
        }
        endpoint = getattr(iface, 'vpn_endpoint', None)
        if endpoint:
            meta['endpoint'] = endpoint
        if handshake is not None:
            meta['handshake_age_s'] = handshake
        nodes.append(_node(nid, label, 'ztna', 'up', ip=ip, meta=meta))
        seen_ids.add(nid)
        seen_clients.add(client)

    # Twingate: process must be running (installed-but-idle is not enough)
    try:
        from modules.network.ztna_control import get_vpn_status, is_twingate_running
        running, exe = is_twingate_running()
        if running and 'twingate' not in seen_clients:
            status = get_vpn_status('twingate')
            binary = ''
            if isinstance(status, dict):
                binary = str(status.get('binary_path') or '')
            nodes.append(_node(
                'ztna:twingate',
                'Twingate',
                'ztna',
                'up',
                ip=None,
                meta={
                    'client': 'twingate',
                    'iface': 'Twingate',
                    'binary': binary or exe or '',
                    'active_domain': (status or {}).get('active_domain') if isinstance(status, dict) else None,
                },
            ))
            seen_clients.add('twingate')
    except Exception as exc:
        logger.debug('Twingate detection failed', exc_info=True)
        errors.append(f'Twingate: {exc}')

    # Tailscale: only if real iface (already) or process
    if 'tailscale' not in seen_clients:
        ts_running, ts_exe = _tailscale_process_running()
        if ts_running:
            nodes.append(_node(
                'ztna:tailscale',
                'Tailscale',
                'ztna',
                'up',
                ip=None,
                meta={'client': 'tailscale', 'binary': ts_exe or ''},
            ))

    return nodes, errors


def _collect_lan_nodes(
    local_id: str,
    local_ips: Set[str],
    max_lan_hosts: int,
    timeout: float,
    ping_sweep: bool = False,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[str]]:
    """Gateway + LAN hosts from ARP/topology. No synthetic gateway."""
    del ping_sweep  # reserved; ARP-only for v1
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    errors: List[str] = []
    edge_n = 0

    def next_edge(source: str, target: str, kind: str) -> None:
        nonlocal edge_n
        edge_n += 1
        edges.append(_edge(f'e{edge_n}', source, target, kind))

    try:
        from modules.network.topology import scan_topology
        root = scan_topology(max_devices=max_lan_hosts, timeout=timeout)
    except Exception as exc:
        logger.debug('scan_topology failed for snapshot', exc_info=True)
        errors.append(f'LAN: {exc}')
        return nodes, edges, errors

    gateway_id: Optional[str] = None
    lan_count = 0

    for child in getattr(root, 'children', None) or []:
        role = getattr(child, 'role', '') or ''
        ip = getattr(child, 'ip', None) or ''
        if role != 'gateway' or not ip:
            continue
        gateway_id = f'gateway:{ip}'
        hostname = getattr(child, 'hostname', None)
        label = f'Passerelle {hostname}' if hostname else f'Passerelle {ip}'
        nodes.append(_node(
            gateway_id,
            label,
            'gateway',
            'up',
            ip=ip,
            mac=getattr(child, 'mac', None),
            vendor=getattr(child, 'vendor', None),
            meta={},
        ))
        if local_id:
            next_edge(local_id, gateway_id, 'route')
        for lan in getattr(child, 'children', None) or []:
            lan_role = getattr(lan, 'role', '') or ''
            if lan_role != 'lan_device':
                continue
            lan_ip = getattr(lan, 'ip', None) or ''
            if not lan_ip or lan_ip in local_ips:
                continue
            if lan_count >= max_lan_hosts:
                break
            lan_id = f'lan:{lan_ip}'
            lan_host = getattr(lan, 'hostname', None)
            nodes.append(_node(
                lan_id,
                str(lan_host or lan_ip),
                'lan_host',
                'up',
                ip=lan_ip,
                mac=getattr(lan, 'mac', None),
                vendor=getattr(lan, 'vendor', None),
                meta={},
            ))
            if gateway_id:
                next_edge(gateway_id, lan_id, 'lan')
            lan_count += 1
        break  # only default gateway branch

    return nodes, edges, errors


def _load_proxmox_accounts() -> List[Tuple[str, Dict[str, Any]]]:
    path = get_config_path('proxmox_connections.json')
    try:
        with open(path, 'r', encoding='utf-8') as f:
            cfg = json.load(f)
    except Exception:
        return []
    if not isinstance(cfg, dict):
        return []
    accounts = cfg.get('accounts') or cfg.get('connections') or {}
    if not accounts and cfg.get('host'):
        accounts = {'_default': cfg}
    if not isinstance(accounts, dict):
        return []
    out: List[Tuple[str, Dict[str, Any]]] = []
    for account_id, meta in accounts.items():
        if isinstance(meta, dict):
            out.append((str(account_id), meta))
    return out


def _collect_proxmox_live(
    local_id: str,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[str]]:
    """Hypervisor + running VMs only when API + vault credentials work."""
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    errors: List[str] = []
    edge_n = 0

    accounts = _load_proxmox_accounts()
    if not accounts:
        return nodes, edges, errors

    try:
        from modules.system.proxmox import list_nodes, list_vms
        from core.credential_vault import get_credential
    except Exception as exc:
        errors.append(f'Proxmox: imports indisponibles ({exc})')
        return nodes, edges, errors

    for account_id, meta in accounts:
        host = meta.get('host')
        user = meta.get('user')
        token_name = meta.get('token_name')
        if not host or not user or not token_name:
            continue
        try:
            token_value = get_credential('proxmox', str(account_id))
        except Exception:
            token_value = None
        if not token_value:
            token_value = meta.get('token_value')
        if not token_value:
            errors.append(f'Proxmox {host}: credentials vault manquants')
            continue
        verify_ssl = bool(meta.get('verify_ssl', False))
        try:
            px_nodes = list_nodes(host, user, token_name, token_value, verify_ssl=verify_ssl)
        except Exception as exc:
            errors.append(f'Proxmox {host}: {exc}')
            continue
        if not px_nodes:
            errors.append(f'Proxmox {host}: aucun nœud')
            continue
        if len(px_nodes) == 1 and isinstance(px_nodes[0], dict) and px_nodes[0].get('error'):
            errors.append(f'Proxmox {host}: {px_nodes[0].get("error")}')
            continue

        # One hypervisor node per account/host (reachable API)
        first_node_name = None
        for node_info in px_nodes:
            if not isinstance(node_info, dict) or node_info.get('error'):
                continue
            node_name = node_info.get('node') or node_info.get('name')
            if node_name:
                first_node_name = str(node_name)
                break
        if not first_node_name:
            errors.append(f'Proxmox {host}: réponse API invalide')
            continue

        px_id = f'proxmox:{first_node_name}:{host}'
        nodes.append(_node(
            px_id,
            f'Proxmox {first_node_name}',
            'proxmox',
            'up',
            ip=str(host),
            meta={
                'node': first_node_name,
                'account_id': account_id,
                'host': host,
            },
        ))
        if local_id:
            edge_n += 1
            edges.append(_edge(f'epx{edge_n}', local_id, px_id, 'mgmt'))

        for node_info in px_nodes:
            if not isinstance(node_info, dict) or node_info.get('error'):
                continue
            node_name = node_info.get('node') or node_info.get('name')
            if not node_name:
                continue
            try:
                vms = list_vms(
                    host, user, token_name, token_value, str(node_name),
                    verify_ssl=verify_ssl,
                )
            except Exception as exc:
                errors.append(f'Proxmox VMs {host}/{node_name}: {exc}')
                continue
            if len(vms) == 1 and isinstance(vms[0], dict) and vms[0].get('error'):
                errors.append(f'Proxmox VMs {host}/{node_name}: {vms[0].get("error")}')
                continue
            for vm in vms or []:
                if not isinstance(vm, dict) or vm.get('error'):
                    continue
                status = str(vm.get('status') or '').lower()
                if status != 'running':
                    continue
                vmid = vm.get('vmid')
                if vmid is None:
                    continue
                vm_name = vm.get('name') or f'vm-{vmid}'
                vm_id = f'vm:{host}:{vmid}'
                nodes.append(_node(
                    vm_id,
                    f'{vm_name} ({vmid})',
                    'vm',
                    'running',
                    ip=None,
                    meta={
                        'vmid': vmid,
                        'vm_type': vm.get('vm_type') or 'qemu',
                        'node': str(node_name),
                        'host': host,
                    },
                ))
                edge_n += 1
                edges.append(_edge(f'epx{edge_n}', px_id, vm_id, 'hypervisor'))

    return nodes, edges, errors


def collect_topology_snapshot(
    max_lan_hosts: int = 48,
    timeout: float = 12.0,
    ping_sweep: bool = False,
    *,
    source: str = 'daemon',
) -> Dict[str, Any]:
    """Collect a live topology snapshot matching the Command Center JSON schema.

    ``ping_sweep`` is accepted for RPC forward-compat but unused in v1 (ARP only).
    """
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    errors: List[str] = []
    ids: Set[str] = set()
    edge_seq = 0

    def add_node(n: Dict[str, Any]) -> None:
        if n['id'] in ids:
            return
        ids.add(n['id'])
        nodes.append(n)

    def add_edge(e: Dict[str, Any]) -> None:
        nonlocal edge_seq
        if e.get('source') not in ids or e.get('target') not in ids:
            return
        edge_seq += 1
        edges.append({
            'id': e.get('id') or f'e{edge_seq}',
            'source': e['source'],
            'target': e['target'],
            'kind': e.get('kind') or 'link',
            'metric': e.get('metric'),
        })

    local_node, local_summary = _build_local_node()
    local_id = ''
    local_ips: Set[str] = set(local_summary.get('ips') or [])
    if local_node:
        add_node(local_node)
        local_id = local_node['id']
    else:
        # Still attempt partial collection; do not invent a fake local node
        errors.append("Impossible de lire l'hôte local")

    vpn_nodes, vpn_errors = _collect_vpn_ztna_nodes()
    errors.extend(vpn_errors)
    for n in vpn_nodes:
        add_node(n)
        if local_id:
            add_edge(_edge('', local_id, n['id'], 'tunnel'))

    lan_nodes, lan_edges, lan_errors = _collect_lan_nodes(
        local_id, local_ips, max_lan_hosts, timeout, ping_sweep=ping_sweep,
    )
    errors.extend(lan_errors)
    for n in lan_nodes:
        add_node(n)
    for e in lan_edges:
        add_edge(e)

    px_nodes, px_edges, px_errors = _collect_proxmox_live(local_id)
    errors.extend(px_errors)
    for n in px_nodes:
        add_node(n)
    for e in px_edges:
        add_edge(e)

    # Renumber edge ids sequentially for a stable schema (e1, e2, …)
    for i, e in enumerate(edges, start=1):
        e['id'] = f'e{i}'

    return {
        'version': 1,
        'generated_at': time.time(),
        'source': source,
        'local': local_summary,
        'nodes': nodes,
        'edges': edges,
        'errors': errors,
    }
