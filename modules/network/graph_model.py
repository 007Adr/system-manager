"""Command-center network graph model (nodes + edges).

Uses ``networkx`` when available; otherwise returns a plain dict graph.
Topology source: :func:`modules.network.topology.scan_topology`.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Set, Tuple

from core.logging_config import get_logger
from core.paths import get_config_path

logger = get_logger(__name__)


def _node(id_: str, label: str, kind: str, status: str = 'ok', **extra: Any) -> Dict[str, Any]:
    data = {'id': id_, 'label': label, 'kind': kind, 'status': status}
    data.update(extra)
    return data


def _edge(source: str, target: str, kind: str = 'link', metric: Any = None) -> Dict[str, Any]:
    return {'source': source, 'target': target, 'kind': kind, 'metric': metric}


def _topology_to_graph(root) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    seen: Set[str] = set()

    def walk(node, parent_id: Optional[str] = None) -> None:
        role = getattr(node, 'role', 'device') or 'device'
        ip = getattr(node, 'ip', None) or ''
        hostname = getattr(node, 'hostname', None) or ''
        label = hostname or ip or role
        nid = f'{role}:{ip or label}'
        if nid not in seen:
            seen.add(nid)
            status = 'ok'
            if role == 'gateway':
                status = 'gateway'
            nodes.append(_node(
                nid, label, kind=role, status=status,
                ip=ip, mac=getattr(node, 'mac', None),
                vendor=getattr(node, 'vendor', None),
            ))
        if parent_id:
            edges.append(_edge(parent_id, nid, kind='topology'))
        for child in getattr(node, 'children', None) or []:
            walk(child, nid)

    walk(root)
    return nodes, edges


def _ssh_hosts() -> List[Dict[str, Any]]:
    path = get_config_path('ssh_connections.json')
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return []
    except Exception:
        return []
    out: List[Dict[str, Any]] = []
    for account_id, meta in data.items():
        if not isinstance(meta, dict):
            continue
        host = meta.get('host') or account_id
        user = meta.get('user') or meta.get('username') or ''
        port = meta.get('port') or 22
        out.append(_node(
            f'ssh:{account_id}',
            f'{user}@{host}:{port}' if user else str(host),
            kind='ssh',
            status='saved',
            host=host,
            user=user,
            port=port,
        ))
    return out


def _proxmox_nodes() -> List[Dict[str, Any]]:
    path = get_config_path('proxmox_connections.json')
    try:
        with open(path, 'r', encoding='utf-8') as f:
            cfg = json.load(f)
        if not isinstance(cfg, dict):
            return []
    except Exception:
        return []
    accounts = cfg.get('accounts') or cfg.get('connections') or {}
    if not accounts and cfg.get('host'):
        accounts = {'_default': cfg}
    out: List[Dict[str, Any]] = []
    if not isinstance(accounts, dict):
        return out
    for account_id, meta in accounts.items():
        if not isinstance(meta, dict):
            continue
        host = meta.get('host') or account_id
        out.append(_node(
            f'proxmox:{host}',
            f'Proxmox {host}',
            kind='proxmox',
            status='configured',
            host=host,
            user=meta.get('user'),
        ))
    return out


def _ztna_nodes() -> List[Dict[str, Any]]:
    try:
        from modules.network.ztna_control import detect_ztna_clients
        clients = detect_ztna_clients()
    except Exception:
        logger.debug('detect_ztna_clients failed', exc_info=True)
        return []
    out: List[Dict[str, Any]] = []
    for c in clients or []:
        available = bool(getattr(c, 'available', False))
        name = getattr(c, 'client', 'ztna') or 'ztna'
        label = getattr(c, 'label', None) or name
        out.append(_node(
            f'ztna:{name}',
            str(label),
            kind='ztna',
            status='active' if available else 'inactive',
            client=name,
        ))
    return out


def build_command_graph() -> Dict[str, Any]:
    """Build a command-center graph: topology + synthetic SSH/Proxmox/ZTNA nodes."""
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    ids: Set[str] = set()

    def add_node(n: Dict[str, Any]) -> None:
        if n['id'] in ids:
            return
        ids.add(n['id'])
        nodes.append(n)

    # Synthetic local + gateway anchors (refined by topology when available)
    local_id = 'local:this'
    add_node(_node(local_id, 'Cette machine', kind='local', status='ok'))

    try:
        from modules.network.topology import scan_topology
        root = scan_topology(max_devices=48, timeout=10.0)
        t_nodes, t_edges = _topology_to_graph(root)
        # Prefer topology local node as primary if present
        for n in t_nodes:
            if n.get('kind') == 'local':
                # Remap edges that pointed at topology local onto our synthetic id
                old = n['id']
                for e in t_edges:
                    if e['source'] == old:
                        e['source'] = local_id
                    if e['target'] == old:
                        e['target'] = local_id
            else:
                add_node(n)
        for e in t_edges:
            if e['source'] in ids and e['target'] in ids:
                edges.append(e)
            elif e['source'] == local_id and e['target'] in ids:
                edges.append(e)
            elif e['target'] == local_id and e['source'] in ids:
                edges.append(e)
    except Exception:
        logger.debug('scan_topology failed for command graph', exc_info=True)
        gw = _node('gateway:default', 'Passerelle', kind='gateway', status='unknown')
        add_node(gw)
        edges.append(_edge(local_id, gw['id'], kind='route'))

    for n in _ssh_hosts():
        add_node(n)
        edges.append(_edge(local_id, n['id'], kind='ssh'))

    for n in _proxmox_nodes():
        add_node(n)
        edges.append(_edge(local_id, n['id'], kind='proxmox'))

    for n in _ztna_nodes():
        add_node(n)
        edges.append(_edge(local_id, n['id'], kind='ztna'))

    graph: Dict[str, Any] = {'nodes': nodes, 'edges': edges}

    try:
        import networkx as nx  # noqa: F401
        G = nx.DiGraph()
        for n in nodes:
            G.add_node(n['id'], **{k: v for k, v in n.items() if k != 'id'})
        for e in edges:
            G.add_edge(e['source'], e['target'], kind=e.get('kind'), metric=e.get('metric'))
        graph['networkx'] = True
        graph['node_count'] = G.number_of_nodes()
        graph['edge_count'] = G.number_of_edges()
    except ImportError:
        graph['networkx'] = False
        graph['node_count'] = len(nodes)
        graph['edge_count'] = len(edges)

    return graph
