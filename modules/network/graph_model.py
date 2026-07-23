"""Command-center network graph model (nodes + edges).

Thin wrapper around :func:`modules.network.topology_snapshot.collect_topology_snapshot`
for local tests. The Command Center UI must call the daemon RPC
``network.topology.snapshot`` instead of this module.
"""
from __future__ import annotations

from typing import Any, Dict

from core.logging_config import get_logger

logger = get_logger(__name__)


def build_command_graph() -> Dict[str, Any]:
    """Build a live command-center graph via topology_snapshot (local/tests).

    Prefer daemon IPC ``network.topology.snapshot`` from the UI.
    """
    from modules.network.topology_snapshot import collect_topology_snapshot

    snap = collect_topology_snapshot(source='local')
    nodes = snap.get('nodes') or []
    edges = snap.get('edges') or []
    graph: Dict[str, Any] = {
        'nodes': nodes,
        'edges': edges,
        'errors': snap.get('errors') or [],
        'version': snap.get('version', 1),
        'generated_at': snap.get('generated_at'),
        'source': snap.get('source'),
        'local': snap.get('local') or {},
    }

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
