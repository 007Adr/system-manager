"""Static command list for the Ctrl+K command palette.

Kept intentionally light on Qt: the only Qt-adjacent thing here is the
lazily-imported ``FuncWorker`` used to dispatch the (I/O-bound) ZTNA
toggle off the UI thread — everything else just calls back into methods
that already exist on the live ``MainWindow`` instance, so ``build_commands``
stays easy to exercise with a stub/mock ``main_window`` in tests.

The dynamic ``kill <pid>`` command is intentionally NOT built here: it
depends on live user input (the typed PID), so it's parsed and rendered
directly by ``ui/widgets/command_palette.py`` instead of being an
enumerable, static entry in this list.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

from core.logging_config import get_logger
from modules.network.ztna_control import activate_domain, detect_ztna_clients, list_domains

logger = get_logger(__name__)

# Sidebar nav keys -> French display labels, kept in sync with the
# add_item(...) calls in ui/widgets/sidebar.py.
_NAV_LABELS: Tuple[Tuple[str, str], ...] = (
    ('dashboard', 'Dashboard'),
    ('command_center', 'Command Center'),
    ('storage', 'Stockage'),
    ('network', 'Réseau'),
    ('routing', 'Routage'),
    ('security', 'Sécurité'),
    ('infrastructure', 'Infrastructure'),
    ('hypervisor', 'Hyperviseur'),
    ('performance', 'Performances'),
    ('incidents', 'Historique'),
    ('deployment', 'Automatisation SSH (Batch)'),
    ('automation', 'Automatisation'),
    ('copilot', 'Copilote IA'),
)

# Best-effort, in-memory round-robin position per ZTNA client so repeated
# "toggle" invocations actually cycle through available domains/profiles
# instead of always reactivating the same one. modules/network/ztna_control
# itself is stateless (no "currently active" query), so this is the
# simplest cycling behaviour the module's public API actually supports.
_ztna_cycle_index: Dict[str, int] = {}


@dataclass
class Command:
    title: str
    subtitle: str = ''
    keywords: Tuple[str, ...] = ()
    run: Optional[Callable[[], None]] = None


def _toggle_ztna_tunnel() -> Tuple[bool, str]:
    """Activate the next available domain/profile on the first detected
    ZTNA/VPN client. Runs on a background thread (see
    ``_dispatch_ztna_toggle``) since it shells out / touches the
    filesystem. Never raises; mirrors ``activate_domain``'s
    ``(success, message)`` contract.
    """
    clients = [c for c in detect_ztna_clients() if c.available]
    if not clients:
        return False, 'Aucun client ZTNA/VPN détecté sur ce système.'

    client = clients[0]
    domains = list_domains(client.client)
    if not domains:
        return False, (
            f"Aucun profil/domaine listable automatiquement pour {client.label}. "
            "Ouvrez l'onglet Réseau > ZTNA pour en saisir un manuellement."
        )

    idx = _ztna_cycle_index.get(client.client, 0) % len(domains)
    domain = domains[idx]
    _ztna_cycle_index[client.client] = idx + 1

    success, message = activate_domain(client.client, domain)
    return success, f'[{client.label}] {message}'


def _dispatch_ztna_toggle(main_window) -> None:
    """Runs ``_toggle_ztna_tunnel`` on the app's thread pool and surfaces
    the outcome via the status bar, matching the existing FuncWorker
    dispatch convention used throughout ``ui/views/*`` and
    ``main_window.py``."""
    from ui.workers import FuncWorker  # local import: keeps this module importable/testable without a QApplication

    main_window.status.showMessage('Basculement du tunnel ZTNA en cours...')

    def _on_done(result):
        if isinstance(result, Exception):
            logger.error('ZTNA toggle command failed: %s', result)
            main_window.status.showMessage(f'Erreur ZTNA: {result}', 6000)
            return
        _success, message = result
        main_window.status.showMessage(message, 6000)

    worker = FuncWorker(_toggle_ztna_tunnel)
    worker.signals.finished.connect(_on_done)
    main_window.pool.start(worker)


def build_commands(main_window) -> List[Command]:
    """Build the full static command list for the given live ``MainWindow``.

    Only purely static/enumerable commands live here: sidebar navigation,
    report export, theme toggle, ZTNA toggle. The dynamic ``kill <pid>``
    family is handled separately by ``CommandPalette``.
    """
    commands: List[Command] = []

    for key, label in _NAV_LABELS:
        commands.append(Command(
            title=f'Aller à : {label}',
            subtitle='Navigation',
            keywords=(key, label.lower(), 'goto', 'aller', 'navigation'),
            run=lambda key=key: main_window.on_navigate(key),
        ))

    commands.append(Command(
        title='Générer un rapport CSV',
        subtitle="Exporter le rapport système (CSV)",
        keywords=('rapport', 'csv', 'export', 'report'),
        run=main_window._on_export_report,
    ))

    commands.append(Command(
        title='Générer un rapport HTML',
        subtitle="Exporter le rapport système (HTML)",
        keywords=('rapport', 'html', 'export', 'report'),
        run=main_window._on_export_html_report,
    ))

    commands.append(Command(
        title='Basculer le thème',
        subtitle='Mode clair / sombre',
        keywords=('theme', 'thème', 'dark', 'light', 'clair', 'sombre'),
        run=main_window._on_toggle_theme,
    ))

    commands.append(Command(
        title='Basculer le tunnel ZTNA',
        subtitle='Active le prochain profil/domaine disponible',
        keywords=('ztna', 'vpn', 'tunnel', 'wireguard', 'tailscale', 'twingate'),
        run=lambda: _dispatch_ztna_toggle(main_window),
    ))

    return commands
