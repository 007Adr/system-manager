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
from client.privileged import vpn_detect, vpn_set_active_domain, vpn_status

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
# instead of always reactivating the same one.
_ztna_cycle_index: Dict[str, int] = {}


@dataclass
class Command:
    title: str
    subtitle: str = ''
    keywords: Tuple[str, ...] = ()
    run: Optional[Callable[[], None]] = None


def _toggle_ztna_tunnel() -> Tuple[bool, str]:
    """Activate the next available domain/profile on the first detected
    ZTNA/VPN client that supports domain switching. Never raises.
    """
    try:
        vpns = vpn_detect()
    except Exception as exc:
        logger.debug('vpn_detect failed in palette', exc_info=True)
        return False, f'Détection VPN impossible: {exc}'

    clients = [
        v for v in (vpns or [])
        if v.get('installed')
        and v.get('id') in ('wireguard', 'tailscale', 'twingate')
        and (v.get('capabilities') or {}).get('switch_domain')
    ]
    if not clients:
        return False, 'Aucun client ZTNA/VPN détecté sur ce système.'

    client = clients[0]
    client_id = str(client.get('id') or '')
    label = str(client.get('label') or client_id)
    domains = list(client.get('domains') or [])
    if not domains:
        try:
            status = vpn_status(client_id)
            if isinstance(status, dict):
                domains = list(status.get('domains') or [])
        except Exception:
            domains = []
    if not domains:
        return False, (
            f"Aucun profil/domaine listable automatiquement pour {label}. "
            "Ouvrez l'onglet Réseau > ZTNA pour en saisir un manuellement."
        )

    idx = _ztna_cycle_index.get(client_id, 0) % len(domains)
    domain = domains[idx]
    _ztna_cycle_index[client_id] = idx + 1

    try:
        result = vpn_set_active_domain(client_id, domain)
    except Exception as exc:
        logger.debug('vpn_set_active_domain failed in palette', exc_info=True)
        return False, f'[{label}] Erreur: {exc}'
    success = bool((result or {}).get('success'))
    message = str((result or {}).get('message') or '')
    return success, f'[{label}] {message}'


def _dispatch_ztna_toggle(main_window) -> None:
    """Runs ``_toggle_ztna_tunnel`` on the app's thread pool and surfaces
    the outcome via the status bar, matching the existing FuncWorker
    dispatch convention used throughout ``ui/views/*`` and
    ``main_window.py``."""
    from ui.workers import FuncWorker  # local import: keeps this module importable/testable without a QApplication
    from ui.services.daemon_status import degraded_message, privileged_actions_allowed

    if not privileged_actions_allowed():
        main_window.status.showMessage(degraded_message(), 8000)
        return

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
