"""Shared context-menu action builders for IP/path-based tables across the
app, so every view (inspector, security, routing, network, ...) wires
Traceroute/Ping/Copy/Block-IP consistently instead of re-implementing the
same `QMenu` plumbing in each file.

Each `add_*_action` builds one `QAction`, adds it to an already-constructed
`QMenu`, and wires its own `triggered` handler (dispatching background work
via `FuncWorker` on the caller's `QThreadPool`). The caller is only
responsible for building the menu and calling `menu.exec_(...)` afterwards,
exactly like the existing per-view context-menu handlers.
"""
from __future__ import annotations

from typing import Callable, List, Optional

from PySide6.QtCore import QThreadPool
from PySide6.QtGui import QAction
from PySide6.QtWidgets import QApplication, QMenu, QMessageBox, QWidget

from client.privileged import firewall_block_ip
from core.logging_config import get_logger
from modules.network.inspector import quick_ping
from modules.network.traceroute import TracerouteHop, traceroute
from ui.services.daemon_status import degraded_message, privileged_actions_allowed
from ui.workers import FuncWorker

logger = get_logger(__name__)


def _run_traceroute_to_completion(target: str) -> List[TracerouteHop]:
    """Drain the streaming `traceroute()` generator into a plain list so
    the whole route can travel back through `FuncWorker`'s single
    `finished(object)` signal (a generator can't be handed across
    threads/signals the way a list can)."""
    return list(traceroute(target))


def _format_traceroute_result(ip: str, hops: List[TracerouteHop]) -> str:
    if not hops:
        return f'Aucun saut reçu pour {ip} (délai dépassé ou hôte injoignable).'
    lines = [f"Traceroute vers {ip} — {len(hops)} saut(s):", '']
    for hop in hops:
        target = hop.ip or '*'
        hostname = f' ({hop.hostname})' if hop.hostname else ''
        rtt = f'{hop.rtt_ms:.1f} ms' if hop.rtt_ms is not None else '--'
        lines.append(f'{hop.hop:>3}. {target}{hostname}  {rtt}')
    return '\n'.join(lines)


def add_traceroute_action(
    menu: QMenu,
    ip: str,
    pool: QThreadPool,
    parent: Optional[QWidget] = None,
    on_result: Optional[Callable[[List[TracerouteHop]], None]] = None,
    label: str = 'Traceroute',
) -> QAction:
    """Add a "Traceroute" action that runs the existing hop-by-hop
    `traceroute()` generator to completion on a worker thread. By default
    shows the collected hop list in a `QMessageBox`; pass `on_result` to
    render it differently (e.g. a status bar message)."""
    action = menu.addAction(label)

    def _trigger() -> None:
        worker = FuncWorker(_run_traceroute_to_completion, ip)

        def _on_finished(result) -> None:
            if isinstance(result, Exception):
                logger.warning('Traceroute towards %s failed: %s', ip, result)
                QMessageBox.warning(parent, 'Traceroute', f'Erreur lors du traceroute vers {ip}: {result}')
                return
            if on_result is not None:
                on_result(result)
                return
            QMessageBox.information(parent, 'Traceroute', _format_traceroute_result(ip, result))

        worker.signals.finished.connect(_on_finished)
        pool.start(worker)

    action.triggered.connect(_trigger)
    return action


def add_ping_action(
    menu: QMenu,
    ip: str,
    pool: QThreadPool,
    parent: Optional[QWidget] = None,
    on_result: Optional[Callable[[bool, Optional[float]], None]] = None,
    label: str = 'Ping',
) -> QAction:
    """Add a "Ping" action reusing `modules.network.inspector.quick_ping`."""
    action = menu.addAction(label)

    def _trigger() -> None:
        worker = FuncWorker(quick_ping, ip)

        def _on_finished(result) -> None:
            if isinstance(result, Exception):
                logger.warning('Ping towards %s failed: %s', ip, result)
                QMessageBox.warning(parent, 'Ping', f'Erreur lors du ping vers {ip}: {result}')
                return
            success, latency = result
            if on_result is not None:
                on_result(success, latency)
                return
            if success:
                msg = f'Ping vers {ip} réussi'
                if latency:
                    msg += f'\nLatence: {latency:.1f}ms'
            else:
                msg = f'Ping vers {ip} échoué (hôte injoignable ou timeout)'
            QMessageBox.information(parent, 'Résultat du Ping', msg)

        worker.signals.finished.connect(_on_finished)
        pool.start(worker)

    action.triggered.connect(_trigger)
    return action


def add_copy_action(
    menu: QMenu,
    value: str,
    label: str = 'Copier',
    parent: Optional[QWidget] = None,
    show_confirmation: bool = False,
) -> QAction:
    """Add a generic clipboard-copy action (IP, path, or any other text)."""
    action = menu.addAction(label)

    def _trigger() -> None:
        QApplication.clipboard().setText(value)
        if show_confirmation:
            QMessageBox.information(parent, 'Copié', f'"{value}" copié au presse-papiers')

    action.triggered.connect(_trigger)
    return action


def add_block_ip_action(
    menu: QMenu,
    ip: str,
    pool: QThreadPool,
    parent: Optional[QWidget] = None,
    on_result: Optional[Callable[[object], None]] = None,
    label: str = "Bloquer l'IP",
) -> QAction:
    """Add a "Bloquer l'IP" action. Destructive (and not trivially
    reversible from the UI), so it always confirms via
    `QMessageBox.question` before dispatching `firewall.block_ip(ip)` on a
    worker thread."""
    action = menu.addAction(label)

    def _trigger() -> None:
        if not privileged_actions_allowed():
            QMessageBox.warning(parent, "Bloquer l'IP", degraded_message())
            return
        reply = QMessageBox.question(
            parent,
            'Confirmation',
            f"Bloquer l'IP {ip} dans le pare-feu ?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return

        # Phase 1 POC: route via DaemonClient when SM_USE_DAEMON / daemon up
        worker = FuncWorker(firewall_block_ip, ip)

        def _on_finished(result) -> None:
            if on_result is not None:
                on_result(result)
                return
            if isinstance(result, Exception):
                logger.warning('block_ip(%s) raised: %s', ip, result)
                QMessageBox.warning(parent, "Bloquer l'IP", f'Erreur: {result}')
                return
            success = getattr(result, 'success', None)
            message = getattr(result, 'message', None)
            if success:
                QMessageBox.information(parent, "Bloquer l'IP", message or f'IP {ip} bloquée avec succès.')
            else:
                QMessageBox.warning(parent, "Bloquer l'IP", message or f"Échec du blocage de l'IP {ip}.")

        worker.signals.finished.connect(_on_finished)
        pool.start(worker)

    action.triggered.connect(_trigger)
    return action
