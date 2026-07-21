"""Consolidated CSV report generator.

Aggregates a snapshot of the current system/network/security state into a
single human-readable CSV file, sectioned with blank-line separators:

    1. Latence reseau (moyenne / jitter / perte par cible)
    2. Top 10 processus (CPU / RAM)
    3. Etat de l'espace disque
    4. Ports en ecoute detectes par l'inspecteur

This module has no Qt dependency so it can be invoked from any view
(Dashboard button, File menu action, CLI, tests, ...) and stays cheap to
unit test. Callers are expected to run it off the UI thread (QRunnable /
QThreadPool) since it touches disk, network stats and process lists.
"""
import csv
from datetime import datetime
from typing import Optional

from modules.network.latency import get_default_monitor
from modules.performance.metrics import _collector
from modules.storage.disk_manager import list_disks
from modules.security.ports import list_listening_ports


def generate_system_report(path: str, top_n_processes: int = 10) -> None:
    """Write the consolidated report to `path`. Raises on I/O failure."""
    with open(path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)

        writer.writerow(['Rapport System Manager', datetime.now().strftime('%Y-%m-%d %H:%M:%S')])
        writer.writerow([])

        # --- Network latency -------------------------------------------------
        writer.writerow(['=== Latence reseau ==='])
        writer.writerow(['Cible', 'Moyenne (ms)', 'Jitter (ms)', 'Perte (%)'])
        stats = get_default_monitor().get_all_stats()
        for target, (avg, jitter, loss) in stats.items():
            writer.writerow([
                target,
                f'{avg:.2f}' if avg is not None else '--',
                f'{jitter:.2f}' if jitter is not None else '--',
                f'{loss:.1f}' if loss is not None else '--',
            ])
        writer.writerow([])

        # --- Top processes ----------------------------------------------------
        writer.writerow([f'=== Top {top_n_processes} processus (CPU/RAM) ==='])
        writer.writerow(['PID', 'Nom', 'CPU (%)', 'RAM (MB)'])
        for proc in _collector.get_top_processes(limit=top_n_processes):
            writer.writerow([
                proc.pid,
                proc.name,
                f'{proc.cpu_percent:.1f}',
                f'{proc.memory_rss / (1024 * 1024):.1f}',
            ])
        writer.writerow([])

        # --- Disk usage ---------------------------------------------------------
        writer.writerow(['=== Etat de l\'espace disque ==='])
        writer.writerow(['Disque', 'Point de montage', 'Systeme de fichiers', 'Total (GB)', 'Utilise (GB)', 'Libre (GB)'])
        for disk in list_disks():
            writer.writerow([
                disk.device_name,
                disk.mount_point,
                disk.filesystem,
                f'{disk.total_gb:.2f}',
                f'{disk.used_gb:.2f}',
                f'{disk.free_gb:.2f}',
            ])
        writer.writerow([])

        # --- Listening ports ------------------------------------------------
        writer.writerow(['=== Ports en ecoute ==='])
        writer.writerow(['Protocole', 'Adresse locale', 'Port', 'PID', 'Processus'])
        for port in list_listening_ports():
            writer.writerow([
                port.protocol,
                port.local_address,
                port.local_port if port.local_port is not None else '',
                port.pid if port.pid is not None else '',
                port.process_name or '',
            ])
