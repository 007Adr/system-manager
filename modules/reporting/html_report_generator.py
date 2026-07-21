"""Self-contained local HTML report generator.

Mirrors `modules/reporting/report_generator.py` (same data sources for
latency / top processes / disks / listening ports) but renders a single
autonomous `.html` file instead of a CSV: inline `<style>` only, no
external CSS/JS/CDN/network references at generation time, styled with
the app's "Deep Space" palette.

Adds three sections beyond the CSV report:
    - Security posture (score/grade/factors)
    - Tunnels / VPN / ZTNA summary
    - Recent incidents from the local SQLite telemetry store

This module has no Qt dependency so it can be invoked from any view
(Dashboard button, File menu action, CLI, tests, ...) and stays cheap to
unit test. Callers are expected to run it off the UI thread (QRunnable /
QThreadPool) since it touches disk, network stats, process lists and a
SQLite database.

Each section's data-gathering is wrapped in its own try/except so a
single failing data source degrades gracefully (e.g. "Données
indisponibles") instead of aborting the whole report. Only the final
file-write can raise (I/O failure), mirroring
`generate_system_report`'s contract.
"""
import html as _html
from datetime import datetime
from typing import List, Optional, Tuple

# --- Deep Space palette (kept in sync with ui/styles/dark.qss) -------------
_BG = '#0F172A'
_CARD_BG = '#1E293B'
_BORDER = '#293548'
_TEXT = '#E2E8F0'
_MUTED = '#94A3B8'
_CYAN = '#22D3EE'
_GREEN = '#34D399'
_AMBER = '#FBBF24'
_RED = '#F87171'

# Light-on-dark tints for incident rows (kept subtle against _CARD_BG,
# unlike the pale/light backgrounds used in the CSV/table incidents view).
_LEVEL_ROW_COLORS = {
    'critical': 'rgba(248, 113, 113, 0.16)',
    'warning': 'rgba(251, 191, 36, 0.14)',
    'info': 'rgba(34, 211, 238, 0.10)',
}
_LEVEL_TEXT_COLORS = {
    'critical': _RED,
    'warning': _AMBER,
    'info': _CYAN,
}


def _esc(value) -> str:
    """HTML-escape any value, tolerating None."""
    if value is None:
        return ''
    return _html.escape(str(value))


def _score_color(score: int) -> str:
    if score >= 80:
        return _GREEN
    if score >= 50:
        return _AMBER
    return _RED


def _card_open(title: str) -> str:
    return (
        f'<div class="card">'
        f'<h2>{_esc(title)}</h2>'
    )


_CARD_CLOSE = '</div>'


def _table(headers: List[str], rows: List[List[str]], empty_message: str) -> str:
    if not rows:
        return f'<p class="empty">{_esc(empty_message)}</p>'
    head = ''.join(f'<th>{_esc(h)}</th>' for h in headers)
    body_rows = []
    for row in rows:
        cells = ''.join(f'<td>{cell}</td>' for cell in row)
        body_rows.append(f'<tr>{cells}</tr>')
    return (
        f'<table><thead><tr>{head}</tr></thead>'
        f'<tbody>{"".join(body_rows)}</tbody></table>'
    )


# --- section builders --------------------------------------------------------

def _build_security_section() -> str:
    try:
        from modules.security.shares import list_local_shares
        from modules.security.ports import list_listening_ports
        from modules.security.firewall import list_firewall_status_and_rules
        from modules.security.threat_detector import compute_security_posture

        shares = list_local_shares()
        ports = list_listening_ports()
        profiles, _rules = list_firewall_status_and_rules()
        posture = compute_security_posture(shares=shares, ports=ports, firewall_profiles=profiles)

        color = _score_color(posture.score)
        factors_html = ''.join(f'<li>{_esc(f)}</li>' for f in posture.factors) or '<li>Aucun facteur notable.</li>'
        body = (
            f'<div class="score-row">'
            f'<span class="score-value" style="color:{color};">{posture.score}/100</span>'
            f'<span class="score-grade">Note {_esc(posture.grade)}</span>'
            f'</div>'
            f'<ul class="factors">{factors_html}</ul>'
        )
    except Exception as exc:
        body = f'<p class="empty">Données indisponibles ({_esc(exc)}).</p>'
    return _card_open('Posture de sécurité') + body + _CARD_CLOSE


def _format_handshake_age(secs: Optional[float]) -> str:
    if secs is None:
        return '--'
    secs = max(0.0, secs)
    if secs < 60:
        return f'{secs:.0f} s'
    minutes = secs / 60
    if minutes < 60:
        return f'{minutes:.1f} min'
    hours = minutes / 60
    return f'{hours:.1f} h'


def _build_tunnels_section() -> str:
    try:
        from modules.network.interfaces import list_interfaces

        interfaces = list_interfaces(include_bandwidth=False)
        vpn_ifaces = [i for i in interfaces if getattr(i, 'is_vpn', False)]
        rows = []
        for iface in vpn_ifaces:
            routed = ', '.join(iface.vpn_routed_ips) if iface.vpn_routed_ips else '--'
            rows.append([
                _esc(iface.name),
                _esc(iface.vpn_endpoint) if iface.vpn_endpoint else '--',
                _esc(_format_handshake_age(iface.vpn_last_handshake_secs)),
                _esc(routed),
            ])
        body = _table(
            ['Interface', 'Endpoint', 'Dernier handshake', 'IPs routées'],
            rows,
            'Aucun tunnel actif détecté.',
        )
    except Exception as exc:
        body = f'<p class="empty">Données indisponibles ({_esc(exc)}).</p>'
    return _card_open('Tunnels / VPN / ZTNA') + body + _CARD_CLOSE


def _build_incidents_section() -> str:
    try:
        from core.database import get_database

        incidents = get_database().get_incidents(limit=50)
        rows = []
        for rec in incidents:
            level = (rec.level or '').lower()
            row_color = _LEVEL_ROW_COLORS.get(level, 'transparent')
            text_color = _LEVEL_TEXT_COLORS.get(level, _TEXT)
            ts = datetime.fromtimestamp(rec.timestamp).strftime('%Y-%m-%d %H:%M:%S')
            rows.append([
                f'<span style="background:{row_color};color:{text_color};padding:2px 6px;border-radius:4px;">{_esc(ts)}</span>',
                _esc(rec.category),
                f'<span style="color:{text_color};font-weight:600;">{_esc(rec.level)}</span>',
                _esc(rec.title),
                _esc(rec.message),
            ])
        body = _table(
            ['Horodatage', 'Catégorie', 'Niveau', 'Titre', 'Message'],
            rows,
            'Aucun incident enregistré.',
        )
    except Exception as exc:
        body = f'<p class="empty">Données indisponibles ({_esc(exc)}).</p>'
    return _card_open('Incidents récents') + body + _CARD_CLOSE


def _build_latency_section() -> str:
    try:
        from modules.network.latency import get_default_monitor

        stats = get_default_monitor().get_all_stats()
        rows = []
        for target, (avg, jitter, loss) in stats.items():
            rows.append([
                _esc(target),
                _esc(f'{avg:.2f}') if avg is not None else '--',
                _esc(f'{jitter:.2f}') if jitter is not None else '--',
                _esc(f'{loss:.1f}') if loss is not None else '--',
            ])
        body = _table(
            ['Cible', 'Moyenne (ms)', 'Jitter (ms)', 'Perte (%)'],
            rows,
            'Aucune donnée de latence disponible.',
        )
    except Exception as exc:
        body = f'<p class="empty">Données indisponibles ({_esc(exc)}).</p>'
    return _card_open('Latence réseau') + body + _CARD_CLOSE


def _build_processes_section(top_n_processes: int) -> str:
    try:
        from modules.performance.metrics import _collector

        rows = []
        for proc in _collector.get_top_processes(limit=top_n_processes):
            rows.append([
                _esc(proc.pid),
                _esc(proc.name),
                _esc(f'{proc.cpu_percent:.1f}'),
                _esc(f'{proc.memory_rss / (1024 * 1024):.1f}'),
            ])
        body = _table(
            ['PID', 'Nom', 'CPU (%)', 'RAM (MB)'],
            rows,
            'Aucun processus disponible.',
        )
    except Exception as exc:
        body = f'<p class="empty">Données indisponibles ({_esc(exc)}).</p>'
    return _card_open(f'Top {top_n_processes} processus (CPU/RAM)') + body + _CARD_CLOSE


def _build_disks_section() -> str:
    try:
        from modules.storage.disk_manager import list_disks

        rows = []
        for disk in list_disks():
            rows.append([
                _esc(disk.device_name),
                _esc(disk.mount_point),
                _esc(disk.filesystem),
                _esc(f'{disk.total_gb:.2f}'),
                _esc(f'{disk.used_gb:.2f}'),
                _esc(f'{disk.free_gb:.2f}'),
            ])
        body = _table(
            ['Disque', 'Point de montage', 'Système de fichiers', 'Total (GB)', 'Utilisé (GB)', 'Libre (GB)'],
            rows,
            'Aucun disque détecté.',
        )
    except Exception as exc:
        body = f'<p class="empty">Données indisponibles ({_esc(exc)}).</p>'
    return _card_open("État de l'espace disque") + body + _CARD_CLOSE


def _build_ports_section() -> str:
    try:
        from modules.security.ports import list_listening_ports

        rows = []
        for port in list_listening_ports():
            rows.append([
                _esc(port.protocol),
                _esc(port.local_address),
                _esc(port.local_port) if port.local_port is not None else '',
                _esc(port.pid) if port.pid is not None else '',
                _esc(port.process_name) if port.process_name else '',
            ])
        body = _table(
            ['Protocole', 'Adresse locale', 'Port', 'PID', 'Processus'],
            rows,
            'Aucun port en écoute détecté.',
        )
    except Exception as exc:
        body = f'<p class="empty">Données indisponibles ({_esc(exc)}).</p>'
    return _card_open('Ports en écoute') + body + _CARD_CLOSE


_STYLE = f"""
    * {{ box-sizing: border-box; }}
    body {{
        margin: 0;
        padding: 24px;
        background: {_BG};
        color: {_TEXT};
        font-family: 'Segoe UI', Arial, sans-serif;
        font-size: 14px;
    }}
    .report-header {{
        margin-bottom: 20px;
    }}
    .report-header h1 {{
        margin: 0 0 4px 0;
        font-size: 22px;
        color: {_TEXT};
    }}
    .report-header .timestamp {{
        color: {_MUTED};
        font-size: 12px;
    }}
    .card {{
        background: {_CARD_BG};
        border: 1px solid {_BORDER};
        border-radius: 8px;
        padding: 16px 18px;
        margin-bottom: 16px;
    }}
    .card h2 {{
        margin: 0 0 12px 0;
        font-size: 13px;
        text-transform: uppercase;
        letter-spacing: 0.03em;
        color: {_MUTED};
        font-weight: 600;
    }}
    table {{
        width: 100%;
        border-collapse: collapse;
        font-size: 13px;
    }}
    th, td {{
        text-align: left;
        padding: 6px 10px;
        border-bottom: 1px solid {_BORDER};
    }}
    th {{
        color: {_MUTED};
        font-weight: 600;
        text-transform: uppercase;
        font-size: 11px;
    }}
    tr:last-child td {{
        border-bottom: none;
    }}
    p.empty {{
        color: {_MUTED};
        font-style: italic;
        margin: 0;
    }}
    .score-row {{
        display: flex;
        align-items: baseline;
        gap: 12px;
        margin-bottom: 10px;
    }}
    .score-value {{
        font-size: 28px;
        font-weight: 700;
    }}
    .score-grade {{
        color: {_MUTED};
        font-size: 14px;
    }}
    ul.factors {{
        margin: 0;
        padding-left: 18px;
    }}
    ul.factors li {{
        margin-bottom: 4px;
    }}
    .footer {{
        color: {_MUTED};
        font-size: 11px;
        text-align: center;
        margin-top: 24px;
    }}
"""


def generate_html_report(path: str, top_n_processes: int = 10) -> None:
    """Write a single self-contained HTML report to `path`.

    All data-gathering is best-effort and isolated per section: a failing
    source degrades only that section instead of aborting the report.
    Raises on I/O failure (final file write only).
    """
    generated_at = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    sections = [
        _build_security_section(),
        _build_tunnels_section(),
        _build_incidents_section(),
        _build_latency_section(),
        _build_processes_section(top_n_processes),
        _build_disks_section(),
        _build_ports_section(),
    ]

    document = (
        '<!DOCTYPE html>\n'
        '<html lang="fr">\n'
        '<head>\n'
        '<meta charset="utf-8">\n'
        '<title>Rapport System Manager</title>\n'
        f'<style>{_STYLE}</style>\n'
        '</head>\n'
        '<body>\n'
        '<div class="report-header">\n'
        '<h1>Rapport System Manager</h1>\n'
        f'<div class="timestamp">Généré le {_esc(generated_at)}</div>\n'
        '</div>\n'
        + '\n'.join(sections) +
        '\n<div class="footer">Rapport généré localement, sans dépendance réseau ni serveur.</div>\n'
        '</body>\n'
        '</html>\n'
    )

    with open(path, 'w', encoding='utf-8') as f:
        f.write(document)
