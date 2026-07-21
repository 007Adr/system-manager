"""Self-contained PDF audit report generator (reportlab, Qt-free).

Mirrors `modules/reporting/html_report_generator.py`: same underlying data
sources (security posture, VPN/tunnel status, recent SQLite incidents,
latency stats, top processes, disk state, listening ports), but renders a
real multi-page PDF via `reportlab.platypus` instead of an HTML file. No
headless browser / wkhtmltopdf / external system dependency is used, only
the `reportlab` pip package.

Intended audience: this report is meant to be handed to a non-technical
reader (e.g. an academic supervisor) as written justification of the IT
administration operations performed on the monitored machine, so the
cover page and section framing favor a professional, dated, report-style
tone over raw technical dumps.

Each section's data-gathering is wrapped in its own try/except so a
single failing data source degrades gracefully (renders "Données
indisponibles" for that section) instead of aborting the whole report,
mirroring the exact resilience pattern used by `html_report_generator.py`.
Only the final document build can raise (I/O / rendering failure).

This module has no Qt dependency so it can be invoked from any view
(Dashboard button, File menu action, CLI, tests, ...) and stays cheap to
unit test. Callers are expected to run it off the UI thread (QRunnable /
QThreadPool) since it touches disk, network stats, process lists and a
SQLite database.
"""
from datetime import datetime
from typing import List, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak,
)

# --- palette (kept close to the HTML report's "Deep Space" accents, but
# adapted to print on a white page rather than a dark background) ----------
_HEADING = colors.HexColor('#0F172A')
_MUTED = colors.HexColor('#64748B')
_BORDER = colors.HexColor('#CBD5E1')
_HEADER_BG = colors.HexColor('#1E293B')
_HEADER_TEXT = colors.white
_ROW_ALT_BG = colors.HexColor('#F1F5F9')
_GREEN = colors.HexColor('#059669')
_AMBER = colors.HexColor('#B45309')
_RED = colors.HexColor('#DC2626')
_CYAN = colors.HexColor('#0891B2')

_LEVEL_COLORS = {
    'critical': _RED,
    'warning': _AMBER,
    'info': _CYAN,
}

_styles = getSampleStyleSheet()
_STYLE_TITLE = ParagraphStyle(
    'AuditTitle', parent=_styles['Title'], textColor=_HEADING, fontSize=24, spaceAfter=6,
)
_STYLE_SUBTITLE = ParagraphStyle(
    'AuditSubtitle', parent=_styles['Normal'], textColor=_MUTED, fontSize=11, spaceAfter=2,
)
_STYLE_SECTION = ParagraphStyle(
    'SectionHeading', parent=_styles['Heading2'], textColor=_HEADING, fontSize=14,
    spaceBefore=14, spaceAfter=8, borderPadding=0,
)
_STYLE_BODY = ParagraphStyle(
    'AuditBody', parent=_styles['Normal'], fontSize=10, leading=14,
)
_STYLE_EMPTY = ParagraphStyle(
    'AuditEmpty', parent=_styles['Normal'], fontSize=10, textColor=_MUTED, fontName='Helvetica-Oblique',
)
_STYLE_SCORE = ParagraphStyle(
    'AuditScore', parent=_styles['Normal'], fontSize=20, fontName='Helvetica-Bold',
)
_STYLE_FACTOR = ParagraphStyle(
    'AuditFactor', parent=_styles['Normal'], fontSize=10, leading=14, leftIndent=12, bulletIndent=0,
)
_STYLE_FOOTER = ParagraphStyle(
    'AuditFooter', parent=_styles['Normal'], fontSize=8, textColor=_MUTED, alignment=1,
)


def _p(text, style=_STYLE_BODY) -> Paragraph:
    return Paragraph(text, style)


def _score_color(score: int):
    if score >= 80:
        return _GREEN
    if score >= 50:
        return _AMBER
    return _RED


def _table(headers: List[str], rows: List[List[str]], empty_message: str, col_widths=None):
    """Build a styled reportlab Table, or an italic "empty" paragraph if
    there are no rows (mirrors `html_report_generator._table`)."""
    if not rows:
        return _p(empty_message, _STYLE_EMPTY)

    header_row = [Paragraph(f'<b>{h}</b>', ParagraphStyle(
        'TblHeader', parent=_STYLE_BODY, textColor=_HEADER_TEXT, fontSize=9,
    )) for h in headers]
    body = [header_row]
    for row in rows:
        body.append([
            cell if isinstance(cell, Paragraph) else Paragraph(str(cell), _STYLE_BODY)
            for cell in row
        ])

    table = Table(body, colWidths=col_widths, repeatRows=1)
    style_cmds = [
        ('BACKGROUND', (0, 0), (-1, 0), _HEADER_BG),
        ('LINEBELOW', (0, 0), (-1, 0), 0.75, _HEADER_BG),
        ('GRID', (0, 0), (-1, -1), 0.4, _BORDER),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('LEFTPADDING', (0, 0), (-1, -1), 6),
        ('RIGHTPADDING', (0, 0), (-1, -1), 6),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
    ]
    for i in range(1, len(body)):
        if i % 2 == 0:
            style_cmds.append(('BACKGROUND', (0, i), (-1, i), _ROW_ALT_BG))
    table.setStyle(TableStyle(style_cmds))
    return table


# --- section builders --------------------------------------------------------
# Each returns a list of flowables (heading + body), isolated in its own
# try/except so one failing data source only degrades that section.

def _build_security_section(story: List, top_n_processes: int) -> None:
    story.append(Paragraph('Posture de sécurité', _STYLE_SECTION))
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
        score_style = ParagraphStyle('ScoreColored', parent=_STYLE_SCORE, textColor=color)
        story.append(_p(f'{posture.score}/100 &nbsp;&nbsp; <font color="#64748B">Note {posture.grade}</font>', score_style))
        story.append(Spacer(1, 4))
        for factor in (posture.factors or ['Aucun facteur notable.']):
            story.append(_p(f'&bull; {factor}', _STYLE_FACTOR))
    except Exception as exc:
        story.append(_p(f'Données indisponibles ({exc}).', _STYLE_EMPTY))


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


def _build_tunnels_section(story: List) -> None:
    story.append(Paragraph('Tunnels / VPN / ZTNA', _STYLE_SECTION))
    try:
        from modules.network.interfaces import list_interfaces

        interfaces = list_interfaces(include_bandwidth=False)
        vpn_ifaces = [i for i in interfaces if getattr(i, 'is_vpn', False)]
        rows = []
        for iface in vpn_ifaces:
            routed = ', '.join(iface.vpn_routed_ips) if iface.vpn_routed_ips else '--'
            rows.append([
                iface.name,
                iface.vpn_endpoint if iface.vpn_endpoint else '--',
                _format_handshake_age(iface.vpn_last_handshake_secs),
                routed,
            ])
        story.append(_table(
            ['Interface', 'Endpoint', 'Dernier handshake', 'IPs routées'],
            rows,
            'Aucun tunnel actif détecté.',
        ))
    except Exception as exc:
        story.append(_p(f'Données indisponibles ({exc}).', _STYLE_EMPTY))


def _build_incidents_section(story: List, limit: int = 25) -> None:
    story.append(Paragraph('Incidents récents', _STYLE_SECTION))
    try:
        from core.database import get_database

        incidents = get_database().get_incidents(limit=limit)
        rows = []
        for rec in incidents:
            level = (rec.level or '').lower()
            level_color = _LEVEL_COLORS.get(level, _HEADING)
            ts = datetime.fromtimestamp(rec.timestamp).strftime('%Y-%m-%d %H:%M:%S')
            level_style = ParagraphStyle('IncidentLevel', parent=_STYLE_BODY, textColor=level_color, fontName='Helvetica-Bold')
            rows.append([
                Paragraph(ts, _STYLE_BODY),
                Paragraph(str(rec.category), _STYLE_BODY),
                Paragraph(str(rec.level), level_style),
                Paragraph(str(rec.title), _STYLE_BODY),
                Paragraph(str(rec.message), _STYLE_BODY),
            ])
        story.append(_table(
            ['Horodatage', 'Catégorie', 'Niveau', 'Titre', 'Message'],
            rows,
            'Aucun incident enregistré.',
            col_widths=[75, 55, 45, 90, 165],
        ))
    except Exception as exc:
        story.append(_p(f'Données indisponibles ({exc}).', _STYLE_EMPTY))


def _build_latency_section(story: List) -> None:
    story.append(Paragraph('Latence réseau', _STYLE_SECTION))
    try:
        from modules.network.latency import get_default_monitor

        stats = get_default_monitor().get_all_stats()
        rows = []
        for target, (avg, jitter, loss) in stats.items():
            rows.append([
                target,
                f'{avg:.2f}' if avg is not None else '--',
                f'{jitter:.2f}' if jitter is not None else '--',
                f'{loss:.1f}' if loss is not None else '--',
            ])
        story.append(_table(
            ['Cible', 'Moyenne (ms)', 'Jitter (ms)', 'Perte (%)'],
            rows,
            'Aucune donnée de latence disponible.',
        ))
    except Exception as exc:
        story.append(_p(f'Données indisponibles ({exc}).', _STYLE_EMPTY))


def _build_processes_section(story: List, top_n_processes: int) -> None:
    story.append(Paragraph(f'Top {top_n_processes} processus (CPU/RAM)', _STYLE_SECTION))
    try:
        from modules.performance.metrics import _collector

        rows = []
        for proc in _collector.get_top_processes(limit=top_n_processes):
            rows.append([
                str(proc.pid),
                proc.name,
                f'{proc.cpu_percent:.1f}',
                f'{proc.memory_rss / (1024 * 1024):.1f}',
            ])
        story.append(_table(
            ['PID', 'Nom', 'CPU (%)', 'RAM (MB)'],
            rows,
            'Aucun processus disponible.',
        ))
    except Exception as exc:
        story.append(_p(f'Données indisponibles ({exc}).', _STYLE_EMPTY))


def _build_disks_section(story: List) -> None:
    story.append(Paragraph("État de l'espace disque", _STYLE_SECTION))
    try:
        from modules.storage.disk_manager import list_disks

        rows = []
        for disk in list_disks():
            rows.append([
                disk.device_name,
                disk.mount_point,
                disk.filesystem,
                f'{disk.total_gb:.2f}',
                f'{disk.used_gb:.2f}',
                f'{disk.free_gb:.2f}',
            ])
        story.append(_table(
            ['Disque', 'Point de montage', 'FS', 'Total (GB)', 'Utilisé (GB)', 'Libre (GB)'],
            rows,
            'Aucun disque détecté.',
        ))
    except Exception as exc:
        story.append(_p(f'Données indisponibles ({exc}).', _STYLE_EMPTY))


def _build_ports_section(story: List) -> None:
    story.append(Paragraph('Ports en écoute', _STYLE_SECTION))
    try:
        from modules.security.ports import list_listening_ports

        rows = []
        for port in list_listening_ports():
            rows.append([
                port.protocol,
                port.local_address,
                str(port.local_port) if port.local_port is not None else '',
                str(port.pid) if port.pid is not None else '',
                port.process_name if port.process_name else '',
            ])
        story.append(_table(
            ['Protocole', 'Adresse locale', 'Port', 'PID', 'Processus'],
            rows,
            'Aucun port en écoute détecté.',
        ))
    except Exception as exc:
        story.append(_p(f'Données indisponibles ({exc}).', _STYLE_EMPTY))


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont('Helvetica', 8)
    canvas.setFillColor(_MUTED)
    canvas.drawCentredString(
        doc.pagesize[0] / 2, 12 * mm,
        f'Rapport généré localement, sans dépendance réseau ni serveur. — Page {doc.page}',
    )
    canvas.restoreState()


def generate_pdf_report(path: str, top_n_processes: int = 10, prepared_for: Optional[str] = None) -> None:
    """Write a consolidated PDF audit report to `path`.

    Same data sources as `generate_html_report` (security posture,
    tunnels/VPN/ZTNA, recent incidents, latency, top processes, disk
    state, listening ports). All data-gathering is best-effort and
    isolated per section: a failing source degrades only that section
    instead of aborting the report.

    `prepared_for`, when given, adds a "Préparé pour : <name>" line on the
    cover page (e.g. the academic supervisor this audit trail is meant to
    justify IT operations to). Raises on document-build / I/O failure.
    """
    generated_at = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    doc = SimpleDocTemplate(
        path,
        pagesize=A4,
        topMargin=20 * mm,
        bottomMargin=20 * mm,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        title='Rapport d\'Audit d\'Infrastructure',
    )

    story: List = []

    # --- cover -----------------------------------------------------------
    story.append(Spacer(1, 40 * mm))
    story.append(_p("Rapport d'Audit d'Infrastructure", _STYLE_TITLE))
    story.append(_p('System Manager — Journal des opérations d\'administration', _STYLE_SUBTITLE))
    story.append(Spacer(1, 8))
    story.append(_p(f'Généré le {generated_at}', _STYLE_SUBTITLE))
    if prepared_for:
        story.append(_p(f'Préparé pour : {prepared_for}', _STYLE_SUBTITLE))
    story.append(Spacer(1, 6))
    story.append(_p(
        'Ce document consolide, à des fins de justification des opérations '
        'informatiques réalisées, un état de la posture de sécurité, des '
        'connexions distantes, des incidents détectés et de la santé du '
        "système sur le poste audité.",
        _STYLE_BODY,
    ))
    story.append(PageBreak())

    # --- sections ----------------------------------------------------------
    _build_security_section(story, top_n_processes)
    _build_tunnels_section(story)
    _build_incidents_section(story)
    _build_latency_section(story)
    _build_processes_section(story, top_n_processes)
    _build_disks_section(story)
    _build_ports_section(story)

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
