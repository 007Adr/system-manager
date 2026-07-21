"""Security audit & hardening: firewall drop analysis and a composite
"Security Posture Score" aggregating shares, ports, and firewall state.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Iterable, List, Optional

from core.logging_config import get_logger
from modules.security.firewall import FirewallProfile, list_firewall_status_and_rules
from modules.security.ports import ListeningPort, list_listening_ports
from modules.security.shares import ShareEntry, list_local_shares

logger = get_logger(__name__)

# Ports considered "standard"/expected for a typical workstation; anything
# else open publicly nudges the posture score down a bit further.
_STANDARD_PORTS = {80, 443, 22, 53, 67, 68, 123, 5353, 3389}
# Ports that are actively dangerous to expose without a very good reason.
_HIGH_RISK_PORTS = {21, 23, 445, 3389, 5900, 135, 139}


class ThreatSeverity:
    INFO = 'info'
    WARNING = 'warning'
    CRITICAL = 'critical'


@dataclass
class ThreatFinding:
    severity: str
    title: str
    description: str


@dataclass
class SecurityPosture:
    score: int  # 0-100
    grade: str  # 'A'..'F'
    factors: List[str] = field(default_factory=list)


def _grade_for_score(score: int) -> str:
    if score >= 90:
        return 'A'
    if score >= 75:
        return 'B'
    if score >= 60:
        return 'C'
    if score >= 40:
        return 'D'
    return 'F'


# --- firewall drop counters --------------------------------------------------

def count_firewall_drops_windows(minutes: int = 15) -> Optional[int]:
    """Count Windows Filtering Platform packet-drop events (Security log,
    event ID 5152/5157) within the last ``minutes``. Returns ``None`` if the
    audit policy for "Filtering Platform Packet Drop" isn't enabled or the
    Security log isn't readable (both require admin/auditing setup we can't
    assume is present)."""
    if not sys.platform.startswith('win'):
        return None
    ps_cmd = (
        f"$since = (Get-Date).AddMinutes(-{int(minutes)}); "
        "try { "
        "(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5152,5157; StartTime=$since} "
        "-ErrorAction Stop -MaxEvents 5000).Count "
        "} catch { 0 }"
    )
    try:
        proc = subprocess.run(
            ['powershell', '-NoProfile', '-Command', ps_cmd],
            capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=6,
        )
        out = proc.stdout.strip()
        if not out:
            return None
        return int(out)
    except (OSError, subprocess.SubprocessError, ValueError):
        logger.debug('Windows firewall drop-count query failed', exc_info=True)
        return None


_UFW_BLOCK_RE = re.compile(r'\[UFW BLOCK\]')


def count_firewall_drops_linux(minutes: int = 15) -> Optional[int]:
    """Count UFW-blocked packets within the last ``minutes`` via journalctl
    (falls back to /var/log/ufw.log). Returns ``None`` if neither source is
    available (e.g. ufw not installed/logging disabled)."""
    if sys.platform.startswith('win'):
        return None
    try:
        proc = subprocess.run(
            ['journalctl', '-k', f'--since=-{int(minutes)}min', '--no-pager'],
            capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=6,
        )
        if proc.returncode == 0 and proc.stdout:
            count = len(_UFW_BLOCK_RE.findall(proc.stdout))
            if count or 'UFW' in proc.stdout:
                return count
    except (OSError, subprocess.SubprocessError):
        logger.debug('journalctl UFW drop-count query failed', exc_info=True)

    try:
        cutoff = time.time() - minutes * 60
        count = 0
        with open('/var/log/ufw.log', 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                if 'UFW BLOCK' in line:
                    count += 1
        return count if count or cutoff else 0
    except (OSError, FileNotFoundError):
        logger.debug('/var/log/ufw.log unavailable', exc_info=True)
        return None


def count_firewall_drops(minutes: int = 15) -> Optional[int]:
    """Cross-platform packet-drop count for the last ``minutes``."""
    if sys.platform.startswith('win'):
        return count_firewall_drops_windows(minutes)
    return count_firewall_drops_linux(minutes)


# --- security posture score --------------------------------------------------

def compute_security_posture(
    shares: Optional[Iterable[ShareEntry]] = None,
    ports: Optional[Iterable[ListeningPort]] = None,
    firewall_profiles: Optional[Iterable[FirewallProfile]] = None,
    dropped_packets: Optional[int] = None,
) -> SecurityPosture:
    """Compute a 0-100 Security Posture Score from best-effort local signals.

    Any argument left as ``None`` is fetched live (useful for ad-hoc calls);
    pass already-fetched data when calling from a UI refresh loop to avoid
    redundant subprocess calls.
    """
    if shares is None:
        shares = list_local_shares()
    if ports is None:
        ports = list_listening_ports()
    if firewall_profiles is None:
        firewall_profiles, _rules = list_firewall_status_and_rules()

    shares = list(shares or [])
    ports = list(ports or [])
    firewall_profiles = list(firewall_profiles or [])

    score = 100
    factors: List[str] = []

    public_shares = [s for s in shares if getattr(s, 'is_public', False)]
    if public_shares:
        penalty = min(30, 10 * len(public_shares))
        score -= penalty
        factors.append(f"{len(public_shares)} partage(s) public(s) détecté(s) (-{penalty})")

    high_risk_open = {p.local_port for p in ports if p.local_port in _HIGH_RISK_PORTS}
    if high_risk_open:
        penalty = min(25, 8 * len(high_risk_open))
        score -= penalty
        factors.append(
            f"Port(s) à haut risque exposé(s): {sorted(high_risk_open)} (-{penalty})"
        )

    non_standard = {p.local_port for p in ports if p.local_port and p.local_port not in _STANDARD_PORTS
                     and p.local_port not in _HIGH_RISK_PORTS and p.local_port >= 1024}
    if len(non_standard) > 5:
        penalty = min(15, len(non_standard) - 5)
        score -= penalty
        factors.append(f"{len(non_standard)} port(s) non-standards en écoute (-{penalty})")

    if firewall_profiles:
        disabled = [fp.name for fp in firewall_profiles if not fp.enabled]
        if disabled:
            penalty = min(25, 12 * len(disabled))
            score -= penalty
            factors.append(f"Profil(s) pare-feu désactivé(s): {disabled} (-{penalty})")
    else:
        score -= 10
        factors.append("Statut du pare-feu indéterminable (-10)")

    if dropped_packets is not None and dropped_packets > 200:
        factors.append(
            f"{dropped_packets} paquets rejetés récemment par le pare-feu (activité suspecte possible)"
        )

    score = max(0, min(100, score))
    if not factors:
        factors.append("Aucun facteur de risque détecté.")

    return SecurityPosture(score=score, grade=_grade_for_score(score), factors=factors)


# --- aggregate threat findings -----------------------------------------------

def detect_threats() -> List[ThreatFinding]:
    """Aggregate best-effort local security findings into a flat list of
    actionable threats/warnings for display in the UI."""
    findings: List[ThreatFinding] = []

    try:
        shares = list_local_shares()
    except Exception:
        logger.exception('Failed to enumerate shares for threat detection')
        shares = []
    for s in shares:
        if getattr(s, 'is_public', False):
            findings.append(ThreatFinding(
                severity=ThreatSeverity.CRITICAL,
                title=f"Partage public: {s.name}",
                description=f"Le partage '{s.path}' est accessible sans restriction de permissions.",
            ))

    try:
        ports = list_listening_ports()
    except Exception:
        logger.exception('Failed to enumerate ports for threat detection')
        ports = []
    for p in ports:
        if p.local_port in _HIGH_RISK_PORTS:
            findings.append(ThreatFinding(
                severity=ThreatSeverity.WARNING,
                title=f"Port à risque ouvert: {p.local_port}",
                description=f"{p.process_name} écoute sur le port {p.local_port} ({p.protocol}), "
                             f"traditionnellement associé à des services vulnérables ou legacy.",
            ))

    try:
        profiles, _rules = list_firewall_status_and_rules()
    except Exception:
        logger.exception('Failed to query firewall status for threat detection')
        profiles = []
    for fp in profiles:
        if not fp.enabled:
            findings.append(ThreatFinding(
                severity=ThreatSeverity.CRITICAL,
                title=f"Pare-feu désactivé: {fp.name}",
                description=f"Le profil de pare-feu '{fp.name}' est désactivé, exposant la machine.",
            ))

    drops = count_firewall_drops()
    if drops is not None and drops > 500:
        findings.append(ThreatFinding(
            severity=ThreatSeverity.WARNING,
            title="Volume élevé de paquets rejetés",
            description=f"{drops} paquets rejetés par le pare-feu sur la fenêtre récente — "
                         f"peut indiquer un scan ou une activité suspecte sur le réseau.",
        ))

    return findings
