"""Threat hunter: baseline listening ports / process counts and flag anomalies."""
from __future__ import annotations

import json
import os
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from core.logging_config import get_logger
from core.paths import get_config_path

logger = get_logger(__name__)

_BASELINE_FILE = get_config_path('hunt_ports_baseline.json')
_PROCESS_SPIKE_RATIO = 2.5
_PROCESS_SPIKE_MIN = 80

# Last completed hunt_once() summary (in-process; lost on restart).
_last_hunt: Optional[Dict[str, Any]] = None


def _load_baseline() -> Optional[Dict[str, Any]]:
    try:
        if os.path.exists(_BASELINE_FILE):
            with open(_BASELINE_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
            if isinstance(data, dict):
                return data
    except Exception:
        logger.debug('Could not load hunt baseline', exc_info=True)
    return None


def _save_baseline(data: Dict[str, Any]) -> None:
    try:
        with open(_BASELINE_FILE, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    except OSError:
        logger.debug('Could not save hunt baseline', exc_info=True)


def get_baseline_info() -> Optional[Dict[str, Any]]:
    """Return the persisted baseline dict, or ``None`` if not yet created."""
    return _load_baseline()


def get_last_hunt() -> Optional[Dict[str, Any]]:
    """Return the most recent ``hunt_once`` summary for this process, if any."""
    return _last_hunt


def reset_baseline(*, recreate: bool = True) -> Dict[str, Any]:
    """Delete the stored baseline.

    When ``recreate`` is True (default), immediately runs :func:`hunt_once`
    so a fresh baseline is written from the current port/process snapshot.
    """
    try:
        if os.path.exists(_BASELINE_FILE):
            os.remove(_BASELINE_FILE)
    except OSError:
        logger.debug('Could not remove hunt baseline', exc_info=True)
    try:
        from modules.security.audit_logger import log_audit
        log_audit(
            'hunter.baseline_reset',
            details={'recreate': recreate},
            actor='hunter',
            success=True,
            message='Baseline chasse réinitialisée',
        )
    except Exception:
        pass
    if recreate:
        return hunt_once()
    return {
        'ts': time.time(),
        'baseline_created': False,
        'baseline_reset': True,
        'new_ports': [],
        'process_count': 0,
        'process_spike': False,
        'incidents': 0,
    }


def _port_key(protocol: str, port: Optional[int], address: str = '') -> str:
    return f'{protocol.upper()}:{port}:{address}'


def _enumerate_ports() -> List[Tuple[str, Optional[int], str, Optional[str]]]:
    """Return list of (protocol, port, address, process_name)."""
    try:
        from modules.security.ports import list_listening_ports
        ports = list_listening_ports()
    except Exception:
        logger.debug('list_listening_ports failed', exc_info=True)
        return []
    out: List[Tuple[str, Optional[int], str, Optional[str]]] = []
    for p in ports or []:
        out.append((
            getattr(p, 'protocol', 'TCP') or 'TCP',
            getattr(p, 'local_port', None),
            getattr(p, 'local_address', '') or '',
            getattr(p, 'process_name', None),
        ))
    return out


def _process_count() -> int:
    try:
        import psutil
        return len(psutil.pids())
    except Exception:
        return 0


def _log_incident(title: str, message: str, level: str = 'warning') -> None:
    try:
        from core.database import get_database
        get_database().log_incident(
            category='hunter',
            level=level,
            title=title,
            message=message,
        )
    except Exception:
        logger.debug('hunter incident log failed', exc_info=True)


def _insert_security_sample(score: int, grade: str, factors: List[str]) -> None:
    try:
        from core.timeseries import get_timeseries
        ts = get_timeseries()
        if not getattr(ts, 'available', False):
            return
        ts.insert_security({
            'ts': time.time(),
            'score': score,
            'grade': grade,
            'factors': factors,
        })
    except Exception:
        logger.debug('hunter security sample insert failed', exc_info=True)


def hunt_once() -> Dict[str, Any]:
    """Compare current listening ports / process count to baseline.

    First run creates the baseline and returns ``baseline_created=True``.
    """
    global _last_hunt
    summary: Dict[str, Any] = {
        'ts': time.time(),
        'baseline_created': False,
        'new_ports': [],
        'process_count': 0,
        'process_spike': False,
        'incidents': 0,
    }

    current_ports = _enumerate_ports()
    proc_count = _process_count()
    summary['process_count'] = proc_count

    current_keys: Set[str] = set()
    port_details: Dict[str, Dict[str, Any]] = {}
    for protocol, port, address, proc_name in current_ports:
        key = _port_key(protocol, port, address)
        current_keys.add(key)
        port_details[key] = {
            'protocol': protocol,
            'port': port,
            'address': address,
            'process': proc_name,
        }

    baseline = _load_baseline()
    if baseline is None:
        data = {
            'created_at': time.time(),
            'ports': sorted(current_keys),
            'process_count': proc_count,
        }
        _save_baseline(data)
        summary['baseline_created'] = True
        summary['port_count'] = len(current_keys)
        try:
            from modules.security.audit_logger import log_audit
            log_audit(
                'hunter.baseline',
                details={'ports': len(current_keys), 'processes': proc_count},
                actor='hunter',
                success=True,
                message='Baseline chasse créée',
            )
        except Exception:
            pass
        _last_hunt = summary
        return summary

    baseline_ports = set(baseline.get('ports') or [])
    new_ports = sorted(current_keys - baseline_ports)
    summary['new_ports'] = new_ports
    summary['port_count'] = len(current_keys)

    for key in new_ports:
        detail = port_details.get(key, {})
        title = f"Nouveau port en écoute: {detail.get('protocol')}/{detail.get('port')}"
        message = (
            f"Adresse {detail.get('address') or '*'}, "
            f"processus {detail.get('process') or 'inconnu'}"
        )
        _log_incident(title, message, level='warning')
        summary['incidents'] += 1
        _insert_security_sample(
            score=40,
            grade='D',
            factors=[f'new_port:{key}', f"process:{detail.get('process')}"],
        )

    baseline_procs = int(baseline.get('process_count') or 0)
    if baseline_procs > 0 and proc_count >= max(
        int(baseline_procs * _PROCESS_SPIKE_RATIO),
        baseline_procs + _PROCESS_SPIKE_MIN,
    ):
        summary['process_spike'] = True
        title = 'Pic anormal de processus'
        message = (
            f'Nombre de processus {proc_count} vs baseline {baseline_procs} '
            f'(ratio >= {_PROCESS_SPIKE_RATIO} ou +{_PROCESS_SPIKE_MIN}).'
        )
        _log_incident(title, message, level='critical')
        summary['incidents'] += 1
        _insert_security_sample(
            score=25,
            grade='F',
            factors=[f'process_spike:{proc_count}', f'baseline:{baseline_procs}'],
        )

    try:
        from modules.security.audit_logger import log_audit
        log_audit(
            'hunter.tick',
            details={
                'new_ports': len(new_ports),
                'process_spike': summary['process_spike'],
                'process_count': proc_count,
            },
            actor='hunter',
            success=True,
            message=f"{len(new_ports)} nouveau(x) port(s)",
        )
    except Exception:
        pass

    _last_hunt = summary
    return summary
