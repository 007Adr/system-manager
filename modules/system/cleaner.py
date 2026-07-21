"""One-click local cleanup helpers (DNS cache, standby RAM, temp files).

Qt-free: intended to run inside ``FuncWorker``. Every public function returns
a small result dict and never raises into the worker thread. Non-dry-run
mutations go through :func:`core.destructive_guard.check_destructive_allowed`
and ``core.safe_subprocess.run``.
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.destructive_guard import DestructiveBlockedError, check_destructive_allowed
from core.logging_config import get_logger
from core.safe_subprocess import SubprocessError, run as safe_run

logger = get_logger(__name__)


def flush_dns_cache() -> Dict[str, Any]:
    """Flush the OS DNS resolver cache (``ipconfig /flushdns`` on Windows,
    ``resolvectl`` / ``nscd`` best-effort on Linux)."""
    try:
        check_destructive_allowed('flush_dns_cache')
    except DestructiveBlockedError as e:
        return {'success': False, 'message': str(e)}

    if sys.platform.startswith('win'):
        try:
            result = safe_run(['ipconfig', '/flushdns'], timeout=15.0)
        except SubprocessError as e:
            logger.warning('flush_dns_cache failed: %s', e)
            return {'success': False, 'message': str(e)}
        if result.returncode != 0:
            err = (result.stderr or result.stdout or '').strip()
            return {'success': False, 'message': err or f'ipconfig a échoué (code {result.returncode})'}
        return {'success': True, 'message': 'Cache DNS vidé (ipconfig /flushdns).'}

    # Linux best-effort
    for argv in (
        ['resolvectl', 'flush-caches'],
        ['systemd-resolve', '--flush-caches'],
        ['nscd', '-i', 'hosts'],
    ):
        try:
            result = safe_run(argv, timeout=10.0)
            if result.returncode == 0:
                return {'success': True, 'message': f"Cache DNS vidé ({' '.join(argv)})."}
        except SubprocessError:
            continue
    return {
        'success': False,
        'message': 'Impossible de vider le cache DNS (outil système introuvable).',
    }


def clear_standby_ram() -> Dict[str, Any]:
    """Attempt to reclaim standby/file-cache RAM.

    Honest about platform limits: Windows has no supported public CLI to
    empty the standby list without a third-party/admin tool (RAMMap /
    EmptyStandbyList). We report that clearly rather than pretending.
    On Linux we drop page caches via ``/proc/sys/vm/drop_caches`` when
    writable (typically requires root).
    """
    try:
        check_destructive_allowed('clear_standby_ram')
    except DestructiveBlockedError as e:
        return {'success': False, 'message': str(e)}

    if sys.platform.startswith('win'):
        return {
            'success': False,
            'supported': False,
            'message': (
                'Non supporté sur Windows sans outil tiers (EmptyStandbyList / '
                'RAMMap). Aucune API publique stable n\'existe pour vider la '
                'liste de veille (standby list) depuis cette application.'
            ),
        }

    path = '/proc/sys/vm/drop_caches'
    try:
        with open(path, 'w', encoding='ascii') as f:
            f.write('3\n')
        return {'success': True, 'supported': True, 'message': 'Caches pages Linux libérés (drop_caches=3).'}
    except PermissionError:
        return {
            'success': False,
            'supported': True,
            'message': 'Droits root requis pour écrire dans /proc/sys/vm/drop_caches.',
        }
    except OSError as e:
        return {'success': False, 'supported': True, 'message': str(e)}


def _temp_roots() -> List[Path]:
    roots: List[Path] = []
    try:
        roots.append(Path(tempfile.gettempdir()))
    except Exception:
        pass
    if sys.platform.startswith('win'):
        windir = os.environ.get('WINDIR', r'C:\Windows')
        roots.append(Path(windir) / 'Temp')
        local = os.environ.get('LOCALAPPDATA')
        if local:
            roots.append(Path(local) / 'Temp')
    else:
        roots.append(Path('/tmp'))
    # Deduplicate while preserving order
    seen = set()
    unique: List[Path] = []
    for r in roots:
        key = str(r.resolve()) if r.exists() else str(r)
        if key not in seen:
            seen.add(key)
            unique.append(r)
    return unique


def _iter_temp_candidates(max_age_hours: float = 24.0) -> List[Dict[str, Any]]:
    """List candidate temp files older than ``max_age_hours`` (best-effort)."""
    cutoff = time.time() - (max_age_hours * 3600.0)
    candidates: List[Dict[str, Any]] = []
    for root in _temp_roots():
        if not root.exists() or not root.is_dir():
            continue
        try:
            entries = list(root.iterdir())
        except OSError:
            continue
        for entry in entries:
            try:
                if not entry.is_file():
                    continue
                stat = entry.stat()
                if stat.st_mtime > cutoff:
                    continue
                candidates.append({
                    'path': str(entry),
                    'size': int(stat.st_size),
                    'mtime': float(stat.st_mtime),
                })
            except OSError:
                continue
    return candidates


def clean_temp_files(dry_run: bool = True, max_age_hours: float = 24.0) -> Dict[str, Any]:
    """Delete (or preview) stale files under the system/user temp directories.

    When ``dry_run=True`` (default), only lists candidates and never deletes.
    When ``dry_run=False``, respects the destructive guard before deleting.
    """
    candidates = _iter_temp_candidates(max_age_hours=max_age_hours)
    total_bytes = sum(c['size'] for c in candidates)

    if dry_run:
        return {
            'success': True,
            'dry_run': True,
            'files': candidates,
            'count': len(candidates),
            'bytes': total_bytes,
            'message': (
                f'{len(candidates)} fichier(s) candidat(s) '
                f'({_format_bytes(total_bytes)}) — aucun fichier supprimé (aperçu).'
            ),
        }

    try:
        check_destructive_allowed('clean_temp_files')
    except DestructiveBlockedError as e:
        return {'success': False, 'dry_run': False, 'files': [], 'count': 0, 'bytes': 0, 'message': str(e)}

    deleted: List[str] = []
    failed: List[Dict[str, str]] = []
    freed = 0
    for item in candidates:
        path = item['path']
        try:
            os.remove(path)
            deleted.append(path)
            freed += int(item['size'])
        except OSError as e:
            failed.append({'path': path, 'error': str(e)})

    return {
        'success': len(failed) == 0,
        'dry_run': False,
        'files': [{'path': p, 'size': 0} for p in deleted],
        'count': len(deleted),
        'bytes': freed,
        'failed': failed,
        'message': (
            f'{len(deleted)} fichier(s) supprimé(s) ({_format_bytes(freed)})'
            + (f', {len(failed)} échec(s).' if failed else '.')
        ),
    }


def run_full_cleanup(dry_run: bool = False) -> Dict[str, Any]:
    """Run DNS flush + standby RAM attempt + temp cleanup in sequence.

    When ``dry_run=True``, only the temp-file step is previewed (DNS/RAM
    have no meaningful dry-run); returns a combined report.
    """
    steps: Dict[str, Any] = {}
    if dry_run:
        steps['dns'] = {
            'success': True,
            'dry_run': True,
            'message': 'Aperçu : le cache DNS serait vidé (non exécuté en dry-run).',
        }
        steps['standby_ram'] = {
            'success': True,
            'dry_run': True,
            'message': 'Aperçu : tentative de libération RAM standby (non exécutée en dry-run).',
        }
        steps['temp'] = clean_temp_files(dry_run=True)
    else:
        try:
            check_destructive_allowed('run_full_cleanup')
        except DestructiveBlockedError as e:
            return {'success': False, 'steps': {}, 'message': str(e)}
        steps['dns'] = flush_dns_cache()
        steps['standby_ram'] = clear_standby_ram()
        steps['temp'] = clean_temp_files(dry_run=False)

    ok = all(bool(s.get('success')) for s in steps.values() if 'success' in s)
    # Standby RAM "unsupported" on Windows is not a hard failure for the suite.
    if (
        isinstance(steps.get('standby_ram'), dict)
        and steps['standby_ram'].get('supported') is False
        and steps.get('dns', {}).get('success')
        and steps.get('temp', {}).get('success')
    ):
        ok = True

    return {
        'success': ok,
        'dry_run': dry_run,
        'steps': steps,
        'message': 'Nettoyage terminé.' if ok else 'Nettoyage terminé avec des erreurs.',
    }


def _format_bytes(n: int) -> str:
    try:
        n = int(n or 0)
    except (TypeError, ValueError):
        return '0 B'
    for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
        if n < 1024:
            return f'{n:.1f} {unit}'
        n /= 1024.0
    return f'{n:.1f} PB'
