"""File Integrity Monitoring (FIM): SHA-256 baselines for critical files.

Qt-free by design (see ``ui/views/security_view.py`` for the "Intégrité des
fichiers" tab that orchestrates these calls via ``FuncWorker``). Baselines
are persisted in the shared telemetry SQLite database (``core/database.py``,
``fim_baselines`` table) so they survive restarts; drift/loss is reported
through the existing ``incidents`` table via ``log_incident`` so it surfaces
automatically in the "Historique" view and any wired alert/tray system.
"""
from __future__ import annotations

import hashlib
import os
import sys
from datetime import datetime, timezone
from typing import Dict, List, Optional

from core.database import get_database
from core.logging_config import get_logger

logger = get_logger(__name__)

_CHUNK_SIZE = 1024 * 1024  # 1 MiB chunks so large files never load fully into memory

STATUS_UNCHANGED = 'unchanged'
STATUS_MODIFIED = 'modified'
STATUS_MISSING = 'missing'
STATUS_NOT_BASELINED = 'not_baselined'

# Small sensible default watch-list the UI can offer as a "quick add".
# Only paths that actually exist on this platform are meaningful; the UI
# is expected to filter with os.path.exists() before offering them, and
# create_baseline() itself gracefully reports missing paths rather than
# raising.
if sys.platform.startswith('win'):
    DEFAULT_WATCHLIST: List[str] = [
        r'C:\Windows\System32\drivers\etc\hosts',
        r'C:\Windows\System32\config\SYSTEM',
    ]
else:
    DEFAULT_WATCHLIST = [
        '/etc/hosts',
        '/etc/ssh/sshd_config',
        '/etc/passwd',
    ]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def compute_sha256(path: str) -> str:
    """Compute the SHA-256 hex digest of ``path``, reading it in fixed-size
    chunks so multi-gigabyte files never get loaded fully into memory.

    Raises:
        OSError: if the file cannot be opened/read (missing, permission
            denied, is a directory, ...). Callers that want the graceful
            per-path degradation described in the module docstring should
            catch this rather than letting it propagate.
    """
    digest = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            chunk = f.read(_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def create_baseline(paths: List[str]) -> Dict[str, dict]:
    """Compute and store a SHA-256 baseline for each path in ``paths``.

    Returns a ``{path: {"success": bool, "error": Optional[str]}}`` mapping;
    missing files or permission errors are reported per-path rather than
    raising, so one bad path never aborts the whole batch.
    """
    db = get_database()
    results: Dict[str, dict] = {}
    for path in paths:
        path = str(path)
        try:
            sha256 = compute_sha256(path)
        except OSError as e:
            logger.warning('Cannot baseline "%s": %s', path, e)
            results[path] = {'success': False, 'error': str(e)}
            continue
        try:
            db.add_or_update_fim_baseline(path, sha256, baseline_at=_now_iso())
            results[path] = {'success': True, 'error': None}
        except Exception as e:  # defensive: DB failures must not crash the batch
            logger.exception('Failed to store baseline for "%s"', path)
            results[path] = {'success': False, 'error': str(e)}
    return results


def check_integrity(paths: Optional[List[str]] = None) -> List[dict]:
    """Recompute hashes and compare against stored baselines.

    If ``paths`` is ``None``, checks every currently-baselined path.
    Returns a list of ``{"path", "status", "checked_at", "error"}`` dicts,
    one per path, where ``status`` is one of ``"unchanged"``, ``"modified"``,
    ``"missing"``, ``"not_baselined"``. On ``"modified"``/``"missing"`` an
    incident is logged so it surfaces in the existing incidents/history view.
    """
    db = get_database()
    baselines = {b.path: b for b in db.get_fim_baselines()}

    if paths is None:
        target_paths = list(baselines.keys())
    else:
        target_paths = [str(p) for p in paths]

    results: List[dict] = []
    checked_at = _now_iso()

    for path in target_paths:
        baseline = baselines.get(path)
        if baseline is None:
            results.append({
                'path': path,
                'status': STATUS_NOT_BASELINED,
                'checked_at': checked_at,
                'error': None,
            })
            continue

        if not os.path.exists(path):
            db.update_fim_status(path, STATUS_MISSING, last_checked=checked_at)
            logger.warning('FIM: baselined file missing: %s', path)
            try:
                db.log_incident(
                    category='security',
                    level='critical',
                    title=f'Fichier surveillé disparu: {path}',
                    message=f"Le fichier '{path}' était surveillé (baseline créée le "
                             f"{baseline.baseline_at}) mais n'existe plus. Suppression "
                             f"malveillante ou accidentelle possible.",
                )
            except Exception:
                logger.exception('Failed to log FIM missing-file incident for "%s"', path)
            results.append({
                'path': path,
                'status': STATUS_MISSING,
                'checked_at': checked_at,
                'error': None,
            })
            continue

        try:
            current_hash = compute_sha256(path)
        except OSError as e:
            logger.warning('FIM: cannot read "%s" during integrity check: %s', path, e)
            results.append({
                'path': path,
                'status': STATUS_NOT_BASELINED,
                'checked_at': checked_at,
                'error': str(e),
            })
            continue

        if current_hash == baseline.sha256:
            db.update_fim_status(path, STATUS_UNCHANGED, last_checked=checked_at)
            results.append({
                'path': path,
                'status': STATUS_UNCHANGED,
                'checked_at': checked_at,
                'error': None,
            })
        else:
            db.update_fim_status(path, STATUS_MODIFIED, last_checked=checked_at)
            logger.warning('FIM: hash mismatch for "%s"', path)
            try:
                db.log_incident(
                    category='security',
                    level='warning',
                    title=f'Fichier surveillé modifié: {path}',
                    message=f"Le contenu de '{path}' a changé depuis la baseline du "
                             f"{baseline.baseline_at} (SHA-256 attendu: {baseline.sha256[:12]}…, "
                             f"obtenu: {current_hash[:12]}…). Vérifiez si ce changement est légitime.",
                )
            except Exception:
                logger.exception('Failed to log FIM modified-file incident for "%s"', path)
            results.append({
                'path': path,
                'status': STATUS_MODIFIED,
                'checked_at': checked_at,
                'error': None,
            })

    return results


def list_baselines() -> list:
    """Thin passthrough returning the current :class:`FimBaselineRecord` list
    (convenience for the UI so it doesn't need to import ``core.database``
    directly for this one call)."""
    return get_database().get_fim_baselines()


def remove_baseline(path: str) -> None:
    """Stop monitoring ``path`` (removes its stored baseline row)."""
    get_database().delete_fim_baseline(str(path))
