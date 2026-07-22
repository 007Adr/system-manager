"""Audit logging helpers — forward to the SQLite audit_events table."""
from __future__ import annotations

from typing import Any, Optional

from core.logging_config import get_logger

logger = get_logger(__name__)


def log_audit(
    action: str,
    details: Optional[Any] = None,
    actor: str = 'system',
    target: str = '',
    dry_run: bool = False,
    success: bool = True,
    message: str = '',
) -> None:
    """Persist an audit event via :meth:`core.database.Database.log_audit_event`.

    Accepts the legacy positional form ``log_audit(event, details_dict)`` as
    well as the richer keyword form used by playbooks / hunter / self-heal.
    """
    try:
        from core.database import get_database
        get_database().log_audit_event(
            action=action,
            details=details,
            actor=actor,
            target=target,
            dry_run=dry_run,
            success=success,
            message=message,
        )
    except Exception:
        logger.debug('log_audit failed for action=%s', action, exc_info=True)
