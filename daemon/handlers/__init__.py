"""Shared handler helpers: audit logging wrappers."""
from __future__ import annotations

from typing import Any, Dict, Optional

from core.database import get_database
from core.logging_config import get_logger

logger = get_logger(__name__)


def audit(
    action: str,
    *,
    actor: str = 'daemon',
    target: str = '',
    details: Any = None,
    success: bool = True,
    message: str = '',
    dry_run: bool = False,
) -> None:
    try:
        get_database().log_audit_event(
            action=action,
            details=details,
            actor=actor or 'daemon',
            target=target,
            dry_run=dry_run,
            success=success,
            message=message,
        )
    except Exception:
        logger.debug('audit log failed for %s', action, exc_info=True)


def pop_actor(params: Dict[str, Any], default: str = 'gui') -> str:
    actor = params.pop('__actor', None) or params.pop('actor', None)
    return str(actor) if actor else default


def ok(data: Any = None, **extra: Any) -> Dict[str, Any]:
    payload: Dict[str, Any] = {'ok': True, 'data': data}
    payload.update(extra)
    return payload
