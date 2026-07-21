"""Centralized logging configuration for the whole application.

Every module should obtain its logger via ``get_logger(__name__)`` (or a
dotted ``system_manager.<area>`` name) rather than calling
``logging.getLogger`` directly, so all output shares the same handlers,
format, and rotation policy.
"""
import logging
import os
from logging.handlers import RotatingFileHandler

from core.constants import LOG_DIR

_ROOT_LOGGER_NAME = 'system_manager'
_configured = False


def setup_logging(level: str = 'INFO') -> None:
    """Configure the root ``system_manager`` logger with console + rotating
    file handlers. Safe to call multiple times (idempotent)."""
    global _configured
    if _configured:
        return

    os.makedirs(LOG_DIR, exist_ok=True)
    logger = logging.getLogger(_ROOT_LOGGER_NAME)
    logger.setLevel(level)

    fmt = '%(asctime)s - %(name)s - %(levelname)s - [%(module)s:%(lineno)d] - %(message)s'
    formatter = logging.Formatter(fmt)

    stream = logging.StreamHandler()
    stream.setFormatter(formatter)
    logger.addHandler(stream)

    try:
        file_handler = RotatingFileHandler(
            os.path.join(LOG_DIR, 'system_manager.log'),
            maxBytes=5 * 1024 * 1024,
            backupCount=3,
            encoding='utf-8',
        )
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    except OSError:
        # Log directory not writable (e.g. read-only install location).
        # Console logging above still works; nothing fatal here.
        logger.warning('Unable to open rotating log file in %s; file logging disabled.', LOG_DIR)

    logger.propagate = False
    _configured = True


def get_logger(name: str) -> logging.Logger:
    """Return a child logger namespaced under ``system_manager``.

    Accepts either a bare module name (``"network.interfaces"``) or a
    dunder ``__name__`` from within the package; both are normalized to
    live under the ``system_manager`` root so they inherit its handlers.
    """
    if not _configured:
        setup_logging()
    if name == '__main__' or not name:
        return logging.getLogger(_ROOT_LOGGER_NAME)
    if name.startswith(_ROOT_LOGGER_NAME):
        return logging.getLogger(name)
    return logging.getLogger(f'{_ROOT_LOGGER_NAME}.{name}')


# Example usage: from core.logging_config import get_logger; logger = get_logger(__name__)
