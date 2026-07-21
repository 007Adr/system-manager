import logging
import os
from logging.handlers import RotatingFileHandler
from core.constants import LOG_DIR


def setup_logging(level: str = 'INFO'):
    os.makedirs(LOG_DIR, exist_ok=True)
    logger = logging.getLogger('system_manager')
    logger.setLevel(level)

    fmt = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    formatter = logging.Formatter(fmt)

    stream = logging.StreamHandler()
    stream.setFormatter(formatter)
    logger.addHandler(stream)

    file_handler = RotatingFileHandler(
        os.path.join(LOG_DIR, 'system_manager.log'),
        maxBytes=5 * 1024 * 1024,
        backupCount=3
    )
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    # also set root level
    logging.basicConfig(level=level)


# Example usage: from core.logging_config import setup_logging; setup_logging()
