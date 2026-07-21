"""Centralized error handling helpers"""
import logging
logger = logging.getLogger('system_manager')


def handle_exception(exc: Exception):
    logger.exception('Unhandled exception: %s', exc)
