"""Shared QThreadPool worker primitives used across the UI views.

Centralizes the "run a plain function in the background, emit its result
on the UI thread" pattern that used to be copy-pasted (with subtly
inconsistent shutdown-safety) into nearly every view module. Guarding
``emit`` against ``RuntimeError`` matters because a worker can still be
finishing up (e.g. a slow PowerShell probe) after the receiving widget has
already been destroyed during application shutdown; without the guard,
Qt logs a "Signal source has been deleted" traceback from the worker
thread on every such race.
"""
from __future__ import annotations

from typing import Any, Callable

from PySide6.QtCore import QObject, QRunnable, Signal, Slot

from core.logging_config import get_logger

logger = get_logger(__name__)


class WorkerSignals(QObject):
    """Signals emitted by :class:`FuncWorker`. ``finished`` carries either
    the function's return value, or the raised ``Exception`` instance."""
    finished = Signal(object)


class FuncWorker(QRunnable):
    """Runs ``fn(*args, **kwargs)`` on a QThreadPool thread and emits the
    result (or exception) back via :attr:`signals.finished`."""

    def __init__(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
        super().__init__()
        self.fn = fn
        self.args = args
        self.kwargs = kwargs
        self.signals = WorkerSignals()

    @Slot()
    def run(self) -> None:
        try:
            result: Any = self.fn(*self.args, **self.kwargs)
        except Exception as e:  # defensive: surface the error instead of crashing the pool thread
            result = e
        try:
            self.signals.finished.emit(result)
        except RuntimeError:
            # The receiving widget was torn down (app quitting) while this
            # background call was still resolving; nothing left to update.
            logger.debug('Dropping FuncWorker result: receiving widget already deleted')
