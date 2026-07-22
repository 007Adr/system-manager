"""Injection-safe subprocess runner used everywhere the app needs to shell
out (context menu actions like Block IP, traceroute/ping helpers, the future
system cleaner, etc.).

Callers must always pass a list of argv tokens, never a shell string. This
module never sets ``shell=True`` and always enforces a timeout, so a single
runner can eventually replace the ad-hoc ``subprocess.run``/``Popen`` calls
scattered across ``modules/`` with one auditable, injection-safe code path.
"""
from __future__ import annotations

import ipaddress
import subprocess
import sys

from core.exceptions import SystemManagerError
from core.logging_config import get_logger

logger = get_logger(__name__)


class SubprocessError(SystemManagerError):
    """Raised when a command times out or exits non-zero (only where the
    caller asked us to enforce that)."""
    pass


def _no_window_flags() -> int:
    """Return the platform-appropriate ``creationflags`` to avoid flashing a
    console window on Windows; ``0`` (no-op) everywhere else."""
    if sys.platform.startswith('win'):
        return getattr(subprocess, 'CREATE_NO_WINDOW', 0)
    return 0


_NO_WINDOW_PATCH_INSTALLED = False


def install_no_window_patch() -> None:
    """Monkey-patch ``subprocess.run`` / ``Popen`` so every child process on
    Windows inherits ``CREATE_NO_WINDOW``.

    Required for the windowed (no-console) PyInstaller build: otherwise every
    ``powershell`` / ``ping`` / ``arp`` call flashes a visible console. Safe
    to call multiple times; idempotent. No-op on non-Windows.
    """
    global _NO_WINDOW_PATCH_INSTALLED
    if _NO_WINDOW_PATCH_INSTALLED or not sys.platform.startswith('win'):
        return
    flags = _no_window_flags()
    if not flags:
        return

    _orig_run = subprocess.run
    _OrigPopen = subprocess.Popen

    def _run(*args, **kwargs):
        kwargs['creationflags'] = int(kwargs.get('creationflags') or 0) | flags
        return _orig_run(*args, **kwargs)

    # Must remain a real class: asyncio/paramiko do ``class Popen(subprocess.Popen)``.
    # A plain function wrapper breaks that (TypeError: function() argument 'code'...).
    class _NoWindowPopen(_OrigPopen):  # type: ignore[misc,valid-type]
        def __init__(self, *args, **kwargs):
            kwargs['creationflags'] = int(kwargs.get('creationflags') or 0) | flags
            super().__init__(*args, **kwargs)

    subprocess.run = _run  # type: ignore[assignment]
    subprocess.Popen = _NoWindowPopen  # type: ignore[misc]
    _NO_WINDOW_PATCH_INSTALLED = True
    logger.info('Installed Windows CREATE_NO_WINDOW subprocess patch')


def validate_ip(ip: str) -> str:
    """Validate ``ip`` as an IPv4 or IPv6 address and return its normalized
    string form.

    Raises:
        ValueError: if ``ip`` is not a valid IPv4/IPv6 address.
    """
    return str(ipaddress.ip_address(str(ip).strip()))


def validate_pid(pid) -> int:
    """Validate ``pid`` as a positive integer process id.

    Raises:
        ValueError: if ``pid`` is not a positive integer.
    """
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        raise ValueError(f'Invalid pid: {pid!r}')
    if pid_int <= 0:
        raise ValueError(f'Invalid pid: {pid!r} (must be positive)')
    return pid_int


def run(args: list[str], timeout: float = 10.0, check: bool = False) -> subprocess.CompletedProcess:
    """Run ``args`` (a list of argv tokens, never a shell string) and return
    the completed process with text-decoded stdout/stderr.

    Args:
        args: argv list, e.g. ``['tracert', '-d', target]``. Never a raw
            shell string; this function always runs with ``shell=False``.
        timeout: seconds to wait before killing the child process and
            raising :class:`SubprocessError`.
        check: if True, raise :class:`SubprocessError` on non-zero exit.

    Raises:
        TypeError: if ``args`` is a string instead of a list.
        SubprocessError: if the command times out, fails to launch, or
            (when ``check=True``) exits non-zero.
    """
    if isinstance(args, (str, bytes)):
        raise TypeError('safe_subprocess.run() requires a list of argv tokens, not a shell string')
    args = list(args)

    logger.debug('Running command: %s', args)
    try:
        result = subprocess.run(
            args,
            shell=False,
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='ignore',
            timeout=timeout,
            creationflags=_no_window_flags(),
        )
    except subprocess.TimeoutExpired as e:
        logger.warning('Command timed out after %ss: %s', timeout, args)
        raise SubprocessError(f'Command timed out after {timeout}s: {args}') from e
    except OSError as e:
        logger.warning('Failed to launch command %s: %s', args, e)
        raise SubprocessError(f'Failed to launch command {args}: {e}') from e

    if check and result.returncode != 0:
        logger.warning('Command exited %s: %s', result.returncode, args)
        raise SubprocessError(f'Command {args} exited with code {result.returncode}: {result.stderr.strip()}')

    return result
