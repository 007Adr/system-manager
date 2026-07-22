"""Generic SSH connectivity + sequential remote command execution
("Terminal SSH & Déploiement", Phase 2 of the God Mode plan).

This is intentionally a thin, honest wrapper around `paramiko
<https://www.paramiko.org/>`_: connect once, run a list of commands in
order over the same session, stream each command's output back to the
caller as it completes. It is **not** a vendor-aware provisioning tool —
no Netmiko, no Cisco "enable" state machine, no OpenWrt UCI abstraction.
For network gear (Cisco/OpenWrt/etc.) the pragmatic, honest approach is
simply "connect once, run N CLI commands in order, stream results",
which is exactly what :func:`run_commands` does; the UI must label this
accordingly (e.g. "Exécuter les commandes", not "Déployer la config").

Security tradeoff, documented rather than hidden: :func:`test_connection`
and :func:`run_commands` both use
``paramiko.AutoAddPolicy`` as the missing-host-key policy, i.e. an
unknown host key is silently trusted and added on first connect (no
``known_hosts`` verification). This is the standard "home-lab
convenience over strict security" tradeoff — acceptable for a local,
single-operator NOC/SOC tool talking to devices the operator already
controls, but it does mean this module offers no protection against a
MITM on the first connection to a given host. If this is ever used
against untrusted networks, switch to ``paramiko.RejectPolicy`` plus an
explicit ``known_hosts`` management flow.

This module is Qt-free; callers (the deployment view's Qt worker) are
responsible for running everything here off the GUI thread.
"""
from __future__ import annotations

import socket
from typing import Callable, Iterator, List, Optional, Tuple

from core.destructive_guard import DestructiveBlockedError, check_destructive_allowed
from core.logging_config import get_logger

logger = get_logger(__name__)

# Zero-Trust tunnels (Twingate/etc.) often delay the first TCP/SSH banner;
# keep generous defaults so connect() does not fail with
# "Error reading SSH protocol banner" on a reachable host.
_DEFAULT_TIMEOUT = 30.0
_DEFAULT_BANNER_TIMEOUT = 45.0
_DEFAULT_AUTH_TIMEOUT = 45.0
_DEFAULT_EXEC_TIMEOUT = 45.0
_KEEPALIVE_SECONDS = 30


def _connect(
    host: str,
    port: int,
    username: str,
    password: Optional[str],
    key_filename: Optional[str],
    timeout: float,
):
    """Open and return a connected ``paramiko.SSHClient``.

    Raises whatever ``paramiko``/``socket`` exception occurs; callers in
    this module always catch and translate those into clean messages, so
    this helper is intentionally the only place that can raise.
    """
    import paramiko

    client = paramiko.SSHClient()
    # See module docstring: AutoAddPolicy trusts unknown host keys on
    # first connect. Deliberate home-lab tradeoff, not an oversight.
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    connect_timeout = max(float(timeout), _DEFAULT_TIMEOUT)
    banner_timeout = _DEFAULT_BANNER_TIMEOUT
    auth_timeout = _DEFAULT_AUTH_TIMEOUT

    # Fresh TCP for Paramiko. disabled_algorithms left unset — Twingate /
    # OpenSSH peers have been sensitive to filtering.
    client.connect(
        hostname=host,
        port=port,
        username=username,
        password=password or None,
        key_filename=key_filename or None,
        timeout=connect_timeout,
        banner_timeout=banner_timeout,
        auth_timeout=auth_timeout,
        allow_agent=False,
        look_for_keys=False,
    )
    transport = client.get_transport()
    if transport is not None:
        try:
            # Reinforce banner patience on the live transport (ZTNA lag).
            transport.banner_timeout = banner_timeout
            transport.set_keepalive(_KEEPALIVE_SECONDS)
        except Exception:
            logger.debug('SSH transport keepalive/banner_timeout setup failed', exc_info=True)
    return client


def _timeout_suffix() -> str:
    return (
        f" (timeout={_DEFAULT_TIMEOUT:.0f}s, "
        f"banner_timeout={_DEFAULT_BANNER_TIMEOUT:.0f}s, "
        f"auth_timeout={_DEFAULT_AUTH_TIMEOUT:.0f}s)"
    )


def _describe_connection_error(exc: Exception, host: str, port: int) -> str:
    """Translate a raw paramiko/socket exception into a clean, user-facing
    message — never leak a raw traceback to the UI."""
    try:
        import paramiko
    except ImportError:
        paramiko = None  # type: ignore[assignment]

    if paramiko is not None and isinstance(exc, paramiko.AuthenticationException):
        return "Authentification refusée : nom d'utilisateur, mot de passe ou clé privée incorrects."
    if paramiko is not None and isinstance(exc, paramiko.BadHostKeyException):
        return "Clé d'hôte inattendue reçue du serveur (conflit de known_hosts)."
    if paramiko is not None and isinstance(exc, paramiko.SSHException):
        raw = str(exc) or ''
        if 'Error reading SSH protocol banner' in raw or 'banner' in raw.lower():
            # Evidence: TCP often succeeds via Twingate while the peer closes
            # immediately with no SSH- banner (EOF) — not a slow-banner timeout.
            return (
                f"Le port {host}:{port} accepte TCP mais n'envoie aucune bannière SSH "
                "(connexion fermée immédiatement / EOF), ou la bannière est trop lente. "
                "Vérifiez que sshd tourne sur la cible et que Twingate autorise bien la "
                "ressource SSH (pas seulement ICMP/ping)."
                + _timeout_suffix()
            )
        return f"Erreur du protocole SSH : {exc}" + _timeout_suffix()
    if isinstance(exc, socket.timeout):
        return (
            f"Délai d'attente dépassé en connectant à {host}:{port} "
            f"(hôte injoignable ou port filtré).{_timeout_suffix()}"
        )
    if isinstance(exc, ConnectionRefusedError):
        return f"Connexion refusée par {host}:{port} (aucun service SSH à l'écoute ?)."
    if isinstance(exc, socket.gaierror):
        return f"Impossible de résoudre l'hôte '{host}'."
    if isinstance(exc, OSError):
        return f"Erreur réseau en joignant {host}:{port} : {exc}" + _timeout_suffix()
    return f"Erreur inattendue : {exc}" + _timeout_suffix()


def test_connection(
    host: str,
    port: int = 22,
    username: str = '',
    password: Optional[str] = None,
    key_filename: Optional[str] = None,
    timeout: float = _DEFAULT_TIMEOUT,
) -> Tuple[bool, str]:
    """Attempt to open (and immediately close) an SSH session against
    ``host``. Always returns a ``(success, message)`` tuple; never raises
    — every paramiko/socket exception is caught and translated into a
    clean French message for the "Tester la connexion" button.
    """
    host = (host or '').strip()
    username = (username or '').strip()
    if not host:
        return False, "Hôte manquant."
    if not username:
        return False, "Nom d'utilisateur manquant."

    try:
        import paramiko  # noqa: F401  (import check before we try to use it)
    except ImportError:
        return False, "Le paquet 'paramiko' n'est pas installé. Ajoutez-le à requirements.txt et installez-le."

    client = None
    try:
        client = _connect(host, port, username, password, key_filename, timeout)
        transport = client.get_transport()
        server_banner = ''
        if transport is not None:
            try:
                server_banner = transport.remote_version or ''
            except Exception:
                server_banner = ''
        logger.info('SSH test_connection succeeded for %s@%s:%s', username, host, port)
        suffix = f' ({server_banner})' if server_banner else ''
        return True, f'Connexion réussie à {username}@{host}:{port}{suffix}.'
    except Exception as exc:
        logger.warning('SSH test_connection failed for %s@%s:%s: %s', username, host, port, exc)
        return False, _describe_connection_error(exc, host, port)
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def run_commands(
    host: str,
    port: int,
    username: str,
    password: Optional[str],
    commands: List[str],
    key_filename: Optional[str] = None,
    timeout: float = _DEFAULT_TIMEOUT,
    exec_timeout: float = _DEFAULT_EXEC_TIMEOUT,
    on_line: Optional[Callable[[str], None]] = None,
    stop_flag: Optional[Callable[[], bool]] = None,
) -> Iterator[Tuple[str, str, Optional[int]]]:
    """Connect once, then run each non-empty line of ``commands`` in order
    over the same SSH session, yielding ``(command, output_text,
    exit_status)`` per command as it completes.

    This is a generator so the calling Qt worker can iterate it and
    ``.emit()`` a progress signal per item without blocking the whole
    batch until every command has finished. If ``on_line`` is provided,
    it is additionally invoked with each raw output line *as the command
    runs* (before the command's yield), which is useful for very verbose
    commands where per-command granularity alone would feel unresponsive.
    ``stop_flag``, if given, is polled between commands (not mid-command)
    to allow a caller-requested early abort.

    On a connection failure, yields a single ``('<connexion>', message,
    None)`` item and returns — it never raises, mirroring
    :func:`test_connection`'s "never leak a raw traceback" contract.
    """
    try:
        check_destructive_allowed('run_commands')
    except DestructiveBlockedError as e:
        yield ('<connexion>', str(e), None)
        return

    host = (host or '').strip()
    username = (username or '').strip()
    lines = [c.strip() for c in (commands or []) if c.strip()]

    if not host or not username:
        yield ('<connexion>', "Hôte ou nom d'utilisateur manquant.", None)
        return
    if not lines:
        yield ('<connexion>', 'Aucune commande à exécuter.', None)
        return

    try:
        import paramiko  # noqa: F401
    except ImportError:
        yield ('<connexion>', "Le paquet 'paramiko' n'est pas installé.", None)
        return

    client = None
    try:
        client = _connect(host, port, username, password, key_filename, timeout)
    except Exception as exc:
        logger.warning('SSH run_commands: connection failed for %s@%s:%s: %s', username, host, port, exc)
        yield ('<connexion>', _describe_connection_error(exc, host, port), None)
        return

    try:
        for command in lines:
            if stop_flag is not None and stop_flag():
                yield ('<connexion>', 'Exécution interrompue par l\'utilisateur.', None)
                break
            try:
                stdin, stdout, stderr = client.exec_command(command, timeout=exec_timeout)
                stdin.close()
                output_lines: List[str] = []
                for raw_line in iter(stdout.readline, ''):
                    line = raw_line.rstrip('\n')
                    output_lines.append(line)
                    if on_line is not None:
                        try:
                            on_line(line)
                        except Exception:
                            logger.debug('on_line callback raised', exc_info=True)
                err_text = stderr.read().decode(errors='ignore') if hasattr(stderr, 'read') else ''
                exit_status = stdout.channel.recv_exit_status()
                output_text = '\n'.join(output_lines)
                if err_text.strip():
                    output_text = f'{output_text}\n[stderr] {err_text.strip()}' if output_text else f'[stderr] {err_text.strip()}'
                yield (command, output_text, exit_status)
            except Exception as exc:
                logger.warning('SSH run_commands: command %r failed: %s', command, exc)
                yield (command, _describe_connection_error(exc, host, port), None)
    finally:
        try:
            client.close()
        except Exception:
            pass
