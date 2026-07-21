"""Secure credential storage for integration secrets (Proxmox API tokens,
SSH device passwords, etc.), backed by the OS-native credential store via
the ``keyring`` package: Windows Credential Manager, macOS Keychain, or the
Linux Secret Service.

This module is Qt-free; it never touches PySide6 and performs no
subprocess calls. Callers namespace their secrets by integration (e.g.
``"proxmox"``, ``"ssh"``) and an arbitrary caller-chosen ``account_id``
(e.g. a host+user combo, or a device hostname), so secrets for different
integrations never collide even if they happen to share a username.

Because ``keyring`` itself exposes no "list all credentials" API, a small
companion index (non-secret: only ``namespace -> [account_id, ...]``, never
the secrets themselves) is persisted as JSON under the app config directory
so the UI can show a picker of already-configured connections.

Headless/CI/sandboxed environments (in particular some Linux CI runners)
often have no keyring backend installed at all. Every public function here
is defensive about that: lookups return ``None``/``[]`` on backend failure
rather than raising, except for :func:`set_credential`, which raises
:class:`core.exceptions.CredentialVaultError` since silently failing to
store a secret would be worse than a loud, clear error. Callers (in
particular the Proxmox/SSH settings UI) should call
:func:`is_backend_available` up front to show a warning banner instead of
letting the user hit an exception mid-workflow.
"""
from __future__ import annotations

import json
import uuid
from typing import List, Optional

from core.exceptions import CredentialVaultError
from core.logging_config import get_logger
from core.paths import get_config_path

logger = get_logger(__name__)

_SERVICE_PREFIX = 'system_manager'
_INDEX_FILENAME = 'credential_index.json'


def _service_name(namespace: str) -> str:
    """Return the fully-qualified ``keyring`` service name for ``namespace``,
    e.g. ``"system_manager.proxmox"``."""
    return f'{_SERVICE_PREFIX}.{namespace}'


def _load_index() -> dict:
    """Load the non-secret ``namespace -> [account_id, ...]`` index.

    Treats a missing or corrupt index file as empty rather than raising,
    since this index is just a UI convenience, not the secret store
    itself; losing it is never fatal.
    """
    path = get_config_path(_INDEX_FILENAME)
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return {}
        return data
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        logger.warning('Credential index at %s missing or corrupt; treating as empty.', path)
        return {}


def _save_index(index: dict) -> None:
    """Best-effort persist of the credential index. Never raises: failing
    to update the UI-only index must not prevent the underlying keyring
    operation from having already succeeded."""
    path = get_config_path(_INDEX_FILENAME)
    try:
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(index, f, indent=2, sort_keys=True)
    except OSError:
        logger.warning('Failed to persist credential index at %s', path)


def _index_add(namespace: str, account_id: str) -> None:
    index = _load_index()
    ids = index.setdefault(namespace, [])
    if account_id not in ids:
        ids.append(account_id)
        _save_index(index)


def _index_remove(namespace: str, account_id: str) -> None:
    index = _load_index()
    ids = index.get(namespace)
    if not ids or account_id not in ids:
        return
    ids.remove(account_id)
    _save_index(index)


def set_credential(namespace: str, account_id: str, secret: str) -> None:
    """Store ``secret`` in the OS credential store under ``namespace``,
    keyed by the caller-chosen ``account_id``.

    Args:
        namespace: integration namespace, e.g. ``"proxmox"`` or ``"ssh"``.
        account_id: caller-chosen identifier for this credential, e.g.
            ``"pve.example.com:root@pam"`` or a device hostname.
        secret: the password/API token to store.

    Raises:
        CredentialVaultError: if the OS keyring backend is unavailable or
            raises any other error while storing the secret.
    """
    try:
        import keyring
        import keyring.errors
    except ImportError as e:
        raise CredentialVaultError(
            "The 'keyring' package is not installed; cannot store credentials securely."
        ) from e

    try:
        keyring.set_password(_service_name(namespace), account_id, secret)
    except keyring.errors.KeyringError as e:
        logger.error('Keyring backend unavailable while storing credential (namespace=%s): %s', namespace, e)
        raise CredentialVaultError(
            'Secure credential storage is unavailable on this system (no OS keyring backend '
            'found). This is expected in headless/CI/sandboxed environments; install and '
            'configure a keyring backend (e.g. Secret Service/KWallet on Linux) to store '
            'credentials.'
        ) from e
    except Exception as e:  # defensive: any unexpected backend failure
        logger.error('Unexpected error storing credential (namespace=%s): %s', namespace, e)
        raise CredentialVaultError(f'Failed to store credential: {e}') from e

    _index_add(namespace, account_id)
    logger.info('Stored credential for namespace=%s account_id=%s', namespace, account_id)


def get_credential(namespace: str, account_id: str) -> Optional[str]:
    """Return the stored secret for ``(namespace, account_id)``, or
    ``None`` if no such credential exists or the backend is unavailable.

    Only real lookup errors are logged; this function never raises, since
    "not found" and "backend unavailable" both simply mean the caller has
    no usable credential.
    """
    try:
        import keyring
        import keyring.errors
    except ImportError:
        logger.warning('keyring package not installed; get_credential returning None.')
        return None

    try:
        return keyring.get_password(_service_name(namespace), account_id)
    except keyring.errors.KeyringError as e:
        logger.warning('Keyring backend unavailable while reading credential (namespace=%s): %s', namespace, e)
        return None
    except Exception as e:
        logger.warning('Unexpected error reading credential (namespace=%s): %s', namespace, e)
        return None


def delete_credential(namespace: str, account_id: str) -> None:
    """Delete the stored secret for ``(namespace, account_id)``, if any.

    No-op (does not raise) if the credential does not exist or the backend
    is unavailable; deleting something that is already absent is not an
    error condition for callers.
    """
    try:
        import keyring
        import keyring.errors
    except ImportError:
        logger.warning('keyring package not installed; delete_credential is a no-op.')
        return

    try:
        keyring.delete_password(_service_name(namespace), account_id)
    except keyring.errors.PasswordDeleteError:
        # Not found: nothing to do.
        pass
    except keyring.errors.KeyringError as e:
        logger.warning('Keyring backend unavailable while deleting credential (namespace=%s): %s', namespace, e)
    except Exception as e:
        logger.warning('Unexpected error deleting credential (namespace=%s): %s', namespace, e)

    _index_remove(namespace, account_id)


def list_known_account_ids(namespace: str) -> List[str]:
    """Return the list of ``account_id`` values previously stored under
    ``namespace``, per the local (non-secret) companion index.

    This never touches the actual secrets, only which account ids exist,
    so the UI can offer a picker of configured connections. Returns an
    empty list if the index is missing/corrupt or ``namespace`` is unknown.
    """
    index = _load_index()
    ids = index.get(namespace, [])
    if not isinstance(ids, list):
        return []
    return list(ids)


def is_backend_available() -> bool:
    """Return whether a working OS keyring backend is available, by
    performing a harmless round-trip (set + get + delete) of a throwaway
    probe credential.

    Used by the Proxmox/SSH settings UI to show a clear warning banner
    ("Stockage sécurisé indisponible sur ce système") instead of silently
    failing later. Always returns a bool; never raises.
    """
    probe_namespace = '_probe'
    probe_account_id = f'_availability_check_{uuid.uuid4().hex}'
    probe_secret = 'probe'

    try:
        import keyring
        import keyring.errors
    except ImportError:
        return False

    try:
        service = _service_name(probe_namespace)
        keyring.set_password(service, probe_account_id, probe_secret)
        try:
            ok = keyring.get_password(service, probe_account_id) == probe_secret
        finally:
            try:
                keyring.delete_password(service, probe_account_id)
            except Exception:
                pass
        return ok
    except Exception as e:
        logger.info('Credential vault backend unavailable: %s', e)
        return False
