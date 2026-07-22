"""Minimal Ollama HTTP client — localhost only (127.0.0.1:11434)."""
from __future__ import annotations

from typing import Any, Optional
from urllib.parse import urlparse

from core.logging_config import get_logger

logger = get_logger(__name__)

_BASE = 'http://127.0.0.1:11434'
_TAGS = f'{_BASE}/api/tags'
_CHAT = f'{_BASE}/api/chat'
_GENERATE = f'{_BASE}/api/generate'


def _assert_localhost(url: str) -> None:
    parsed = urlparse(url)
    host = (parsed.hostname or '').lower()
    if host not in ('127.0.0.1', 'localhost', '::1'):
        raise ValueError(f'Ollama client refuses non-localhost URL: {url}')


def is_available(timeout: float = 1.0) -> bool:
    """Return True if a local Ollama daemon answers ``GET /api/tags``."""
    try:
        import requests
    except ImportError:
        return False
    try:
        _assert_localhost(_TAGS)
        resp = requests.get(_TAGS, timeout=timeout)
        return resp.status_code == 200
    except Exception:
        return False


def chat(prompt: str, model: str = 'phi3', timeout: float = 60.0) -> str:
    """Send ``prompt`` to local Ollama; try ``/api/chat`` then ``/api/generate``."""
    try:
        import requests
    except ImportError:
        return "Le paquet 'requests' n'est pas disponible."

    prompt = (prompt or '').strip()
    if not prompt:
        return 'Invite vide.'

    # /api/chat
    try:
        _assert_localhost(_CHAT)
        resp = requests.post(
            _CHAT,
            json={
                'model': model,
                'messages': [{'role': 'user', 'content': prompt}],
                'stream': False,
            },
            timeout=timeout,
        )
        if resp.status_code == 200:
            data = resp.json()
            message = data.get('message') or {}
            content = message.get('content') if isinstance(message, dict) else None
            if content:
                return str(content)
            if data.get('response'):
                return str(data['response'])
    except Exception:
        logger.debug('Ollama /api/chat failed', exc_info=True)

    # Fallback /api/generate
    try:
        _assert_localhost(_GENERATE)
        resp = requests.post(
            _GENERATE,
            json={'model': model, 'prompt': prompt, 'stream': False},
            timeout=timeout,
        )
        if resp.status_code == 200:
            data = resp.json()
            return str(data.get('response') or data.get('message') or resp.text)
        return f'Ollama a répondu HTTP {resp.status_code}: {resp.text[:200]}'
    except Exception as exc:
        logger.debug('Ollama /api/generate failed', exc_info=True)
        return f'Impossible de joindre Ollama local: {exc}'


def analyze_errors(log_tail: str, incidents_text: str) -> str:
    """Ask Ollama for remediation suggestions from logs + incidents."""
    prompt = (
        "Tu es un assistant sysadmin local. Analyse les erreurs récentes et "
        "propose des actions concrètes (en français), sans inventer d'accès cloud.\n\n"
        "=== Journal (extrait) ===\n"
        f"{(log_tail or '')[:8000]}\n\n"
        "=== Incidents ===\n"
        f"{(incidents_text or '')[:8000]}\n\n"
        "Réponds avec: 1) diagnostic probable 2) vérifications 3) remédiations."
    )
    if not is_available():
        return (
            "Ollama n'est pas disponible sur http://127.0.0.1:11434. "
            "Démarrez Ollama localement puis réessayez."
        )
    return chat(prompt)
