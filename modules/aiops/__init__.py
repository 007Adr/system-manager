"""Local Ollama helpers for the AI copilote view (localhost only)."""
from __future__ import annotations

from modules.aiops.ollama_client import analyze_errors, chat, is_available

__all__ = ['analyze_errors', 'chat', 'is_available']
