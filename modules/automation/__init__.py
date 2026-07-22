"""Automation: playbooks and self-healing helpers."""
from __future__ import annotations

from modules.automation.playbooks import ensure_sample_playbooks, load_playbooks, run_playbook
from modules.automation.self_healing import (
    clear_suggestions,
    enrich_context_for_suggestion,
    get_healing_mode,
    get_mode,
    get_playbook_mappings,
    get_suggestions,
    list_condition_keys,
    set_healing_mode,
    set_playbook_mappings,
    tick as self_heal_tick,
)

__all__ = [
    'ensure_sample_playbooks',
    'load_playbooks',
    'run_playbook',
    'clear_suggestions',
    'enrich_context_for_suggestion',
    'get_healing_mode',
    'get_mode',
    'get_playbook_mappings',
    'get_suggestions',
    'list_condition_keys',
    'set_healing_mode',
    'set_playbook_mappings',
    'self_heal_tick',
]
