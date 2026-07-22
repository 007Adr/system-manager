"""Self-healing: observe / suggest / auto modes driven by simple conditions.

Mode and optional playbook mappings live in
``get_config_path('self_heal.json')`` (default mode: ``suggest``).
"""
from __future__ import annotations

import json
import os
import time
from typing import Any, Dict, List, Optional

from core.logging_config import get_logger
from core.paths import get_config_path

logger = get_logger(__name__)

_CONFIG_FILE = get_config_path('self_heal.json')
_SUGGESTIONS_FILE = get_config_path('self_heal_suggestions.json')

HealingMode = str  # 'observe' | 'suggest' | 'auto'
_VALID_MODES = ('observe', 'suggest', 'auto')
_DEFAULT = {
    'mode': 'suggest',
    'playbooks': {
        # condition_key -> playbook name (used only in auto mode)
        'high_cpu': '',
        'proxmox_stopped_vm': '',
    },
    'cpu_threshold': 95.0,
    'cpu_samples': 3,
}


def _load_config() -> Dict[str, Any]:
    try:
        if os.path.exists(_CONFIG_FILE):
            with open(_CONFIG_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
            if isinstance(data, dict):
                merged = dict(_DEFAULT)
                merged.update(data)
                if merged.get('mode') not in _VALID_MODES:
                    merged['mode'] = 'suggest'
                return merged
    except Exception:
        logger.debug('Could not load self_heal.json', exc_info=True)
    return dict(_DEFAULT)


def _save_config(data: Dict[str, Any]) -> None:
    try:
        with open(_CONFIG_FILE, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    except OSError:
        logger.debug('Could not persist self_heal.json', exc_info=True)


def get_healing_mode() -> HealingMode:
    return str(_load_config().get('mode') or 'suggest')


def get_mode() -> HealingMode:
    """Alias for :func:`get_healing_mode` (API used by schedulers/tests)."""
    return get_healing_mode()


def set_healing_mode(mode: HealingMode) -> None:
    if mode not in _VALID_MODES:
        raise ValueError(f'Mode invalide: {mode}')
    cfg = _load_config()
    cfg['mode'] = mode
    _save_config(cfg)


def list_condition_keys() -> List[str]:
    """Known condition keys that can be mapped to a playbook."""
    return list((_DEFAULT.get('playbooks') or {}).keys())


def get_playbook_mappings() -> Dict[str, str]:
    """Return condition_key → playbook name from ``self_heal.json``."""
    cfg = _load_config()
    raw = cfg.get('playbooks') or {}
    if not isinstance(raw, dict):
        return {k: '' for k in list_condition_keys()}
    out: Dict[str, str] = {}
    for key in list_condition_keys():
        out[key] = str(raw.get(key) or '')
    for key, val in raw.items():
        if key not in out:
            out[str(key)] = str(val or '')
    return out


def set_playbook_mappings(mappings: Dict[str, str]) -> None:
    """Persist condition → playbook mappings (empty string clears)."""
    cfg = _load_config()
    current = dict(cfg.get('playbooks') or {})
    for key, name in (mappings or {}).items():
        current[str(key)] = str(name or '').strip()
    cfg['playbooks'] = current
    _save_config(cfg)


def _load_suggestions() -> List[Dict[str, Any]]:
    try:
        if os.path.exists(_SUGGESTIONS_FILE):
            with open(_SUGGESTIONS_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
            if isinstance(data, list):
                return data
    except Exception:
        logger.debug('Could not load suggestions', exc_info=True)
    return []


def _save_suggestions(items: List[Dict[str, Any]]) -> None:
    try:
        with open(_SUGGESTIONS_FILE, 'w', encoding='utf-8') as f:
            json.dump(items[-200:], f, indent=2, ensure_ascii=False)
    except OSError:
        logger.debug('Could not persist suggestions', exc_info=True)


def get_suggestions() -> List[Dict[str, Any]]:
    return _load_suggestions()


def clear_suggestions() -> None:
    _save_suggestions([])


def _add_suggestion(
    category: str,
    title: str,
    message: str,
    playbook: Optional[str] = None,
    context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    # Persist non-secret context so the UI can apply remediation later.
    safe_ctx: Dict[str, Any] = {}
    if isinstance(context, dict):
        for key, val in context.items():
            if key in ('token_value', 'password', 'secret'):
                continue
            if val is None or val == '':
                continue
            safe_ctx[str(key)] = val
    item = {
        'ts': time.time(),
        'category': category,
        'title': title,
        'message': message,
        'playbook': playbook or '',
        'context': safe_ctx,
    }
    items = _load_suggestions()
    items.append(item)
    _save_suggestions(items)
    try:
        from core.database import get_database
        get_database().log_incident(
            category='self_heal',
            level='warning',
            title=title,
            message=message,
        )
    except Exception:
        logger.debug('Failed to log self_heal incident', exc_info=True)
    try:
        from modules.security.audit_logger import log_audit
        log_audit(
            'self_heal.suggest',
            details=item,
            actor='self_heal',
            target=category,
            success=True,
            message=title,
        )
    except Exception:
        pass
    return item


def _cpu_high(cfg: Dict[str, Any]) -> bool:
    threshold = float(cfg.get('cpu_threshold') or 95.0)
    need = max(1, int(cfg.get('cpu_samples') or 3))
    samples: List[float] = []

    try:
        from core.timeseries import get_timeseries
        ts = get_timeseries()
        if getattr(ts, 'available', False):
            rows = ts.query_host_series(since_ts=time.time() - 120, limit=need)
            for row in rows:
                val = row.get('cpu_percent')
                if val is not None:
                    samples.append(float(val))
    except Exception:
        logger.debug('timeseries CPU check failed', exc_info=True)

    if len(samples) < need:
        try:
            from modules.performance.metrics import sample_metrics
            metrics = sample_metrics()
            samples.append(float(metrics.cpu_percent))
        except Exception:
            logger.debug('live CPU check failed', exc_info=True)

    if not samples:
        return False
    # Sustained: require at least `need` samples all above threshold when
    # timeseries provided them; otherwise a single live reading above threshold
    # is enough to *suggest* (never auto-act on CPU alone without a playbook).
    if len(samples) >= need:
        recent = samples[:need]
        return all(s >= threshold for s in recent)
    return samples[0] >= threshold


def _list_stopped_proxmox_vms() -> List[Dict[str, Any]]:
    """Best-effort: use saved Proxmox connection config if present."""
    stopped: List[Dict[str, Any]] = []
    path = get_config_path('proxmox_connections.json')
    try:
        with open(path, 'r', encoding='utf-8') as f:
            cfg = json.load(f)
    except Exception:
        return stopped
    if not isinstance(cfg, dict):
        return stopped
    accounts = cfg.get('accounts') or cfg.get('connections') or {}
    if not accounts and cfg.get('host'):
        accounts = {'_': cfg}
    if not isinstance(accounts, dict):
        return stopped

    try:
        from modules.system.proxmox import list_nodes, list_vms
        from core.credential_vault import get_credential
    except Exception:
        return stopped

    for account_id, meta in accounts.items():
        if not isinstance(meta, dict):
            continue
        host = meta.get('host')
        user = meta.get('user')
        token_name = meta.get('token_name')
        if not host or not user or not token_name:
            continue
        try:
            token_value = get_credential('proxmox', str(account_id))
        except Exception:
            token_value = None
        if not token_value:
            token_value = meta.get('token_value')
        if not token_value:
            continue
        verify_ssl = bool(meta.get('verify_ssl', False))
        try:
            nodes = list_nodes(host, user, token_name, token_value, verify_ssl=verify_ssl)
        except Exception:
            continue
        for node_info in nodes or []:
            if not isinstance(node_info, dict) or node_info.get('error'):
                continue
            node = node_info.get('node') or node_info.get('name')
            if not node:
                continue
            try:
                vms = list_vms(host, user, token_name, token_value, node, verify_ssl=verify_ssl)
            except Exception:
                continue
            for vm in vms or []:
                if not isinstance(vm, dict) or vm.get('error'):
                    continue
                if str(vm.get('status') or '').lower() == 'stopped':
                    stopped.append({
                        'host': host,
                        'user': user,
                        'token_name': token_name,
                        'token_value': token_value,
                        'verify_ssl': verify_ssl,
                        'node': node,
                        'vmid': vm.get('vmid'),
                        'name': vm.get('name'),
                        'vm_type': vm.get('vm_type') or 'qemu',
                    })
    return stopped


def _maybe_auto_run(playbook_name: str, context: Dict[str, Any]) -> None:
    if not playbook_name:
        return
    try:
        from core.destructive_guard import check_destructive_allowed
        check_destructive_allowed('self_heal_auto')
    except Exception as exc:
        logger.info('Auto self-heal blocked: %s', exc)
        return
    try:
        from modules.automation.playbooks import run_playbook
        ok, messages = run_playbook(playbook_name, context=context, dry_run=False)
        logger.info('Auto playbook %s success=%s msgs=%s', playbook_name, ok, messages[:3])
    except Exception:
        logger.exception('Auto playbook %s failed', playbook_name)


def tick() -> List[Dict[str, Any]]:
    """Evaluate conditions; register suggestions / optionally run playbooks.

    Returns the suggestions generated during this tick.
    """
    cfg = _load_config()
    mode = cfg.get('mode') or 'suggest'
    mapping = cfg.get('playbooks') or {}
    created: List[Dict[str, Any]] = []

    if mode == 'observe':
        # Still evaluate for logging/debug but do not persist suggestions.
        try:
            high = _cpu_high(cfg)
            logger.debug('self_heal observe: high_cpu=%s', high)
        except Exception:
            pass
        return created

    # 1) High CPU — suggest only (never auto-kill / auto-restart host processes)
    try:
        if _cpu_high(cfg):
            item = _add_suggestion(
                'high_cpu',
                'CPU élevé soutenu',
                f"CPU >= {cfg.get('cpu_threshold', 95)}% sur plusieurs échantillons. "
                "Suggestion uniquement — aucune action automatique destructive.",
                playbook=mapping.get('high_cpu') or '',
            )
            created.append(item)
    except Exception:
        logger.debug('high_cpu check failed', exc_info=True)

    # 2) Stopped Proxmox VMs — suggest restart
    try:
        stopped = _list_stopped_proxmox_vms()
        for vm in stopped[:10]:
            title = f"VM arrêtée: {vm.get('name') or vm.get('vmid')}"
            msg = (
                f"La VM {vm.get('vmid')} ({vm.get('name')}) sur {vm.get('node')} "
                f"est arrêtée. Redémarrage suggéré."
            )
            vm_ctx = {
                'vmid': vm.get('vmid'),
                'node': vm.get('node'),
                'vm_type': vm.get('vm_type'),
                'proxmox_host': vm.get('host'),
                'proxmox_user': vm.get('user'),
                'token_name': vm.get('token_name'),
                'verify_ssl': vm.get('verify_ssl'),
                'host': vm.get('host'),
                'user': vm.get('user'),
                'name': vm.get('name'),
            }
            item = _add_suggestion(
                'proxmox_stopped_vm',
                title,
                msg,
                playbook=mapping.get('proxmox_stopped_vm') or '',
                context=vm_ctx,
            )
            created.append(item)
            if mode == 'auto':
                pb = mapping.get('proxmox_stopped_vm') or ''
                if pb:
                    auto_ctx = dict(vm_ctx)
                    auto_ctx['token_value'] = vm.get('token_value')
                    _maybe_auto_run(pb, auto_ctx)
    except Exception:
        logger.debug('proxmox stopped-vm check failed', exc_info=True)

    # Auto for high_cpu only if a playbook is configured (still gated by destructive_guard)
    if mode == 'auto' and created:
        for item in created:
            if item.get('category') == 'high_cpu':
                pb = mapping.get('high_cpu') or item.get('playbook') or ''
                if pb:
                    _maybe_auto_run(pb, dict(item.get('context') or {}))

    return created


def enrich_context_for_suggestion(
    suggestion: Dict[str, Any],
    base: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Merge UI form context with suggestion context; refill Proxmox token if possible."""
    ctx: Dict[str, Any] = {}
    if isinstance(base, dict):
        ctx.update({k: v for k, v in base.items() if v not in (None, '')})
    sug_ctx = suggestion.get('context') if isinstance(suggestion, dict) else None
    if isinstance(sug_ctx, dict):
        for key, val in sug_ctx.items():
            if key in ('token_value', 'password', 'secret'):
                continue
            if val in (None, ''):
                continue
            # Suggestion fields fill gaps; form values already in ctx win.
            ctx.setdefault(key, val)

    if suggestion.get('category') == 'proxmox_stopped_vm' and not ctx.get('token_value'):
        host = str(ctx.get('proxmox_host') or ctx.get('host') or '')
        token_name = str(ctx.get('token_name') or '')
        if host:
            try:
                from core.credential_vault import get_credential
                path = get_config_path('proxmox_connections.json')
                with open(path, 'r', encoding='utf-8') as f:
                    cfg = json.load(f)
                accounts = cfg.get('accounts') or cfg.get('connections') or {}
                if not accounts and cfg.get('host'):
                    accounts = {'_': cfg}
                if isinstance(accounts, dict):
                    for account_id, meta in accounts.items():
                        if not isinstance(meta, dict):
                            continue
                        if str(meta.get('host') or '') != host:
                            continue
                        if token_name and str(meta.get('token_name') or '') != token_name:
                            continue
                        ctx.setdefault('proxmox_user', meta.get('user'))
                        ctx.setdefault('user', meta.get('user'))
                        ctx.setdefault('token_name', meta.get('token_name'))
                        ctx.setdefault('verify_ssl', bool(meta.get('verify_ssl', False)))
                        try:
                            secret = get_credential('proxmox', str(account_id))
                        except Exception:
                            secret = None
                        ctx['token_value'] = secret or meta.get('token_value')
                        break
            except Exception:
                logger.debug('Could not enrich Proxmox token for suggestion', exc_info=True)
    return ctx
