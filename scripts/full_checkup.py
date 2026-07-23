"""Full application integrity checkup — runtime evidence to debug-6c1c5c.log."""
from __future__ import annotations

import importlib
import json
import py_compile
import sys
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

LOG = ROOT / 'debug-6c1c5c.log'


def log(hypothesis_id: str, location: str, message: str, data: dict | None = None) -> None:
    payload = {
        'sessionId': '6c1c5c',
        'runId': 'full-checkup',
        'hypothesisId': hypothesis_id,
        'location': location,
        'message': message,
        'data': data or {},
        'timestamp': int(time.time() * 1000),
    }
    with open(LOG, 'a', encoding='utf-8') as fh:
        fh.write(json.dumps(payload, ensure_ascii=False) + '\n')


def section(title: str) -> None:
    print(f'\n=== {title} ===')


def check_pytest() -> dict:
    section('PYTEST')
    import subprocess
    proc = subprocess.run(
        [sys.executable, '-m', 'pytest', 'tests', '-q', '--tb=line'],
        cwd=str(ROOT), capture_output=True, text=True, encoding='utf-8', errors='replace',
    )
    out = (proc.stdout or '') + (proc.stderr or '')
    print(out[-2000:] if len(out) > 2000 else out)
    ok = proc.returncode == 0
    log('T1', 'checkup:pytest', 'pytest finished', {'ok': ok, 'code': proc.returncode, 'tail': out[-500:]})
    return {'ok': ok, 'output': out}


def check_compile() -> dict:
    section('PY_COMPILE')
    roots = ['daemon', 'client', 'modules', 'ui', 'core', 'main.py']
    files: list[Path] = []
    for r in roots:
        p = ROOT / r
        if p.is_file():
            files.append(p)
        elif p.is_dir():
            files.extend(p.rglob('*.py'))
    failed = []
    for f in files:
        try:
            py_compile.compile(str(f), doraise=True)
        except Exception as exc:
            failed.append({'file': str(f.relative_to(ROOT)), 'error': str(exc)})
    print(f'compiled={len(files)} failed={len(failed)}')
    for item in failed[:20]:
        print(' FAIL', item)
    log('T2', 'checkup:compile', 'py_compile', {'total': len(files), 'failed': len(failed), 'errors': failed[:10]})
    return {'ok': not failed, 'total': len(files), 'failed': failed}


def check_imports() -> dict:
    section('IMPORTS')
    modules = [
        'main',
        'daemon.server', 'daemon.dispatcher', 'daemon.auth', 'daemon.protocol',
        'daemon.handlers.system', 'daemon.handlers.security', 'daemon.handlers.network',
        'daemon.handlers.hypervisor', 'daemon.handlers.vpn', 'daemon.handlers.read_only',
        'client.ipc_client', 'client.privileged',
        'modules.network.ztna_control', 'modules.network.topology_snapshot',
        'modules.system.hypervisors.registry', 'modules.system.proxmox',
        'modules.security.firewall', 'modules.automation.playbooks',
        'modules.automation.self_healing', 'modules.security.hunter',
        'modules.aiops.ollama_client', 'modules.telemetry.collector',
        'core.destructive_guard', 'core.credential_vault', 'core.job_scheduler',
        'ui.main_window', 'ui.workers', 'ui.command_registry', 'ui.services.daemon_status',
    ]
    views = sorted((ROOT / 'ui' / 'views').glob('*.py'))
    for v in views:
        if v.name.startswith('_'):
            continue
        modules.append(f'ui.views.{v.stem}')
    ok_list, fail_list = [], []
    for name in modules:
        try:
            importlib.import_module(name)
            ok_list.append(name)
            print(f' OK {name}')
        except Exception as exc:
            fail_list.append({'module': name, 'error': f'{type(exc).__name__}: {exc}'})
            print(f' FAIL {name}: {type(exc).__name__}: {exc}')
            log('T3', f'checkup:import:{name}', 'import failed', {'error': str(exc), 'tb': traceback.format_exc()[-800:]})
    log('T3', 'checkup:imports', 'import sweep', {'ok': len(ok_list), 'failed': len(fail_list), 'failures': fail_list})
    return {'ok': not fail_list, 'ok_count': len(ok_list), 'failures': fail_list}


def check_rpc() -> dict:
    section('RPC_IPC')
    from daemon.server import build_dispatcher
    from client.ipc_client import reset_daemon_client, get_daemon_client, is_daemon_reachable

    disp = build_dispatcher()
    methods = list(disp.methods())
    print(f'registered_methods={len(methods)}')
    for m in methods:
        print(f'  - {m}')
    log('T4', 'checkup:rpc_registry', 'dispatcher methods', {'count': len(methods), 'methods': methods})

    reset_daemon_client()
    reachable = is_daemon_reachable(3.0)
    log('T4', 'checkup:rpc_reachable', 'daemon reachable?', {'reachable': reachable})
    print(f'reachable={reachable}')
    if not reachable:
        return {'ok': False, 'reachable': False, 'methods': methods, 'calls': []}

    client = get_daemon_client()
    # Read-only / safe probes only — never mutate firewall/process/VPN
    probes = [
        ('system.health.ping', {'echo': 'checkup'}),
        ('system.hv.detect', {}),
        ('network.vpn.detect', {}),
        ('network.vpn.status', {}),
        ('network.topology.snapshot', {}),
    ]
    # Also try any other clearly read-only methods if present
    for m in methods:
        if m.endswith('.list_rules') or m.endswith('.list') or 'health' in m or m.endswith('.detect'):
            if m not in {p[0] for p in probes}:
                probes.append((m, {}))

    calls = []
    all_ok = True
    for method, params in probes:
        if method not in methods and method != 'system.health.ping':
            # health always registered
            if not disp.has(method):
                continue
        try:
            result = client.call(method, params, timeout=60.0)
            ok = bool(isinstance(result, dict) and result.get('ok', True) is not False)
            # Some handlers return ok wrapper
            entry = {'method': method, 'ok': True, 'result_type': type(result).__name__}
            if isinstance(result, dict):
                entry['has_ok'] = 'ok' in result
                entry['ok_flag'] = result.get('ok')
                if result.get('ok') is False:
                    entry['ok'] = False
                    all_ok = False
            print(f' OK {method}')
            log('T4', f'checkup:rpc:{method}', 'rpc call ok', entry)
            calls.append(entry)
        except Exception as exc:
            all_ok = False
            entry = {'method': method, 'ok': False, 'error': f'{type(exc).__name__}: {exc}'}
            print(f' FAIL {method}: {entry["error"]}')
            log('T4', f'checkup:rpc:{method}', 'rpc call failed', entry)
            calls.append(entry)
    return {'ok': all_ok and reachable, 'reachable': reachable, 'methods': methods, 'calls': calls}


def check_smokes() -> dict:
    section('SMOKES')
    import subprocess
    results = []
    all_ok = True
    for script in ('scripts/smoke_daemon_ipc.py', 'scripts/smoke_hv_registry.py'):
        proc = subprocess.run(
            [sys.executable, script],
            cwd=str(ROOT), capture_output=True, text=True, encoding='utf-8', errors='replace',
            timeout=120,
        )
        ok = proc.returncode == 0
        all_ok = all_ok and ok
        tail = ((proc.stdout or '') + (proc.stderr or ''))[-400:]
        print(f'{script}: code={proc.returncode}')
        print(tail)
        log('T5', f'checkup:smoke:{script}', 'smoke finished', {'ok': ok, 'code': proc.returncode, 'tail': tail})
        results.append({'script': script, 'ok': ok})
    # Auth must still work after smokes
    from client.ipc_client import reset_daemon_client, is_daemon_reachable, get_daemon_client
    reset_daemon_client()
    still = is_daemon_reachable(3.0)
    print(f'after_smokes_reachable={still}')
    log('T5', 'checkup:smoke:auth_preserved', 'token intact after smokes?', {'reachable': still})
    if still:
        try:
            get_daemon_client().call('system.health.ping', {'echo': 'post-smoke'}, timeout=5)
            log('T5', 'checkup:smoke:ping', 'post-smoke ping ok', {'ok': True})
        except Exception as exc:
            all_ok = False
            still = False
            log('T5', 'checkup:smoke:ping', 'post-smoke ping failed', {'ok': False, 'error': str(exc)})
    return {'ok': all_ok and still, 'results': results, 'auth_ok': still}


def check_feature_sanity() -> dict:
    section('FEATURE_SANITY')
    issues = []
    # Hypervisor registry
    from modules.system.hypervisors import registry
    dets = registry.detect_all()
    if len(dets) != 5:
        issues.append(f'hv providers expected 5 got {len(dets)}')
    log('T6', 'checkup:hv', 'detect_all', {'count': len(dets), 'ids': [d.get('provider_id') for d in dets]})

    # VPN status schema
    from modules.network.ztna_control import detect_installed_vpns
    vpns = detect_installed_vpns()
    if len(vpns) != 4:
        issues.append(f'vpn clients expected 4 got {len(vpns)}')
    for v in vpns:
        caps = v.get('capabilities') or {}
        for k in ('connect', 'disconnect', 'switch_domain', 'list_domains'):
            if k not in caps:
                issues.append(f"vpn {v.get('id')} missing capability {k}")
    tw = next((v for v in vpns if v.get('id') == 'twingate'), None)
    if tw and tw.get('installed') and not (tw.get('capabilities') or {}).get('switch_domain'):
        issues.append('twingate installed but switch_domain=false (veto violation)')
    log('T6', 'checkup:vpn', 'detect_installed_vpns', {
        'count': len(vpns),
        'twingate_installed': bool(tw and tw.get('installed')),
        'twingate_switch': bool(tw and (tw.get('capabilities') or {}).get('switch_domain')),
    })

    # Topology snapshot (may be slow)
    try:
        from modules.network.topology_snapshot import collect_topology_snapshot
        snap = collect_topology_snapshot()
        nodes = snap.get('nodes') if isinstance(snap, dict) else None
        log('T6', 'checkup:topology', 'snapshot', {
            'ok': isinstance(snap, dict),
            'nodes': len(nodes or []),
            'edges': len((snap.get('edges') if isinstance(snap, dict) else None) or []),
        })
        print(f'topology nodes={len(nodes or [])}')
    except Exception as exc:
        issues.append(f'topology: {exc}')
        log('T6', 'checkup:topology', 'snapshot failed', {'error': str(exc)})

    # Destructive guard import
    from core.destructive_guard import check_destructive_allowed
    try:
        check_destructive_allowed('checkup_probe')
        log('T6', 'checkup:guard', 'destructive_guard callable', {'ok': True})
    except Exception as exc:
        # Blocked is OK; crash is not
        from core.destructive_guard import DestructiveBlockedError
        if isinstance(exc, DestructiveBlockedError):
            log('T6', 'checkup:guard', 'destructive_guard blocked (ok)', {'ok': True})
        else:
            issues.append(f'destructive_guard: {exc}')
            log('T6', 'checkup:guard', 'destructive_guard error', {'ok': False, 'error': str(exc)})

    print(f'issues={issues}')
    log('T6', 'checkup:feature_sanity', 'done', {'ok': not issues, 'issues': issues})
    return {'ok': not issues, 'issues': issues}


def main() -> int:
    if LOG.exists():
        LOG.unlink()
    summary = {}
    summary['pytest'] = check_pytest()
    summary['compile'] = check_compile()
    summary['imports'] = check_imports()
    summary['rpc'] = check_rpc()
    summary['smokes'] = check_smokes()
    summary['features'] = check_feature_sanity()

    section('SUMMARY')
    keys = ['pytest', 'compile', 'imports', 'rpc', 'smokes', 'features']
    overall = all(summary[k].get('ok') for k in keys)
    for k in keys:
        print(f"  {k}: {'PASS' if summary[k].get('ok') else 'FAIL'}")
    print(f'OVERALL: {"PASS" if overall else "FAIL"}')
    log('SUM', 'checkup:summary', 'overall', {
        'overall': overall,
        'parts': {k: bool(summary[k].get('ok')) for k in keys},
    })
    return 0 if overall else 1


if __name__ == '__main__':
    raise SystemExit(main())
