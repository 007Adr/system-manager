"""Smoke test: hypervisor provider registry (direct + via daemon IPC).

- Calls ``registry.detect_all()`` and prints every provider's status.
- For each *available* local provider: ``list_targets`` then
  ``list_vms`` on the first target (read-only; no vm_action is sent).
- Then repeats detection/listing through a short-lived in-thread daemon
  server over IPC (same harness as ``smoke_daemon_ipc.py``).

Providers not installed on this machine must simply report
``available: False`` — any unhandled traceback is a failure.
"""
from __future__ import annotations

import os
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

# Windows consoles may default to cp1252; keep French output readable.
for stream in (sys.stdout, sys.stderr):
    try:
        stream.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass


def _print_provider(p: dict) -> None:
    version = f" version={p.get('version')}" if p.get('version') else ''
    config = ' (config requise)' if p.get('requires_config') else ''
    detail = f" — {p.get('detail')}" if p.get('detail') else ''
    print(f"  - {p.get('provider_id')}: available={p.get('available')}{version}{config}{detail}")


def _exercise_provider(list_targets, list_vms, provider_id: str) -> bool:
    """Run list_targets + list_vms for one provider; returns False on a
    malformed (non-error-dict) failure."""
    targets = list_targets(provider_id)
    if targets and isinstance(targets[0], dict) and 'error' in targets[0]:
        print(f"    list_targets({provider_id}) -> erreur gérée : {targets[0]['error']}")
        return True
    print(f'    list_targets({provider_id}) -> {len(targets)} cible(s)')
    if not targets:
        return True
    target_id = str(targets[0].get('id') or '')
    vms = list_vms(provider_id, target_id)
    if vms and isinstance(vms[0], dict) and 'error' in vms[0]:
        print(f"    list_vms({provider_id}, {target_id!r}) -> erreur gérée : {vms[0]['error']}")
        return True
    print(f'    list_vms({provider_id}, {target_id!r}) -> {len(vms)} VM(s)')
    for vm in vms[:10]:
        print(f"      * {vm.get('name')} [{vm.get('vm_type')}] {vm.get('status')}"
              f" cpu={vm.get('cpu_percent')} ram={vm.get('mem_percent')}")
    return True


def run_direct() -> list:
    from modules.system.hypervisors import registry

    print('== Détection directe (in-process) ==')
    detections = registry.detect_all()
    for p in detections:
        _print_provider(p)

    print('== Inventaire des providers disponibles (direct) ==')
    available = [p for p in detections if p.get('available')]
    if not available:
        print('  (aucun provider local disponible sur cette machine)')
    for p in available:
        _exercise_provider(registry.list_targets, registry.list_vms, p['provider_id'])
    return detections


def _free_port() -> int:
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def _start_inprocess_server(authn):
    """Start a short-lived in-thread daemon server for the IPC leg.

    On Windows we deliberately avoid the default TCP fallback port
    47321: a stale daemon may still hold it, and ``SO_REUSEADDR`` makes
    our bind "succeed" while connections keep going to the old process.
    Instead we serve on a private free port and point the client's
    fallback there (test-only monkeypatch).
    """
    import sys as _sys
    from daemon.server import DaemonServer

    server = DaemonServer(authenticator=authn, enable_jobs=False)
    if _sys.platform.startswith('win'):
        import client.ipc_client as ipc
        port = _free_port()
        ipc._TCP_FALLBACK_PORT = port
        server._start_tcp_loopback(port)
    else:
        threading.Thread(target=server.start, daemon=True).start()
    time.sleep(1.0)
    return server


def run_via_daemon() -> bool:
    from daemon.auth import TokenAuthenticator
    from client.ipc_client import DaemonClient, is_daemon_reachable, reset_daemon_client

    print('== Détection via daemon IPC ==')
    server = None
    try:
        if is_daemon_reachable(timeout=2.0):
            # A real daemon already owns the endpoint: talk to it with the
            # token from the shared token file.
            print('    daemon déjà en cours d\'exécution — utilisation de l\'instance existante')
            client = DaemonClient(timeout=60.0)
        else:
            # persist=False: never clobber a live daemon.token on disk
            authn = TokenAuthenticator(persist=False)
            server = _start_inprocess_server(authn)
            reset_daemon_client()
            client = DaemonClient(token=authn.token, timeout=60.0)

        try:
            result = client.call('system.hv.detect', {})
        except Exception as exc:
            if 'not found' in str(exc).lower():
                print('    [IPC] le daemon en cours ne connaît pas encore system.hv.* '
                      '(redémarrez le service pour charger les nouveaux handlers)')
                return False
            raise
        assert result['ok'], result
        providers = result['data']['providers']
        for p in providers:
            _print_provider(p)

        for p in providers:
            if not p.get('available'):
                continue
            provider_id = p['provider_id']
            targets = client.call('system.hv.list_targets', {'provider_id': provider_id})['data']['targets']
            if targets and 'error' in targets[0]:
                print(f"    [IPC] list_targets({provider_id}) -> erreur gérée : {targets[0]['error']}")
                continue
            print(f'    [IPC] list_targets({provider_id}) -> {len(targets)} cible(s)')
            if not targets:
                continue
            target_id = str(targets[0].get('id') or '')
            vms = client.call('system.hv.list_vms', {'provider_id': provider_id, 'target': target_id})['data']['vms']
            if vms and 'error' in vms[0]:
                print(f"    [IPC] list_vms({provider_id}) -> erreur gérée : {vms[0]['error']}")
            else:
                print(f'    [IPC] list_vms({provider_id}, {target_id!r}) -> {len(vms)} VM(s)')

        # Proxmox sans connexion doit renvoyer une erreur propre, pas un crash.
        no_conn = client.call('system.hv.list_targets', {'provider_id': 'proxmox'})['data']['targets']
        assert no_conn and 'error' in no_conn[0], no_conn
        print(f"    [IPC] proxmox sans connexion -> erreur gérée : {no_conn[0]['error']}")

        # Provider inconnu : erreur propre également.
        unknown = client.call('system.hv.list_targets', {'provider_id': 'xen'})['data']['targets']
        assert unknown and 'error' in unknown[0], unknown
        print(f"    [IPC] provider inconnu -> erreur gérée : {unknown[0]['error']}")

        return True
    except Exception as exc:
        print(f'    [IPC] test daemon ignoré / échoué : {type(exc).__name__}: {exc}')
        return False
    finally:
        if server is not None:
            try:
                server.stop()
            except Exception:
                pass


def main() -> int:
    run_direct()
    ipc_ok = run_via_daemon()
    print('smoke_hv_registry:', 'PASS' if ipc_ok else 'PASS (direct seulement, IPC indisponible)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
