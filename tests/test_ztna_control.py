"""Unit tests for modules.network.ztna_control (mocked subprocess / FS)."""
from __future__ import annotations

import sys
from unittest.mock import patch

import modules.network.ztna_control as ztna


def test_normalize_twingate_network():
    assert ztna._normalize_twingate_network('amad') == 'amad'
    assert ztna._normalize_twingate_network('amad.twingate.com') == 'amad'
    assert ztna._normalize_twingate_network('https://amad.twingate.com/') == 'amad'
    assert ztna._normalize_twingate_network('') == ''


def test_plausible_twingate_network_filters_infra():
    assert ztna._is_plausible_twingate_network('amad') is True
    assert ztna._is_plausible_twingate_network('relays-do') is False
    assert ztna._is_plausible_twingate_network('www') is False


def test_detect_installed_vpns_schema():
    vpns = ztna.detect_installed_vpns()
    assert isinstance(vpns, list)
    assert len(vpns) == 4
    ids = [v['id'] for v in vpns]
    assert ids == ['wireguard', 'tailscale', 'twingate', 'openvpn']
    for v in vpns:
        assert 'installed' in v
        assert 'service_running' in v
        assert 'connected' in v
        assert 'active_domain' in v
        assert 'domains' in v
        assert 'capabilities' in v
        caps = v['capabilities']
        for key in ('connect', 'disconnect', 'switch_domain', 'list_domains'):
            assert key in caps
        assert 'detail' in v


def test_twingate_switch_domain_true_on_windows_when_installed():
    if not sys.platform.startswith('win'):
        return
    with patch.object(ztna, '_resolve_twingate_binary', return_value=r'C:\Program Files\Twingate\Twingate.exe'), \
         patch.object(ztna, '_twingate_install_dir', return_value=r'C:\Program Files\Twingate'), \
         patch.object(ztna, 'is_twingate_running', return_value=(True, 'Twingate.exe')), \
         patch.object(ztna, '_service_status_windows', return_value='running'), \
         patch.object(ztna, '_detect_twingate_active_domain', return_value='amad'), \
         patch.object(ztna, '_remembered_twingate_domains', return_value=['amad']):
        status = ztna.get_vpn_status('twingate')
    assert status['installed'] is True
    assert status['capabilities']['switch_domain'] is True


def test_openvpn_is_read_only():
    status = ztna.get_vpn_status('openvpn')
    assert status['capabilities']['switch_domain'] is False
    assert status['capabilities']['connect'] is False
    ok, msg = ztna.activate_domain('openvpn', 'foo')
    assert ok is False
    assert 'lecture seule' in msg.lower() or 'OpenVPN' in msg


def test_activate_domain_empty():
    ok, msg = ztna.activate_domain('wireguard', '  ')
    assert ok is False
    assert 'vide' in msg.lower()


def test_compat_detect_ztna_clients():
    clients = ztna.detect_ztna_clients()
    assert isinstance(clients, list)
    for c in clients:
        assert c.client in ('wireguard', 'tailscale', 'twingate')
        assert isinstance(c.available, bool)


def test_activate_twingate_linux_sequence():
    calls = []

    def fake_run(cmd, timeout=12.0):
        calls.append(list(cmd))
        class R:
            returncode = 0
            stdout = ''
            stderr = ''
        return R()

    with patch.object(ztna, '_which', side_effect=lambda *names: 'twingate' if 'twingate' in names else ('sudo' if 'sudo' in names else '')), \
         patch.object(ztna, '_run', side_effect=fake_run), \
         patch.object(ztna, '_persist_twingate_domain'), \
         patch.object(sys, 'platform', 'linux'):
        # Force linux path via direct call
        ok, msg = ztna._activate_twingate_linux('amad')
    assert ok is True
    flat = [' '.join(c) for c in calls]
    assert any('stop' in f for f in flat)
    assert any('config network amad' in f for f in flat)
    assert any(f.endswith('start') or f.split()[-1] == 'start' for f in flat)


def test_list_domains_uses_status():
    with patch.object(ztna, 'get_vpn_status', return_value={
        'id': 'wireguard', 'domains': ['a', 'b'],
    }):
        assert ztna.list_domains('wireguard') == ['a', 'b']


def test_get_vpn_status_unknown_client():
    status = ztna.get_vpn_status('not-a-vpn')
    assert status['installed'] is False
    assert 'inconnu' in (status.get('detail') or '').lower()
