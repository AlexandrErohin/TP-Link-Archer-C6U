from unittest.mock import Mock

import pytest

from tplinkrouterc6u import AccessControlStatus, TplinkRouterSG
from tplinkrouterc6u.common.exception import ClientError


@pytest.fixture
def router():
    return TplinkRouterSG('http://router.invalid', 'unused')


@pytest.mark.parametrize('flag,mode', [(None, 'black'), ('off', None), ('unknown', 'white'), ('on', 'other')])
def test_access_status_must_be_complete(router, flag, mode):
    router.request = Mock(side_effect=[{'enable': flag}, {'access_mode': mode}])
    with pytest.raises(ClientError):
        router.get_access_control()


@pytest.mark.parametrize('flag,mode,expected', [
    ('on', 'white', AccessControlStatus(enable=True, mode='whitelist')),
    ('enable', 'Black', AccessControlStatus(enable=True, mode='blacklist')),
    ('disable', 'WHITE', AccessControlStatus(enable=False, mode='whitelist')),
    ('OFF', 'black', AccessControlStatus(enable=False, mode='blacklist')),
])
def test_access_status_accepts_flag_synonyms_and_mode_case(router, flag, mode, expected):
    router.request = Mock(side_effect=[{'enable': flag}, {'access_mode': mode}])
    assert router.get_access_control() == expected


@pytest.mark.parametrize('forms', [
    [{}, [], []],
    [{'enable': 'off'}, [{'key': 'a', 'type': 'openvpn'}], []],
    [{'enable': 'off'}, [], [{'mac': '02-00-00-00-00-01'}]],
    [{'enable': 'off'}, [], None],
    [{'enable': 'on'}, ['openvpn'], []],
])
def test_incomplete_vpn_status(router, forms):
    router.request = Mock(side_effect=forms)
    with pytest.raises(ClientError):
        router.get_vpn_client_status()


def test_missing_dhcp_flag_is_unknown(router):
    router.request = Mock(return_value={})
    assert router.get_ipv4_status().lan_ipv4_dhcp_enable is None


@pytest.mark.parametrize('value,expected', [
    ('Off', False),
    ('disable', False),
    ('enable', True),
    ('ON', True),
    (None, None),
    ('', None),
    ('maybe', None),
])
def test_optional_dhcp_flag_values(router, value, expected):
    router.request = Mock(return_value={'lan_ipv4_dhcp_enable': value})
    assert router.get_ipv4_status().lan_ipv4_dhcp_enable is expected


def test_explicit_off_and_empty_tables_are_valid(router):
    router.request = Mock(side_effect=[{'lan_ipv4_dhcp_enable': 'Off'}, {'enable': 'off'}, [], {}])
    assert router.get_ipv4_status().lan_ipv4_dhcp_enable is False
    status = router.get_vpn_client_status()
    assert status.enabled is False
    assert status.servers == status.devices == []


def test_vpn_status_accepts_list_envelope_and_flag_synonyms(router):
    router.request = Mock(side_effect=[
        {'enable': 'enable'},
        {'list': [{'key': 'a', 'type': 'openvpn', 'enable': 'disable', 'des': 'A'}]},
        {'list': [{'mac': 'AA:BB:CC:DD:EE:FF', 'access': 'on', 'name': 'd'}]},
    ])
    status = router.get_vpn_client_status()
    assert status.enabled is True
    assert status.servers[0].active is False
    assert status.devices[0].enabled is True
    assert status.devices[0].macaddr == 'AA-BB-CC-DD-EE-FF'


def test_set_vpn_client_server_accepts_list_envelope(router):
    calls = []

    def request(path, data, ignore_response=False, ignore_errors=False):
        calls.append((path, data))
        if 'operation=update' in data:
            return {}
        return {'list': [{'key': 'a', 'type': 'openvpn', 'enable': 'off', 'des': 'A'}]}

    router.request = request
    router.set_vpn_client_server('a', True)
    assert any('operation=update' in data for _, data in calls)


def test_set_vpn_client_device_accepts_list_envelope(router):
    calls = []

    def request(path, data, ignore_response=False, ignore_errors=False):
        calls.append((path, data))
        if 'operation=update' in data:
            return {}
        return {'list': [{'mac': 'AA:BB:CC:DD:EE:FF', 'access': 'on', 'name': 'd'}]}

    router.request = request
    router.set_vpn_client_device('AA-BB-CC-DD-EE-FF', False)
    assert any('operation=update' in data for _, data in calls)


def test_incomplete_vpn_device_identity(router):
    router.request = Mock(side_effect=[{'enable': 'on'}, [], [{'access': 'on'}]])
    with pytest.raises(ClientError, match='MAC'):
        router.get_vpn_client_status()


def test_vpn_status_rejects_non_object_device_row(router):
    router.request = Mock(side_effect=[{'enable': 'on'}, [], ['AA:BB:CC:DD:EE:FF']])
    with pytest.raises(ClientError, match='non-object'):
        router.get_vpn_client_status()


@pytest.mark.parametrize('index', [0, 1])
@pytest.mark.parametrize('form', [{}, {'enabled': None}, {'enabled': ''}, {'enabled': 'unknown'}])
def test_invalid_vpn_server_flag_is_not_disabled(router, index, form):
    responses = [{'enabled': 'on'}, {'enabled': 'off'}, [], []]
    responses[index] = form
    router.request = Mock(side_effect=responses)
    with pytest.raises(ClientError, match='enabled'):
        router.get_vpn_status()


@pytest.mark.parametrize('openvpn,pptp,expected', [
    ('enable', 'disable', (True, False)),
    ('ENABLE', 'off', (True, False)),
    ('on', '0', (True, False)),
])
def test_vpn_server_flag_synonyms(router, openvpn, pptp, expected):
    router.request = Mock(side_effect=[
        {'enabled': openvpn}, {'enabled': pptp}, [], [],
    ])
    status = router.get_vpn_status()
    assert (status.openvpn_enable, status.pptpvpn_enable) == expected


@pytest.mark.parametrize('form', [{}, {'enable': None}, {'enable': ''}, {'enable': 'unknown'}])
def test_unreadable_isolation_status_is_unknown(router, form):
    router.request = Mock(side_effect=[form, []])
    assert router.get_device_isolation().enable is None


@pytest.mark.parametrize('desired', [True, False])
@pytest.mark.parametrize('form', [{}, {'enable': None}, {'enable': ''}, {'enable': 'unknown'}])
def test_isolation_write_requires_valid_readback(router, desired, form):
    router.request = Mock(side_effect=[{}, form])
    with pytest.raises(ClientError, match='enable'):
        router.set_device_isolation(desired)
    assert router.request.call_count == 2


@pytest.mark.parametrize('flag,expected', [(True, True), (False, False), ('true', True), ('false', False)])
def test_isolation_read_and_verification_agree(router, flag, expected):
    router.request = Mock(side_effect=[{'enable': flag}, [], {}, {'enable': flag}])
    assert router.get_device_isolation().enable is expected
    router.set_device_isolation(expected)


@pytest.mark.parametrize('openvpn,pptp,expected', [
    ({}, [{}], (0, 1)),
    ([{}], {}, (1, 0)),
    ({'list': [{}, {}]}, [{}], (2, 1)),
    ([{}], {'list': [{}, {}]}, (1, 2)),
    ({'list': [{}]}, {'list': [{}]}, (1, 1)),
])
def test_vpn_client_counts_are_independent(router, openvpn, pptp, expected):
    router.request = Mock(side_effect=[{'enabled': 'on'}, {'enabled': 'on'}, openvpn, pptp])
    status = router.get_vpn_status()
    assert (status.openvpn_clients_total, status.pptpvpn_clients_total) == expected


@pytest.mark.parametrize('openvpn,pptp', [({'list': None}, []), ({}, {'list': 'invalid'})])
def test_vpn_client_counts_reject_malformed_lists(router, openvpn, pptp):
    router.request = Mock(side_effect=[{'enabled': 'on'}, {'enabled': 'on'}, openvpn, pptp])
    with pytest.raises(ClientError, match='without a list'):
        router.get_vpn_status()
