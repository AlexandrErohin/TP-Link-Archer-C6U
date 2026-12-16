from unittest.mock import Mock

import pytest

from tplinkrouterc6u import TplinkRouterSG
from tplinkrouterc6u.common.exception import ClientError


@pytest.fixture
def router():
    return TplinkRouterSG('http://router.invalid', 'unused')


@pytest.mark.parametrize('flag,mode', [(None, 'black'), ('off', None), ('unknown', 'white'), ('on', 'other')])
def test_access_status_must_be_complete(router, flag, mode):
    router.request = Mock(side_effect=[{'enable': flag}, {'access_mode': mode}])
    with pytest.raises(ClientError):
        router.get_access_control()


@pytest.mark.parametrize('forms', [
    [{}, [], []],
    [{'enable': 'off'}, [{'key': 'a', 'type': 'openvpn'}], []],
    [{'enable': 'off'}, [], [{'mac': '02-00-00-00-00-01'}]],
    [{'enable': 'off'}, [], None],
])
def test_incomplete_vpn_status(router, forms):
    router.request = Mock(side_effect=forms)
    with pytest.raises(ClientError):
        router.get_vpn_client_status()


def test_missing_dhcp_flag_is_unknown(router):
    router.request = Mock(return_value={})
    assert router.get_ipv4_status().lan_ipv4_dhcp_enable is None


def test_explicit_off_and_empty_tables_are_valid(router):
    router.request = Mock(side_effect=[{'lan_ipv4_dhcp_enable': 'Off'}, {'enable': 'off'}, [], {}])
    assert router.get_ipv4_status().lan_ipv4_dhcp_enable is False
    status = router.get_vpn_client_status()
    assert status.enabled is False
    assert status.servers == status.devices == []


def test_incomplete_vpn_device_identity(router):
    router.request = Mock(side_effect=[{'enable': 'on'}, [], [{'access': 'on'}]])
    with pytest.raises(ClientError, match='MAC'):
        router.get_vpn_client_status()
