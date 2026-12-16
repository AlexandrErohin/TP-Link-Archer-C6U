from unittest.mock import Mock

import pytest

from tplinkrouterc6u import TplinkRouterSG
from tplinkrouterc6u.common.exception import ClientException


@pytest.fixture
def router():
    return TplinkRouterSG('http://router.invalid', 'unused')


def test_concurrent_blacklist_removal_cannot_report_success(router):
    target = {'mac': '02-00-00-00-00-01', 'name': 'target'}
    other = {'mac': '02-00-00-00-00-02', 'name': 'other'}
    router.request = Mock(side_effect=[[target, other], {}, []])
    with pytest.raises(ClientException, match='Unexpected blacklist change'):
        router.unblock_device(target['mac'])
    assert router.request.call_count == 3


def test_duplicate_mac_refuses_removal(router):
    mac = '02-00-00-00-00-01'
    router.request = Mock(return_value=[{'mac': mac}, {'mac': mac.replace('-', ':')}])
    with pytest.raises(ClientException, match='Ambiguous MAC'):
        router.unblock_device(mac)
    assert router.request.call_count == 1


def test_blacklist_reordering_is_not_a_conflict(router):
    rows = [{'mac': '02-00-00-00-00-0{}'.format(i)} for i in range(3)]
    router.request = Mock(side_effect=[rows, {}, [rows[2], rows[0]]])
    router.unblock_device(rows[1]['mac'])
    assert router.request.call_count == 3


def test_unreadable_blacklist_neighbour_does_not_block_removal(router):
    target = {'mac': '02-00-00-00-00-01', 'name': 'pr-test'}
    neighbours = [
        {'mac': '', 'name': 'no mac'},
        {'mac': 'not-a-mac', 'name': 'garbage'},
        {'name': 'missing key'},
        target,
    ]
    after = [
        {'mac': '', 'name': 'no mac'},
        {'mac': 'not-a-mac', 'name': 'garbage'},
        {'name': 'missing key'},
    ]
    router.request = Mock(side_effect=[neighbours, {}, after])
    router.unblock_device(target['mac'])
    assert router.request.call_count == 3


def test_blacklist_survivor_rename_is_not_a_conflict(router):
    target = {'mac': '02-00-00-00-00-01', 'name': 'target'}
    other = {'mac': '02-00-00-00-00-02', 'name': 'tv'}
    router.request = Mock(side_effect=[
        [target, other],
        {},
        [{'mac': '02-00-00-00-00-02', 'name': 'television'}],
    ])
    router.unblock_device(target['mac'])
    assert router.request.call_count == 3


def test_non_object_row_refuses_mac_lookup(router):
    router.request = Mock(return_value=['openvpn', {'mac': '02-00-00-00-00-01'}])
    with pytest.raises(ClientException, match='non-object'):
        router.unblock_device('02-00-00-00-00-01')
    assert router.request.call_count == 1


def test_duplicate_dhcp_mac_refuses_removal(router):
    mac = '02-00-00-00-00-01'
    router.request = Mock(return_value=[{'mac': mac}, {'mac': mac.replace('-', ':')}])
    with pytest.raises(ClientException, match='Ambiguous MAC'):
        router.delete_ipv4_reservation(mac)
    assert router.request.call_count == 1


def test_concurrent_dhcp_removal_cannot_report_success(router):
    target = {'mac': '02-00-00-00-00-01', 'ip': '10.0.0.1'}
    other = {'mac': '02-00-00-00-00-02', 'ip': '10.0.0.2'}
    router.request = Mock(side_effect=[[target, other], {}, []])
    with pytest.raises(ClientException, match='Unexpected reservation table change'):
        router.delete_ipv4_reservation(target['mac'])
    assert router.request.call_count == 3


def test_dhcp_reordering_is_not_a_conflict(router):
    rows = [
        {'mac': '02-00-00-00-00-00', 'ip': '10.0.0.10'},
        {'mac': '02-00-00-00-00-01', 'ip': '10.0.0.11'},
        {'mac': '02-00-00-00-00-02', 'ip': '10.0.0.12'},
    ]
    router.request = Mock(side_effect=[rows, {}, [rows[2], rows[0]]])
    router.delete_ipv4_reservation(rows[1]['mac'])
    assert router.request.call_count == 3
