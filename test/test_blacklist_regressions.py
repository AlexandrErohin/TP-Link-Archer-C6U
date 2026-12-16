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


def test_duplicate_dhcp_mac_refuses_removal(router):
    mac = '02-00-00-00-00-01'
    router.request = Mock(return_value=[{'mac': mac}, {'mac': mac.replace('-', ':')}])
    with pytest.raises(ClientException, match='Ambiguous MAC'):
        router.delete_ipv4_reservation(mac)
    assert router.request.call_count == 1
