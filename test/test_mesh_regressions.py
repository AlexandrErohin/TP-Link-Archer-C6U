from unittest.mock import Mock

import pytest

from tplinkrouterc6u import TplinkRouterSG
from tplinkrouterc6u.common.exception import ClientError, SessionExpired


@pytest.fixture
def router():
    return TplinkRouterSG('http://router.invalid', 'unused')


@pytest.mark.parametrize('error', [ClientError('HTTP 500'), ClientError('HTTP 502'), TimeoutError()])
def test_failed_initial_probes_are_not_repeated(router, error):
    router.request = Mock(side_effect=error)
    assert router.get_mesh_nodes() == []
    assert router.get_mesh_clients() == []
    assert router.get_mesh_nodes() == []
    assert [c.args[0] for c in router.request.call_args_list] == [
        router._url_easymesh_device_list, router._url_easymesh_sclient_list,
        router._url_onemesh_topology,
    ]


@pytest.mark.parametrize('one_mesh', [False, True])
@pytest.mark.parametrize('first,second', [
    ('get_mesh_nodes', 'get_mesh_clients'), ('get_mesh_clients', 'get_mesh_nodes'),
])
def test_supported_form_recovers_on_next_scan(router, one_mesh, first, second):
    prefix = [ClientError('HTTP 502'), ClientError('HTTP 502')] if one_mesh else []
    empty = {} if one_mesh else []
    router.request = Mock(side_effect=prefix + [empty, TimeoutError(), empty])
    assert getattr(router, first)() == []
    with pytest.raises(TimeoutError):
        getattr(router, second)()
    assert router.request.call_count == len(prefix) + 2
    assert getattr(router, first)() == []
    easy, fallback, one = (
        router._url_easymesh_device_list, router._url_easymesh_sclient_list,
        router._url_onemesh_topology)
    expected = [easy, fallback, one, one, one] if one_mesh else [easy] * 3
    assert [c.args[0] for c in router.request.call_args_list] == expected


@pytest.mark.parametrize('one_mesh', [False, True])
def test_expired_session_does_not_decide_support(router, one_mesh):
    prefix = [ClientError('HTTP 500'), ClientError('HTTP 500')] if one_mesh else []
    router.request = Mock(side_effect=prefix + [SessionExpired(), {} if one_mesh else []])
    with pytest.raises(SessionExpired):
        router.get_mesh_nodes()
    assert router.get_mesh_clients() == []
    easy, fallback, one = (
        router._url_easymesh_device_list, router._url_easymesh_sclient_list,
        router._url_onemesh_topology)
    expected = [easy, fallback, one, one] if one_mesh else [easy, easy]
    assert [c.args[0] for c in router.request.call_args_list] == expected


def test_detail_expiry_reaches_caller(router):
    router.request = Mock(side_effect=[[{'mac': '02-00-00-00-00-01'}], SessionExpired()])
    with pytest.raises(SessionExpired):
        router.get_mesh_clients()
