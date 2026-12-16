import json
from unittest.mock import Mock, patch

import pytest

from tplinkrouterc6u import TplinkRouterSG
from tplinkrouterc6u.common.exception import ClientError


@pytest.fixture
def router():
    return TplinkRouterSG('http://router.invalid', 'unused')


@pytest.mark.parametrize('method', ['get_mesh_nodes', 'get_mesh_clients'])
@pytest.mark.parametrize('failure', [TimeoutError(), ClientError('errorcode timeout')])
def test_mesh_retry_on_same_session(router, method, failure):
    router.request = Mock(side_effect=[failure, []])
    with pytest.raises(type(failure)):
        getattr(router, method)()
    assert getattr(router, method)() == []
    assert [c.args[0] for c in router.request.call_args_list] == [router._url_easymesh_device_list] * 2


def test_mesh_detail_timeout_is_not_an_empty_snapshot(router):
    router.request = Mock(side_effect=[[{'mac': '02-00-00-00-00-01'}], TimeoutError()])
    with pytest.raises(TimeoutError):
        router.get_mesh_clients()


def test_explicit_sg_unsupported_response_cached(router):
    router._logged = True
    router._stok = router._sysauth = 'mock'
    payload = {'success': False, 'errorcode': 'no such callback'}
    with patch.object(router, '_aes_encrypt', return_value='body'), \
         patch.object(router, '_build_request_signature', return_value='signature'), \
         patch.object(router, '_aes_decrypt', return_value=json.dumps(payload)), \
         patch('tplinkrouterc6u.client.sg.post') as post:
        post.return_value.json.return_value = {'data': 'encrypted'}
        assert router.get_mesh_nodes() == []
        assert router.get_mesh_clients() == []
        assert post.call_count == 2


def test_onemesh_timeout_does_not_disable_fallback(router):
    router._logged = True
    router._stok = router._sysauth = 'mock'
    unsupported = {'success': False, 'data': {'errorcode': 'no such callback'}}
    success = {'success': True, 'data': {}}
    with patch.object(router, '_aes_encrypt', return_value='body'), \
         patch.object(router, '_build_request_signature', return_value='signature'), \
         patch.object(router, '_aes_decrypt', side_effect=[json.dumps(unsupported), json.dumps(success)]), \
         patch('tplinkrouterc6u.client.sg.post') as post:
        response = Mock()
        response.json.return_value = {'data': 'encrypted'}
        response.text = ''
        post.side_effect = [response, TimeoutError(), response]
        with pytest.raises(TimeoutError):
            router.get_mesh_nodes()
        assert router.get_mesh_nodes() == []
        assert post.call_count == 3
        assert 'form=mesh_topology' in post.call_args.args[0]
