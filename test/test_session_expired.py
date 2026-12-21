import json
from unittest.mock import Mock, patch

import pytest
from requests.exceptions import ReadTimeout

from tplinkrouterc6u import (
    ClientError,
    SessionExpired,
    TplinkRouter,
    TplinkRouterSG,
    TplinkRouterV1_11,
)


def _logged(client):
    client._logged = True
    client._stok = 'session'
    client._sysauth = 'cookie'
    client._seq = '1'
    return client


def _json_response(payload):
    response = Mock()
    response.json.return_value = payload
    response.text = json.dumps(payload)
    return response


@pytest.fixture(params=['v1_11', 'c6u'], ids=['plain', 'aes'])
def luci_request(request):
    if request.param == 'v1_11':
        client = _logged(TplinkRouterV1_11('http://router.invalid', 'unused'))

        def send(payload, **kwargs):
            with patch('tplinkrouterc6u.client.c6u.post', return_value=_json_response(payload)):
                return client.request('admin/status?form=all', 'operation=read', **kwargs)

        return client, send

    client = _logged(TplinkRouter('http://router.invalid', 'unused'))

    def send(payload, **kwargs):
        # Plain LuCI expiry answers have no encrypted data block.
        outer = payload if 'data' not in payload else {'data': 'encrypted'}
        response = _json_response(outer)
        with patch('tplinkrouterc6u.client.c6u.post', return_value=response), \
                patch.object(client, '_prepare_data', return_value={'sign': 's', 'data': 'e'}), \
                patch.object(client._encryption, 'aes_decrypt', return_value=json.dumps(payload)):
            return client.request('admin/status?form=all', 'operation=read', **kwargs)

    return client, send


@pytest.mark.parametrize('error', [
    {'success': False, 'errorcode': 'timeout'},
    {'success': False, 'data': {'errorcode': 'timeout'}},
])
def test_luci_request_raises_session_expired(luci_request, error):
    _, send = luci_request
    with pytest.raises(SessionExpired) as caught:
        send(error)
    assert isinstance(caught.value, ClientError)


def test_luci_other_errors_and_successful_data_are_not_expiry(luci_request):
    _, send = luci_request
    with pytest.raises(ClientError) as caught:
        send({'success': False, 'errorcode': 'invalid_request', 'data': {'errorcode': 'timeout'}})
    assert not isinstance(caught.value, SessionExpired)
    assert send({'success': True, 'data': {'errorcode': 'timeout'}}) == {'errorcode': 'timeout'}


def test_luci_ignore_errors_preserves_response(luci_request):
    _, send = luci_request
    payload = {'success': False, 'errorcode': 'timeout'}
    assert send(payload, ignore_errors=True) == payload


def test_luci_transport_timeout_propagates(luci_request):
    client, _ = luci_request
    target = 'tplinkrouterc6u.client.c6u.post'
    with patch(target, side_effect=ReadTimeout()), \
            patch.object(client, '_prepare_data', return_value='prepared'):
        with pytest.raises(ReadTimeout):
            client.request('admin/status?form=all', 'operation=read')


def test_c6u_outer_timeout_when_decrypt_fails():
    client = _logged(TplinkRouter('http://router.invalid', 'unused'))
    payload = {'success': False, 'errorcode': 'timeout', 'data': 'encrypted'}
    response = _json_response(payload)
    with patch('tplinkrouterc6u.client.c6u.post', return_value=response), \
            patch.object(client, '_prepare_data', return_value={'sign': 's', 'data': 'e'}), \
            patch.object(client._encryption, 'aes_decrypt', side_effect=ValueError('bad padding')):
        with pytest.raises(SessionExpired):
            client.request('admin/status?form=all', 'operation=read')


@pytest.fixture(params=[False, True], ids=['encrypted', 'plain'])
def sg_request(request):
    client = _logged(TplinkRouterSG('http://router.invalid', 'unused'))
    client._plain_body = request.param
    client._aes_encrypt = Mock(return_value='encrypted')
    client._build_request_signature = Mock(return_value='signature')

    def send(payload, **kwargs):
        outer = payload if request.param else {'data': 'encrypted'}
        response = _json_response(outer)
        client._aes_decrypt = Mock(return_value=json.dumps(payload))
        with patch('tplinkrouterc6u.client.sg.post', return_value=response):
            return client.request('admin/status?form=all', 'operation=read', **kwargs)

    return client, send


@pytest.mark.parametrize('error', [
    {'success': False, 'errorcode': 'timeout'},
    {'success': False, 'data': {'errorcode': 'timeout'}},
])
def test_sg_request_raises_session_expired(sg_request, error):
    _, send = sg_request
    with pytest.raises(SessionExpired) as caught:
        send(error)
    assert isinstance(caught.value, ClientError)


def test_sg_other_errors_and_successful_data_are_not_expiry(sg_request):
    _, send = sg_request
    with pytest.raises(ClientError) as caught:
        send({'success': False, 'errorcode': 'invalid_request', 'data': {'errorcode': 'timeout'}})
    assert not isinstance(caught.value, SessionExpired)
    assert send({'success': True, 'data': {'errorcode': 'timeout'}}) == {'errorcode': 'timeout'}


def test_sg_ignore_errors_preserves_response(sg_request):
    _, send = sg_request
    payload = {'success': False, 'errorcode': 'timeout'}
    assert send(payload, ignore_errors=True) == payload


def test_sg_transport_timeout_propagates(sg_request):
    client, _ = sg_request
    with patch('tplinkrouterc6u.client.sg.post', side_effect=ReadTimeout()) as post:
        with pytest.raises(ReadTimeout):
            client.request('admin/status?form=all', 'operation=read')
        post.assert_called_once()


@pytest.mark.parametrize('expired', [True, False], ids=['session-expiry', 'transport-timeout'])
def test_sg_does_not_replay_writes(sg_request, expired):
    client, _ = sg_request
    payload = {'success': False, 'errorcode': 'timeout'}
    response = _json_response(payload if client._plain_body else {'data': 'encrypted'})
    client._aes_decrypt = Mock(return_value=json.dumps(payload))
    with patch('tplinkrouterc6u.client.sg.post', return_value=response) as post:
        if not expired:
            post.side_effect = ReadTimeout()
        with pytest.raises(SessionExpired if expired else ReadTimeout):
            client.request('admin/forwarding?form=virtualServers', 'operation=update&key=test')
        post.assert_called_once()


def test_sg_outer_timeout_when_decrypt_fails():
    client = _logged(TplinkRouterSG('http://router.invalid', 'unused'))
    client._aes_encrypt = Mock(return_value='encrypted')
    client._build_request_signature = Mock(return_value='signature')
    payload = {'success': False, 'errorcode': 'timeout'}
    response = _json_response(payload)
    with patch('tplinkrouterc6u.client.sg.post', return_value=response):
        with pytest.raises(SessionExpired):
            client.request('admin/status?form=all', 'operation=read')


def test_mesh_first_probe_does_not_latch_on_real_session_expired():
    client = _logged(TplinkRouterV1_11('http://router.invalid', 'unused'))
    timeout = _json_response({'success': False, 'errorcode': 'timeout'})
    empty = _json_response({'success': True, 'data': []})
    with patch('tplinkrouterc6u.client.c6u.post', side_effect=[timeout, empty]) as post:
        with pytest.raises(SessionExpired):
            client.get_mesh_nodes()
        assert client._easymesh is None
        assert client._onemesh is None
        assert client.get_mesh_nodes() == []
        assert client._easymesh is True
        assert post.call_count == 2
