import json
from unittest.mock import Mock, patch

import pytest
from requests.exceptions import ReadTimeout

from tplinkrouterc6u import ClientError, SessionExpired, TplinkRouterSG


@pytest.fixture(params=[False, True], ids=['encrypted', 'plain'])
def session(request):
    client = TplinkRouterSG('http://router.invalid', 'unused')
    client._logged = True
    client._plain_body = request.param
    client._stok = 'session'
    client._sysauth = 'cookie'
    client._aes_encrypt = Mock(return_value='encrypted')
    client._build_request_signature = Mock(return_value='signature')
    with patch('tplinkrouterc6u.client.sg.post') as post:
        def send(payload, **kwargs):
            post.return_value.json.return_value = payload if request.param else {'data': 'encrypted'}
            post.return_value.text = json.dumps(post.return_value.json.return_value)
            client._aes_decrypt = Mock(return_value=json.dumps(payload))
            return client.request('admin/status?form=all', 'operation=read', **kwargs)

        yield send, post


@pytest.mark.parametrize('error', [{'errorcode': 'timeout'}, {'data': {'errorcode': 'timeout'}}])
def test_expired_session(session, error):
    send, post = session
    with pytest.raises(SessionExpired) as caught:
        send({'success': False, **error})
    assert isinstance(caught.value, ClientError)
    post.assert_called_once()


def test_other_errors_and_successful_data_are_not_expiry(session):
    send, _ = session
    with pytest.raises(ClientError) as caught:
        send({'success': False, 'errorcode': 'invalid_request', 'data': {'errorcode': 'timeout'}})
    assert not isinstance(caught.value, SessionExpired)
    assert send({'success': True, 'data': {'errorcode': 'timeout'}}) == {'errorcode': 'timeout'}


def test_ignore_errors_preserves_response(session):
    send, _ = session
    payload = {'success': False, 'errorcode': 'timeout'}
    assert send(payload, ignore_errors=True) == payload


def test_transport_timeout_propagates(session):
    send, post = session
    post.side_effect = ReadTimeout()
    with pytest.raises(ReadTimeout):
        send({})
    post.assert_called_once()
