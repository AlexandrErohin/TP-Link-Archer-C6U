import json
from contextlib import nullcontext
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


EXPIRY_SHAPES = [
    {'success': False, 'errorcode': 'timeout'},
    {'success': False, 'data': {'errorcode': 'timeout'}},
]
OTHER_ERRORS = [
    {'success': False, 'errorcode': 'invalid_request'},
    {'success': False, 'errorcode': 'invalid_request', 'data': {'errorcode': 'timeout'}},
]


@pytest.mark.parametrize('error', EXPIRY_SHAPES, ids=['top', 'nested'])
def test_luci_ignore_errors_still_raises_session_expired(luci_request, error):
    _, send = luci_request
    with pytest.raises(SessionExpired):
        send(error, ignore_errors=True)


@pytest.mark.parametrize('error', OTHER_ERRORS, ids=['top', 'nested_timeout_under_other_code'])
def test_luci_ignore_errors_preserves_other_errors(luci_request, error):
    _, send = luci_request
    assert send(error, ignore_errors=True) == error


@pytest.mark.parametrize('ignore_errors', [False, True])
def test_c6u_encrypted_expiry_with_empty_data(ignore_errors):
    # "data": "" decrypts to {}, so only the raw envelope shows the expiry.
    client = _logged(TplinkRouter('http://router.invalid', 'unused'))
    response = _json_response({'success': False, 'errorcode': 'timeout', 'data': ''})
    with patch('tplinkrouterc6u.client.c6u.post', return_value=response), \
            patch.object(client, '_prepare_data', return_value='prepared'):
        with pytest.raises(SessionExpired):
            client.request('admin/status?form=all', 'operation=read', ignore_errors=ignore_errors)


@pytest.mark.parametrize('router_class', [TplinkRouter, TplinkRouterV1_11], ids=['aes', 'plain'])
@pytest.mark.parametrize('outer', [
    {'success': False, 'errorcode': 'timeout'},
    {'success': False, 'errorcode': 'timeout', 'data': ''},
    {'success': False, 'data': {'errorcode': 'timeout'}},
], ids=['top', 'empty_data', 'nested'])
def test_device_isolation_raises_session_expired(router_class, outer):
    # Device Isolation goes through _request_form, which sends ignore_errors=True.
    client = _logged(router_class('http://router.invalid', 'unused'))
    with patch('tplinkrouterc6u.client.c6u.post', return_value=_json_response(outer)), \
            patch.object(client, '_prepare_data', return_value='prepared'):
        with pytest.raises(SessionExpired):
            client.get_device_isolation()
        with pytest.raises(SessionExpired):
            client.set_device_isolation(True)


@pytest.mark.parametrize('router_class', [TplinkRouter, TplinkRouterV1_11], ids=['aes', 'plain'])
def test_device_isolation_rejects_success_false_without_errorcode(router_class):
    client = _logged(router_class('http://router.invalid', 'unused'))
    with patch('tplinkrouterc6u.client.c6u.post', return_value=_json_response({'success': False})) as post, \
            patch.object(client, '_prepare_data', return_value='prepared'):
        with pytest.raises(ClientError) as caught:
            client.get_device_isolation()
        assert not isinstance(caught.value, SessionExpired)
        post.reset_mock()
        with pytest.raises(ClientError):
            client.set_device_isolation(True)
        # The rejected write is reported at once, not as a readback mismatch.
        assert post.call_count == 1


@pytest.mark.parametrize('answer', [{'data': ''}, {'success': True, 'data': ''}], ids=['bare', 'success'])
def test_c6u_encrypted_empty_data_without_error_stays_empty(answer):
    # Not an error: still {} (an empty isolation list), not the raw envelope.
    client = _logged(TplinkRouter('http://router.invalid', 'unused'))
    with patch('tplinkrouterc6u.client.c6u.post', return_value=_json_response(answer)), \
            patch.object(client, '_prepare_data', return_value='prepared'):
        assert client.request('admin/status?form=all', 'operation=read', ignore_errors=True) == {}
        status = client.get_device_isolation()
    assert status.enable is None
    assert status.devices == []


@pytest.mark.parametrize('answer', [
    {'success': False, 'data': ''},
    {'success': False, 'errorcode': 'no such callback', 'data': ''},
], ids=['success_false', 'errorcode'])
def test_c6u_encrypted_error_with_empty_data(answer):
    # "data": "" decrypts to {}; ignore_errors must still hand back the envelope.
    client = _logged(TplinkRouter('http://router.invalid', 'unused'))
    with patch('tplinkrouterc6u.client.c6u.post', return_value=_json_response(answer)) as post, \
            patch.object(client, '_prepare_data', return_value='prepared'):
        assert client.request('admin/status?form=all', 'operation=read', ignore_errors=True) == answer
        with pytest.raises(ClientError) as caught:
            client.get_device_isolation()
        assert not isinstance(caught.value, SessionExpired)
        post.reset_mock()
        with pytest.raises(ClientError):
            client.set_device_isolation(True)
        assert post.call_count == 1


def test_luci_transport_timeout_propagates(luci_request):
    client, _ = luci_request
    target = 'tplinkrouterc6u.client.c6u.post'
    with patch(target, side_effect=ReadTimeout()), \
            patch.object(client, '_prepare_data', return_value='prepared'):
        with pytest.raises(ReadTimeout):
            client.request('admin/status?form=all', 'operation=read')


@pytest.mark.parametrize('ignore_errors', [False, True])
def test_c6u_outer_timeout_when_decrypt_fails(ignore_errors):
    client = _logged(TplinkRouter('http://router.invalid', 'unused'))
    payload = {'success': False, 'errorcode': 'timeout', 'data': 'encrypted'}
    response = _json_response(payload)
    with patch('tplinkrouterc6u.client.c6u.post', return_value=response), \
            patch.object(client, '_prepare_data', return_value={'sign': 's', 'data': 'e'}), \
            patch.object(client._encryption, 'aes_decrypt', side_effect=ValueError('bad padding')):
        with pytest.raises(SessionExpired):
            client.request('admin/status?form=all', 'operation=read', ignore_errors=ignore_errors)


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


@pytest.mark.parametrize('error', EXPIRY_SHAPES, ids=['top', 'nested'])
def test_sg_ignore_errors_still_raises_session_expired(sg_request, error):
    _, send = sg_request
    with pytest.raises(SessionExpired):
        send(error, ignore_errors=True)


@pytest.mark.parametrize('error', OTHER_ERRORS, ids=['top', 'nested_timeout_under_other_code'])
def test_sg_ignore_errors_preserves_other_errors(sg_request, error):
    _, send = sg_request
    assert send(error, ignore_errors=True) == error


def _sg_encrypted_plaintext_answer(payload, **kwargs):
    """Encrypted SG client getting a plaintext answer with no data field to decrypt."""
    client = _logged(TplinkRouterSG('http://router.invalid', 'unused'))
    client._aes_encrypt = Mock(return_value='encrypted')
    client._build_request_signature = Mock(return_value='signature')
    client._aes_decrypt = Mock(side_effect=AssertionError('nothing to decrypt'))
    with patch('tplinkrouterc6u.client.sg.post', return_value=_json_response(payload)):
        return client.request('admin/status?form=all', 'operation=read', **kwargs)


def test_sg_encrypted_ignore_errors_plaintext_expiry():
    with pytest.raises(SessionExpired):
        _sg_encrypted_plaintext_answer({'success': False, 'errorcode': 'timeout'}, ignore_errors=True)


@pytest.mark.parametrize('ignore_errors', [False, True])
@pytest.mark.parametrize('answer', [
    {'success': True},
    {'enable': True},
    {'success': True, 'data': ''},
    {'success': True, 'data': {'enable': True}},
], ids=['success', 'bare_state', 'empty_data', 'non_string_data'])
def test_sg_encrypted_rejects_unauthenticated_plaintext_state(answer, ignore_errors):
    # Plaintext is not authenticated in encrypted mode, so it never counts as data.
    with pytest.raises(ClientError) as caught:
        _sg_encrypted_plaintext_answer(answer, ignore_errors=ignore_errors)
    assert not isinstance(caught.value, SessionExpired)


@pytest.mark.parametrize('answer', [
    {'success': False},
    {'success': False, 'errorcode': 'no such callback', 'data': ''},
    {'errorcode': 'no such callback', 'data': None},
], ids=['success_false', 'errorcode_empty_data', 'errorcode_null_data'])
def test_sg_encrypted_ignore_errors_returns_plaintext_error(answer):
    assert _sg_encrypted_plaintext_answer(answer, ignore_errors=True) == answer
    with pytest.raises(ClientError) as caught:
        _sg_encrypted_plaintext_answer(answer)
    assert not isinstance(caught.value, SessionExpired)


def test_sg_encrypted_expiry_with_empty_data():
    with pytest.raises(SessionExpired):
        _sg_encrypted_plaintext_answer(
            {'success': False, 'errorcode': 'timeout', 'data': ''}, ignore_errors=True)


@pytest.mark.parametrize('outer', [
    {'success': False, 'errorcode': 'timeout'},
    {'success': False, 'errorcode': 'timeout', 'data': ''},
    {'success': False, 'data': {'errorcode': 'timeout'}},
], ids=['top', 'empty_data', 'nested'])
def test_sg_device_isolation_raises_session_expired(outer):
    # Encrypted SG Device Isolation goes through _request_form (ignore_errors=True).
    # A plaintext timeout has nothing to decrypt and must still raise SessionExpired.
    client = _logged(TplinkRouterSG('http://router.invalid', 'unused'))
    client._aes_encrypt = Mock(return_value='encrypted')
    client._build_request_signature = Mock(return_value='signature')
    with patch('tplinkrouterc6u.client.sg.post', return_value=_json_response(outer)):
        with pytest.raises(SessionExpired):
            client.get_device_isolation()
        with pytest.raises(SessionExpired):
            client.set_device_isolation(True)


def test_sg_device_isolation_ignores_plaintext_state():
    # A forged plaintext {"enable": true} must not become the Device Isolation state.
    client = _logged(TplinkRouterSG('http://router.invalid', 'unused'))
    client._aes_encrypt = Mock(return_value='encrypted')
    client._build_request_signature = Mock(return_value='signature')
    client._aes_decrypt = Mock(side_effect=AssertionError('nothing to decrypt'))
    with patch('tplinkrouterc6u.client.sg.post', return_value=_json_response({'enable': True})):
        with pytest.raises(ClientError):
            client.get_device_isolation()
        with pytest.raises(ClientError):
            client.set_device_isolation(True)


def test_sg_device_isolation_rejects_plaintext_success_false():
    client = _logged(TplinkRouterSG('http://router.invalid', 'unused'))
    client._aes_encrypt = Mock(return_value='encrypted')
    client._build_request_signature = Mock(return_value='signature')
    with patch('tplinkrouterc6u.client.sg.post', return_value=_json_response({'success': False})) as post:
        with pytest.raises(ClientError) as caught:
            client.get_device_isolation()
        assert not isinstance(caught.value, SessionExpired)
        post.reset_mock()
        with pytest.raises(ClientError):
            client.set_device_isolation(True)
        assert post.call_count == 1


def test_sg_transport_timeout_propagates(sg_request):
    client, _ = sg_request
    with patch('tplinkrouterc6u.client.sg.post', side_effect=ReadTimeout()):
        with pytest.raises(ReadTimeout):
            client.request('admin/status?form=all', 'operation=read')


def test_sg_outer_timeout_when_decrypt_fails():
    client = _logged(TplinkRouterSG('http://router.invalid', 'unused'))
    client._aes_encrypt = Mock(return_value='encrypted')
    client._build_request_signature = Mock(return_value='signature')
    payload = {'success': False, 'errorcode': 'timeout'}
    response = _json_response(payload)
    with patch('tplinkrouterc6u.client.sg.post', return_value=response):
        with pytest.raises(SessionExpired):
            client.request('admin/status?form=all', 'operation=read')


@pytest.mark.parametrize('router_class', [TplinkRouter, TplinkRouterV1_11], ids=['aes', 'plain'])
@pytest.mark.parametrize('outer', [
    {'success': False, 'errorcode': 'timeout'},
    {'success': False, 'errorcode': 'timeout', 'data': ''},
    {'success': False, 'data': {'errorcode': 'timeout'}},
], ids=['top', 'empty_data', 'nested'])
def test_parental_controls_raise_session_expired(router_class, outer):
    client = _logged(router_class('http://router.invalid', 'unused'))
    with patch('tplinkrouterc6u.client.c6u.post', return_value=_json_response(outer)) as post, \
            patch.object(client, '_prepare_data', return_value='prepared'):
        with pytest.raises(SessionExpired):
            client.get_parental_controls()
        with pytest.raises(SessionExpired):
            client.set_parental_control_internet_blocked('0', True)
        # The write is never sent when the pre-write profile read expires.
        assert post.call_count == 2


def _parental_send(router_class, answers):
    """Client whose real request() gets ``answers`` in turn (encrypted for TplinkRouter)."""
    client = _logged(router_class('http://router.invalid', 'unused'))
    if router_class is TplinkRouter:
        responses = [_json_response({'data': 'encrypted'}) for _ in answers]
        decrypt = patch.object(client._encryption, 'aes_decrypt',
                               side_effect=[json.dumps(a) for a in answers])
    else:
        responses = [_json_response(a) for a in answers]
        decrypt = nullcontext()
    return client, responses, decrypt


def _pc_list(blocked):
    return {'success': True, 'data': [{'owner_id': '0', 'name': 'Kids', 'internet_blocked': blocked}]}


@pytest.mark.parametrize('router_class', [TplinkRouter, TplinkRouterV1_11], ids=['aes', 'plain'])
def test_parental_write_accepts_success_without_data(router_class):
    # Archer C6 v2.0 answers patrol_owner_block with {"success": true} and no data block.
    client, responses, decrypt = _parental_send(
        router_class, [_pc_list(False), {'success': True}, _pc_list(True)])
    with patch('tplinkrouterc6u.client.c6u.post', side_effect=responses) as post, \
            patch.object(client, '_prepare_data', return_value='prepared'), decrypt:
        client.set_parental_control_internet_blocked('0', True)
    assert post.call_count == 3


@pytest.mark.parametrize('router_class', [TplinkRouter, TplinkRouterV1_11], ids=['aes', 'plain'])
def test_parental_write_session_expired_on_readback(router_class):
    timeout = {'success': False, 'errorcode': 'timeout'}
    client, responses, decrypt = _parental_send(router_class, [_pc_list(False), timeout, timeout])
    with patch('tplinkrouterc6u.client.c6u.post', side_effect=responses), \
            patch.object(client, '_prepare_data', return_value='prepared'), decrypt:
        with pytest.raises(SessionExpired):
            client.set_parental_control_internet_blocked('0', True)


@pytest.mark.parametrize('router_class', [TplinkRouter, TplinkRouterV1_11], ids=['aes', 'plain'])
def test_parental_write_timeout_is_not_hidden_by_matching_readback(router_class):
    # The write uses ignore_errors=True. A timeout there must raise SessionExpired
    # even if a later list read would already show the requested flag.
    timeout = {'success': False, 'errorcode': 'timeout'}
    client, responses, decrypt = _parental_send(
        router_class, [_pc_list(False), timeout, _pc_list(True)])
    with patch('tplinkrouterc6u.client.c6u.post', side_effect=responses) as post, \
            patch.object(client, '_prepare_data', return_value='prepared'), decrypt:
        with pytest.raises(SessionExpired):
            client.set_parental_control_internet_blocked('0', True)
        assert post.call_count == 2


@pytest.mark.parametrize('router_class', [TplinkRouter, TplinkRouterV1_11], ids=['aes', 'plain'])
def test_parental_write_session_expired_is_not_swallowed(router_class):
    # If the write itself raises SessionExpired, a later successful readback of the new
    # flag must not turn the call into success.
    client = _logged(router_class('http://router.invalid', 'unused'))
    calls = []

    def request(path, data, ignore_response=False, ignore_errors=False):
        calls.append(path)
        if 'patrol_owner_list' in path:
            blocked = len([p for p in calls if 'patrol_owner_list' in p]) > 1
            return [{'owner_id': '0', 'name': 'Kids', 'internet_blocked': blocked}]
        raise SessionExpired('write expired')

    client.request = request
    with pytest.raises(SessionExpired):
        client.set_parental_control_internet_blocked('0', True)
    assert calls == [
        'admin/smart_network?form=patrol_owner_list',
        'admin/smart_network?form=patrol_owner_block',
    ]


def _sg_parental_client(decrypted):
    client = _logged(TplinkRouterSG('http://router.invalid', 'unused'))
    client._aes_encrypt = Mock(return_value='encrypted')
    client._build_request_signature = Mock(return_value='signature')
    client._aes_decrypt = Mock(side_effect=[json.dumps(d) for d in decrypted])
    return client


def test_sg_parental_write_without_data_block_uses_readback():
    # sg.request() raises ClientError for a plaintext answer even with ignore_errors.
    client = _sg_parental_client([_pc_list(False), _pc_list(True)])
    responses = [_json_response({'data': 'encrypted'}), _json_response({'success': True}),
                 _json_response({'data': 'encrypted'})]
    with patch('tplinkrouterc6u.client.sg.post', side_effect=responses) as post:
        client.set_parental_control_internet_blocked('0', True)
    assert post.call_count == 3


def test_sg_parental_write_session_expired_on_readback():
    client = _sg_parental_client([_pc_list(False)])
    timeout = {'success': False, 'errorcode': 'timeout'}
    responses = [_json_response({'data': 'encrypted'}), _json_response(timeout), _json_response(timeout)]
    with patch('tplinkrouterc6u.client.sg.post', side_effect=responses):
        with pytest.raises(SessionExpired):
            client.set_parental_control_internet_blocked('0', True)


def test_sg_parental_write_timeout_is_not_hidden_by_matching_readback():
    # Encrypted SG answers a timeout in plaintext. The write uses ignore_errors=True,
    # so that timeout must raise SessionExpired before a matching readback can succeed.
    client = _sg_parental_client([_pc_list(False), _pc_list(True)])
    timeout = {'success': False, 'errorcode': 'timeout'}
    responses = [_json_response({'data': 'encrypted'}), _json_response(timeout),
                 _json_response({'data': 'encrypted'})]
    with patch('tplinkrouterc6u.client.sg.post', side_effect=responses) as post:
        with pytest.raises(SessionExpired):
            client.set_parental_control_internet_blocked('0', True)
        assert post.call_count == 2


def test_sg_parental_controls_raise_session_expired():
    client = _logged(TplinkRouterSG('http://router.invalid', 'unused'))
    client._aes_encrypt = Mock(return_value='encrypted')
    client._build_request_signature = Mock(return_value='signature')
    response = _json_response({'success': False, 'errorcode': 'timeout'})
    with patch('tplinkrouterc6u.client.sg.post', return_value=response):
        with pytest.raises(SessionExpired):
            client.get_parental_controls()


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


def _led_read(enable):
    return {'success': True, 'data': {'enable': enable, 'time_set': 'yes', 'ledst_support': 'yes'}}


def _luci_send(router_class, answers):
    """Client whose real request() gets ``answers`` in turn (encrypted when the answer has data)."""
    client = _logged(router_class('http://router.invalid', 'unused'))
    if router_class is TplinkRouter:
        responses = []
        decrypted = []
        for answer in answers:
            if 'data' in answer:
                responses.append(_json_response({'data': 'encrypted'}))
                decrypted.append(json.dumps(answer))
            else:
                responses.append(_json_response(answer))
        decrypt = patch.object(client._encryption, 'aes_decrypt', side_effect=decrypted)
    else:
        responses = [_json_response(answer) for answer in answers]
        decrypt = nullcontext()
    return client, responses, decrypt


@pytest.mark.parametrize('router_class', [TplinkRouter, TplinkRouterV1_11], ids=['aes', 'plain'])
def test_led_write_accepts_success_without_data(router_class):
    # Some LuCI firmwares answer a successful write with {"success": true} and no data block.
    client, responses, decrypt = _luci_send(router_class, [{'success': True}, _led_read('off')])
    with patch('tplinkrouterc6u.client.c6u.post', side_effect=responses) as post, \
            patch.object(client, '_prepare_data', return_value='prepared'), decrypt:
        client.set_led(False)
    assert post.call_count == 2


@pytest.mark.parametrize('router_class', [TplinkRouter, TplinkRouterV1_11], ids=['aes', 'plain'])
def test_led_write_session_expired_on_readback(router_class):
    timeout = {'success': False, 'errorcode': 'timeout'}
    client, responses, decrypt = _luci_send(router_class, [{'success': True}, timeout])
    with patch('tplinkrouterc6u.client.c6u.post', side_effect=responses), \
            patch.object(client, '_prepare_data', return_value='prepared'), decrypt:
        with pytest.raises(SessionExpired):
            client.set_led(False)


@pytest.mark.parametrize('router_class', [TplinkRouter, TplinkRouterV1_11], ids=['aes', 'plain'])
def test_led_write_timeout_is_not_hidden_by_matching_readback(router_class):
    # The write uses ignore_errors=True. A timeout there must raise SessionExpired
    # even if a later LED read would already show the requested flag.
    timeout = {'success': False, 'errorcode': 'timeout'}
    client, responses, decrypt = _luci_send(router_class, [timeout, _led_read('off')])
    with patch('tplinkrouterc6u.client.c6u.post', side_effect=responses) as post, \
            patch.object(client, '_prepare_data', return_value='prepared'), decrypt:
        with pytest.raises(SessionExpired):
            client.set_led(False)
        assert post.call_count == 1


def _sg_led_client(decrypted):
    client = _logged(TplinkRouterSG('http://router.invalid', 'unused'))
    client._aes_encrypt = Mock(return_value='encrypted')
    client._build_request_signature = Mock(return_value='signature')
    client._aes_decrypt = Mock(side_effect=[json.dumps(item) for item in decrypted])
    return client


def test_sg_led_write_without_data_block_uses_readback():
    # sg.request() raises ClientError for a plaintext answer even with ignore_errors.
    client = _sg_led_client([_led_read('off')])
    responses = [_json_response({'success': True}), _json_response({'data': 'encrypted'})]
    with patch('tplinkrouterc6u.client.sg.post', side_effect=responses) as post:
        client.set_led(False)
    assert post.call_count == 2


def test_sg_led_write_session_expired_on_readback():
    client = _sg_led_client([])
    timeout = {'success': False, 'errorcode': 'timeout'}
    responses = [_json_response({'success': True}), _json_response(timeout)]
    with patch('tplinkrouterc6u.client.sg.post', side_effect=responses):
        with pytest.raises(SessionExpired):
            client.set_led(False)


def test_sg_led_write_timeout_is_not_hidden_by_matching_readback():
    # Encrypted SG answers a timeout in plaintext. The write uses ignore_errors=True,
    # so that timeout must raise SessionExpired before a matching readback can succeed.
    client = _sg_led_client([_led_read('off')])
    timeout = {'success': False, 'errorcode': 'timeout'}
    responses = [_json_response(timeout), _json_response({'data': 'encrypted'})]
    with patch('tplinkrouterc6u.client.sg.post', side_effect=responses) as post:
        with pytest.raises(SessionExpired):
            client.set_led(False)
        assert post.call_count == 1


def _reboot_schedule_read(enable='off'):
    return {'success': True, 'data': {
        'enable': enable, 'time': '03:00', 'cycle': 'week', 'day': 'Mon'}}


def _auto_upgrade_read(enable='off', time='3'):
    return {'success': True, 'data': {'enable': enable, 'time': time}}


@pytest.mark.parametrize('router_class', [TplinkRouter, TplinkRouterV1_11], ids=['aes', 'plain'])
def test_reboot_schedule_write_accepts_success_without_data(router_class):
    client, responses, decrypt = _luci_send(
        router_class, [_reboot_schedule_read('on'), {'success': True}, _reboot_schedule_read('off')])
    with patch('tplinkrouterc6u.client.c6u.post', side_effect=responses) as post, \
            patch.object(client, '_prepare_data', return_value='prepared'), decrypt:
        client.set_reboot_schedule(False)
    assert post.call_count == 3


@pytest.mark.parametrize('router_class', [TplinkRouter, TplinkRouterV1_11], ids=['aes', 'plain'])
def test_reboot_schedule_write_session_expired_on_readback(router_class):
    timeout = {'success': False, 'errorcode': 'timeout'}
    client, responses, decrypt = _luci_send(
        router_class, [_reboot_schedule_read('on'), {'success': True}, timeout])
    with patch('tplinkrouterc6u.client.c6u.post', side_effect=responses), \
            patch.object(client, '_prepare_data', return_value='prepared'), decrypt:
        with pytest.raises(SessionExpired):
            client.set_reboot_schedule(False)


@pytest.mark.parametrize('router_class', [TplinkRouter, TplinkRouterV1_11], ids=['aes', 'plain'])
def test_reboot_schedule_write_timeout_is_not_hidden_by_matching_readback(router_class):
    # The setter first reads the current form, then writes with ignore_errors=True.
    timeout = {'success': False, 'errorcode': 'timeout'}
    client, responses, decrypt = _luci_send(
        router_class, [_reboot_schedule_read('on'), timeout, _reboot_schedule_read('off')])
    with patch('tplinkrouterc6u.client.c6u.post', side_effect=responses) as post, \
            patch.object(client, '_prepare_data', return_value='prepared'), decrypt:
        with pytest.raises(SessionExpired):
            client.set_reboot_schedule(False)
        assert post.call_count == 2


@pytest.mark.parametrize('router_class', [TplinkRouter, TplinkRouterV1_11], ids=['aes', 'plain'])
def test_auto_upgrade_write_accepts_success_without_data(router_class):
    client, responses, decrypt = _luci_send(
        router_class, [{'success': True}, _auto_upgrade_read('on')])
    with patch('tplinkrouterc6u.client.c6u.post', side_effect=responses) as post, \
            patch.object(client, '_prepare_data', return_value='prepared'), decrypt:
        client.set_auto_upgrade(True)
    assert post.call_count == 2


@pytest.mark.parametrize('router_class', [TplinkRouter, TplinkRouterV1_11], ids=['aes', 'plain'])
def test_auto_upgrade_write_session_expired_on_readback(router_class):
    timeout = {'success': False, 'errorcode': 'timeout'}
    client, responses, decrypt = _luci_send(router_class, [{'success': True}, timeout])
    with patch('tplinkrouterc6u.client.c6u.post', side_effect=responses), \
            patch.object(client, '_prepare_data', return_value='prepared'), decrypt:
        with pytest.raises(SessionExpired):
            client.set_auto_upgrade(True)


@pytest.mark.parametrize('router_class', [TplinkRouter, TplinkRouterV1_11], ids=['aes', 'plain'])
def test_auto_upgrade_write_timeout_is_not_hidden_by_matching_readback(router_class):
    timeout = {'success': False, 'errorcode': 'timeout'}
    client, responses, decrypt = _luci_send(
        router_class, [timeout, _auto_upgrade_read('on')])
    with patch('tplinkrouterc6u.client.c6u.post', side_effect=responses) as post, \
            patch.object(client, '_prepare_data', return_value='prepared'), decrypt:
        with pytest.raises(SessionExpired):
            client.set_auto_upgrade(True)
        assert post.call_count == 1


def test_sg_reboot_schedule_write_without_data_block_uses_readback():
    client = _sg_led_client([_reboot_schedule_read('on'), _reboot_schedule_read('off')])
    responses = [
        _json_response({'data': 'encrypted'}),
        _json_response({'success': True}),
        _json_response({'data': 'encrypted'}),
    ]
    with patch('tplinkrouterc6u.client.sg.post', side_effect=responses) as post:
        client.set_reboot_schedule(False)
    assert post.call_count == 3


def test_sg_reboot_schedule_write_timeout_is_not_hidden_by_matching_readback():
    client = _sg_led_client([_reboot_schedule_read('on'), _reboot_schedule_read('off')])
    timeout = {'success': False, 'errorcode': 'timeout'}
    responses = [
        _json_response({'data': 'encrypted'}),
        _json_response(timeout),
        _json_response({'data': 'encrypted'}),
    ]
    with patch('tplinkrouterc6u.client.sg.post', side_effect=responses) as post:
        with pytest.raises(SessionExpired):
            client.set_reboot_schedule(False)
        assert post.call_count == 2


def test_sg_auto_upgrade_write_without_data_block_uses_readback():
    client = _sg_led_client([_auto_upgrade_read('on')])
    responses = [_json_response({'success': True}), _json_response({'data': 'encrypted'})]
    with patch('tplinkrouterc6u.client.sg.post', side_effect=responses) as post:
        client.set_auto_upgrade(True)
    assert post.call_count == 2


def test_sg_auto_upgrade_write_timeout_is_not_hidden_by_matching_readback():
    client = _sg_led_client([_auto_upgrade_read('on')])
    timeout = {'success': False, 'errorcode': 'timeout'}
    responses = [_json_response(timeout), _json_response({'data': 'encrypted'})]
    with patch('tplinkrouterc6u.client.sg.post', side_effect=responses) as post:
        with pytest.raises(SessionExpired):
            client.set_auto_upgrade(True)
        assert post.call_count == 1
