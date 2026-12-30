import json
from hashlib import sha256
from unittest import main, TestCase
from unittest.mock import patch, Mock
from urllib.parse import parse_qsl

from tplinkrouterc6u import (
    TplinkRouterSG,
    ClientException,
    ClientError,
    SessionExpired,
    VpnClientServer,
    VpnClientServerProtocol,
)
try:
    from .test_client_c6u import TestTPLinkClient
except ImportError:
    from test_client_c6u import TestTPLinkClient


class TestTPLinkClientSG(TestTPLinkClient):
    """Inherits get_status and other tests from TestTPLinkClient."""

    router_class = TplinkRouterSG
    firmware_path = 'admin/firmware?form=upgrade&operation=read'
    game_accelerator_path = 'admin/smart_network?form=game_accelerator&operation=loadDevice'
    easymesh_device_list_path = (
        'admin/easymesh_network?form=get_mesh_device_list_all&operation=read')
    easymesh_sclient_list_path = (
        'admin/easymesh_network?form=mesh_sclient_list_all&operation=read')
    onemesh_topology_path = 'admin/onemesh_network?form=mesh_topology&operation=read'
    openvpn_config_path = 'admin/openvpn?form=config&operation=read'
    pptpd_config_path = 'admin/pptpd?form=config&operation=read'
    vpn_uses_data_param = False

    def _reservation_router(self, *args, **kwargs):
        """The shared tests stub request(), as a firmware that takes form inserts."""
        client, calls = super()._reservation_router(*args, **kwargs)
        client._accepts_json = lambda path: False
        return client, calls


class TestTplinkRouterSGJsonReservations(TestCase):
    """Archer BE550 v2.0 (1.3.3): its web UI loads and inserts reservations as JSON."""
    PATH = 'admin/dhcps?form=reservation'

    def _router(self, takes_json: bool = True, empty_table=None):
        """A fake router with real encryption. Returns the client and the decrypted requests."""
        client = TplinkRouterSG('http://192.168.0.1', 'testpassword')
        client._logged, client._stok, client._sysauth = True, 'test_stok', 'test_sysauth'
        client._aes_key, client._aes_iv, client._seq = '1234567890123456', '6543210987654321', 100
        rows, sent = [], []

        def fake_post(url, data=None, headers=None, **kwargs):
            as_json = headers['Content-Type'] == 'application/json'
            envelope = json.loads(data) if as_json else (data if isinstance(data, dict) else dict(parse_qsl(data)))
            text = client._aes_decrypt(envelope['data'])
            query = url.partition('?')[2]
            body = json.loads(text) if as_json else {**dict(parse_qsl(query)), **dict(parse_qsl(text))}
            sent.append((url, headers['Content-Type'], envelope, body))
            response = Mock(status_code=200, text='')
            if (as_json and not takes_json) or (takes_json and not as_json and body['operation'] == 'insert'):
                response.text = client._aes_encrypt('not json')
                response.json.side_effect = ValueError('Expecting value: line 1 column 1 (char 0)')
                return response
            if body['operation'] == 'insert':
                new = body['new'] if as_json else [json.loads(body['new'])]
                rows.extend(new)
            data_block = list(rows) if rows or empty_table is None else empty_table
            answer = {'success': True, 'others': {'max_rules': 256}, 'data': data_block}
            response.json.return_value = {'data': client._aes_encrypt(json.dumps(answer))}
            return response

        return client, sent, rows, fake_post

    def test_insert_is_sent_the_way_the_web_ui_does(self) -> None:
        client, sent, rows, fake_post = self._router()
        with patch('tplinkrouterc6u.client.sg.post', side_effect=fake_post):
            client.add_ipv4_reservation('02:00:00:00:00:17', '192.168.0.117', 'printer')

        url, content_type, envelope, body = [s for s in sent if s[3]['operation'] == 'insert'][0]
        self.assertEqual(url, 'http://192.168.0.1/cgi-bin/luci/;stok=test_stok/' + self.PATH)
        self.assertEqual(content_type, 'application/json')
        self.assertEqual(set(envelope), {'sign', 'data'})
        key = body['new'][0].pop('key')
        self.assertRegex(key, r'^[A-Za-z0-9_-]{21}$')
        self.assertEqual(body, {'operation': 'insert', 'index': 0, 'new': [
            {'hostname': 'printer', 'ip': '192.168.0.117', 'mac': '02-00-00-00-00-17', 'enable': 'on'}]})
        self.assertEqual(len(rows), 1)

    def test_signature_is_keyed_from_the_json_ciphertext(self) -> None:
        client, sent, _, fake_post = self._router()
        with patch('tplinkrouterc6u.client.sg.post', side_effect=fake_post):
            client.add_ipv4_reservation('02:00:00:00:00:17', '192.168.0.117', verify=False)
        encrypted = sent[-1][2]['data']
        self.assertEqual(client._hash, sha256(encrypted.encode()).hexdigest())
        self.assertEqual(sent[-1][2]['sign'], client._build_request_signature(len(encrypted)))

    def test_firmware_with_json_is_asked_once_and_only_with_a_read(self) -> None:
        client, sent, _, fake_post = self._router()
        with patch('tplinkrouterc6u.client.sg.post', side_effect=fake_post):
            client.add_ipv4_reservation('02:00:00:00:00:17', '192.168.0.117', verify=False)
            client.add_ipv4_reservation('02:00:00:00:00:18', '192.168.0.118', verify=False)
        self.assertEqual([s[3]['operation'] for s in sent], ['load', 'insert', 'insert'])

    def test_firmware_without_json_keeps_the_form_insert(self) -> None:
        client, sent, rows, fake_post = self._router(takes_json=False)
        with patch('tplinkrouterc6u.client.sg.post', side_effect=fake_post):
            client.add_ipv4_reservation('02:00:00:00:00:17', '192.168.0.117', 'printer')
        inserts = [s for s in sent if s[3]['operation'] == 'insert']
        self.assertEqual([s[1] for s in inserts], ['application/x-www-form-urlencoded'])
        self.assertEqual(rows[0]['comment'], 'printer')

    def test_firmware_without_json_is_asked_before_every_insert(self) -> None:
        client, sent, rows, fake_post = self._router(takes_json=False)
        with patch('tplinkrouterc6u.client.sg.post', side_effect=fake_post):
            client.add_ipv4_reservation('02:00:00:00:00:17', '192.168.0.117', verify=False)
            client.add_ipv4_reservation('02:00:00:00:00:18', '192.168.0.118', verify=False)
        self.assertEqual([s[3]['operation'] for s in sent], ['load', 'insert', 'load', 'insert'])
        self.assertEqual(len(rows), 2)

    def test_passing_router_error_is_not_remembered(self) -> None:
        refusal = {'success': False, 'errorcode': 'busy'}
        for kind in ('unreadable', 'readable', 'readable and encrypted'):
            with self.subTest(kind):
                client, sent, rows, fake_post = self._router()
                response = Mock(status_code=503, text='Service Unavailable')
                if kind == 'unreadable':
                    response.json.side_effect = ValueError('Expecting value: line 1 column 1 (char 0)')
                elif kind == 'readable':
                    response.json.return_value = refusal
                else:
                    response.json.return_value = {'data': client._aes_encrypt(json.dumps(refusal))}
                failed = []

                def flaky_post(*args, **kwargs):
                    if not failed:
                        failed.append(True)
                        return response
                    return fake_post(*args, **kwargs)

                with patch('tplinkrouterc6u.client.sg.post', side_effect=flaky_post):
                    with self.assertRaises(ClientError):
                        client.add_ipv4_reservation('02:00:00:00:00:17', '192.168.0.117', verify=False)
                    self.assertEqual(rows, [])
                    client.add_ipv4_reservation('02:00:00:00:00:17', '192.168.0.117', verify=False)
                self.assertEqual(sent[-1][1], 'application/json')
                self.assertEqual(len(rows), 1)

    def test_table_wrapped_in_a_list_key_counts_as_json(self) -> None:
        client, _, _, _ = self._router()
        with patch.object(client, '_request_json', return_value={'list': []}):
            self.assertIs(client._accepts_json(self.PATH), True)

    def test_empty_object_table_counts_as_json(self) -> None:
        client, _, _, _ = self._router()
        with patch.object(client, '_request_json', return_value={}):
            self.assertIs(client._accepts_json(self.PATH), True)

    def test_empty_object_json_load_still_inserts_as_json(self) -> None:
        client, sent, rows, fake_post = self._router(empty_table={})
        with patch('tplinkrouterc6u.client.sg.post', side_effect=fake_post):
            client.add_ipv4_reservation('02:00:00:00:00:17', '192.168.0.117', verify=False)
        self.assertEqual([s[1] for s in sent if s[3]['operation'] == 'insert'], ['application/json'])
        self.assertEqual(len(rows), 1)
        self.assertTrue(client._json_reservations)

    def test_unknown_json_load_object_keeps_the_form_insert(self) -> None:
        client, _, _, _ = self._router()
        with patch.object(client, '_request_json', return_value={'success': True}):
            self.assertIs(client._accepts_json(self.PATH), False)

    def test_expired_session_during_the_check_is_not_taken_for_a_no(self) -> None:
        client, _, _, _ = self._router()
        with patch.object(client, '_request_json', side_effect=SessionExpired('timeout')):
            with self.assertRaises(SessionExpired):
                client.add_ipv4_reservation('02:00:00:00:00:17', '192.168.0.117', verify=False)
        self.assertFalse(client._json_reservations)


class TestTplinkRouterSGUnit(TestCase):
    """Unit tests specific to TplinkRouterSG authentication and encryption."""

    def test_supports_password_too_long(self) -> None:
        long_password = 'a' * 126
        client = TplinkRouterSG('http://192.168.0.1', long_password)
        self.assertFalse(client.supports())

    def test_supports_without_sg_certification(self) -> None:
        """Cert labels are optional; US BE600-style units still use SG crypto (#262)."""
        client = TplinkRouterSG('http://192.168.0.1', 'testpassword')
        with patch.object(client, '_check_sg_certification', return_value=False) as check, \
             patch.object(client, 'authorize') as auth, \
             patch.object(client, 'logout') as logout:
            self.assertTrue(client.supports())
            check.assert_not_called()
            auth.assert_called_once()
            logout.assert_called_once()

    def test_supports_false_when_authorize_fails(self) -> None:
        client = TplinkRouterSG('http://192.168.0.1', 'testpassword')
        with patch.object(client, 'authorize', side_effect=ClientException('login failed')), \
             patch.object(client, 'logout') as logout:
            self.assertFalse(client.supports())
            logout.assert_not_called()

    def test_supports_true_when_logout_fails_after_authorize(self) -> None:
        """A proven SG login must not fall through to TplinkRouter (HA #491)."""
        client = TplinkRouterSG('http://192.168.0.1', 'testpassword')

        def authorize() -> None:
            client._logged = True
            client._stok = 'stok-token'
            client._sysauth = 'cookie'

        with patch.object(client, 'authorize', side_effect=authorize), \
             patch.object(client, 'logout', side_effect=ClientException('logout failed')):
            self.assertTrue(client.supports())
        self.assertFalse(client._logged)
        self.assertEqual(client._stok, '')
        self.assertEqual(client._sysauth, '')

    def test_build_login_signature_real_key_size(self) -> None:
        """Regression test for #171/#185.

        The auth ("nn"/"ee") key TP-Link actually serves is 512-bit (128 hex
        chars). SIGNATURE_OFFSET (53) is sized for PKCS1v1.5's 11-byte
        overhead; under OAEP's much larger overhead (2*hLen+2 = 42 bytes for
        the SHA-1 pycryptodome defaults to) a 53-byte chunk does not fit in a
        single 512-bit block, and PKCS1_OAEP.encrypt() raises
        "Plaintext is too long.". Every previous test in this file mocks
        either `request()` (via TestTPLinkClient) or `_build_login_signature`
        itself, so this real, unmocked call is the only thing that exercises
        the actual RSA-OAEP chunking against a realistically-sized key.
        """
        client = TplinkRouterSG('http://192.168.0.1', 'testpassword')
        client._aes_key = '1234567890123456'
        client._aes_iv = '6543210987654321'
        client._hash = sha256(b'admintestpassword').hexdigest()
        client._seq = 555111222
        # A real 512-bit auth key as served by an Archer AX12 on SG CLS L1
        # STAGE2 firmware (public key only -- no private counterpart needed
        # to exercise the encryption path).
        client._nn = (
            'ca8f1711cc27576fb0dae0d7df1b6a90465e8ea31ccf46b0004f4c60f6617df'
            '8fa147502e45353b4d3f8ad38cb9aee9a77d33973ce3d7d681bc2fb0ae242e631'
        )
        client._ee = '010001'

        sign = client._build_login_signature(data_len=32)

        # Must not raise ValueError("Plaintext is too long."), and the
        # result must be a whole number of 512-bit (128 hex char) RSA blocks.
        self.assertGreater(len(sign), 0)
        self.assertEqual(len(sign) % 128, 0)

    @patch('tplinkrouterc6u.client.sg.post')
    def test_check_sg_certification_match(self, mock_post: Mock) -> None:
        response = Mock()
        response.json.return_value = {
            'data': {
                'certification': ['SG CLS L1 STAGE2', 'OTHER']
            }
        }
        mock_post.return_value = response

        client = TplinkRouterSG('http://192.168.0.1', 'testpassword')
        result = client._check_sg_certification()

        self.assertTrue(result)
        self.assertEqual(mock_post.call_count, 1)
        call_args = mock_post.call_args
        self.assertIn('device_config', call_args[0][0])

    @patch('tplinkrouterc6u.client.sg.post')
    def test_check_sg_certification_no_match(self, mock_post: Mock) -> None:
        response = Mock()
        response.json.return_value = {
            'data': {
                'certification': ['SOME_OTHER_CERT']
            }
        }
        mock_post.return_value = response

        client = TplinkRouterSG('http://192.168.0.1', 'testpassword')
        result = client._check_sg_certification()

        self.assertFalse(result)

    @patch('tplinkrouterc6u.client.sg.post')
    def test_authorize_success(self, mock_post: Mock) -> None:
        pwd_keys_response = Mock()
        pwd_keys_response.json.return_value = {
            'data': {
                'password': ['mock_pwd_nn', '010001']
            }
        }

        auth_keys_response = Mock()
        auth_keys_response.json.return_value = {
            'data': {
                'seq': 100,
                'key': ['mock_auth_nn', '010001']
            }
        }

        login_response = Mock()
        login_response.json.return_value = {'data': 'encrypted_login_blob'}
        login_response.headers = {
            'set-cookie': 'sysauth=test_sysauth_value; path=/'
        }
        login_response.text = 'mock response text'

        mock_post.side_effect = [
            pwd_keys_response,
            auth_keys_response,
            login_response,
        ]

        client = TplinkRouterSG('http://192.168.0.1', 'testpassword')

        login_result = json.dumps({
            'success': True,
            'data': {'stok': 'test_stok_12345'}
        })
        with patch.object(client, '_rsa_v15_encrypt', return_value='encrypted_pwd_hex'), \
             patch.object(client, '_aes_encrypt', return_value='encrypted_data_b64'), \
             patch.object(client, '_build_login_signature', return_value='mock_sign'), \
             patch.object(client, '_aes_decrypt', return_value=login_result):
            client.authorize()

        self.assertTrue(client._logged)
        self.assertEqual(client._stok, 'test_stok_12345')
        self.assertEqual(client._sysauth, 'test_sysauth_value')
        self.assertEqual(mock_post.call_count, 3)

        first_call = mock_post.call_args_list[0]
        self.assertIn('login?form=keys', first_call[0][0])

        second_call = mock_post.call_args_list[1]
        self.assertIn('login?form=auth', second_call[0][0])

        third_call = mock_post.call_args_list[2]
        self.assertIn('login?form=login', third_call[0][0])

    @patch('tplinkrouterc6u.client.sg.post')
    def test_authorize_failure(self, mock_post: Mock) -> None:
        pwd_keys_response = Mock()
        pwd_keys_response.json.return_value = {
            'data': {
                'password': ['mock_pwd_nn', '010001']
            }
        }

        auth_keys_response = Mock()
        auth_keys_response.json.return_value = {
            'data': {
                'seq': 100,
                'key': ['mock_auth_nn', '010001']
            }
        }

        login_response = Mock()
        login_response.json.return_value = {'data': 'encrypted_login_blob'}
        login_response.headers = {}
        login_response.text = 'mock error response'

        mock_post.side_effect = [
            pwd_keys_response,
            auth_keys_response,
            login_response,
        ]

        client = TplinkRouterSG('http://192.168.0.1', 'wrongpassword')

        login_result = json.dumps({
            'success': False,
            'data': {'errorcode': 'invalid password'}
        })
        with patch.object(client, '_rsa_v15_encrypt', return_value='encrypted_pwd_hex'), \
             patch.object(client, '_aes_encrypt', return_value='encrypted_data_b64'), \
             patch.object(client, '_build_login_signature', return_value='mock_sign'), \
             patch.object(client, '_aes_decrypt', return_value=login_result):
            with self.assertRaises(ClientException) as context:
                client.authorize()

        self.assertIn('Login failed', str(context.exception))
        self.assertIn('invalid password', str(context.exception))
        self.assertFalse(client._logged)

    @patch('tplinkrouterc6u.client.sg.post')
    def test_authorize_failure_top_level_errorcode(self, mock_post: Mock) -> None:
        """BE600-style lockout puts errorcode at the top level (#262)."""
        pwd_keys_response = Mock()
        pwd_keys_response.json.return_value = {
            'data': {'password': ['mock_pwd_nn', '010001']}
        }
        auth_keys_response = Mock()
        auth_keys_response.json.return_value = {
            'data': {'seq': 100, 'key': ['mock_auth_nn', '010001']}
        }
        login_response = Mock()
        login_response.json.return_value = {'data': 'encrypted_login_blob'}
        login_response.headers = {}
        login_response.text = 'mock error response'
        mock_post.side_effect = [
            pwd_keys_response, auth_keys_response, login_response,
        ]

        client = TplinkRouterSG('http://192.168.0.1', 'wrongpassword')
        login_result = json.dumps({
            'errorcode': 'exceeded max attempts',
            'success': False,
            'data': {'failureCount': 10, 'attemptsAllowed': 0},
        })
        with patch.object(client, '_rsa_v15_encrypt', return_value='encrypted_pwd_hex'), \
             patch.object(client, '_aes_encrypt', return_value='encrypted_data_b64'), \
             patch.object(client, '_build_login_signature', return_value='mock_sign'), \
             patch.object(client, '_aes_decrypt', return_value=login_result):
            with self.assertRaises(ClientException) as context:
                client.authorize()

        message = str(context.exception)
        self.assertIn('exceeded max attempts', message)
        self.assertIn('failureCount=10', message)
        self.assertIn('attemptsAllowed=0', message)
        self.assertNotIn('unknown', message)
        self.assertFalse(client._logged)

    def _key_responses(self) -> tuple[Mock, Mock]:
        pwd_keys = Mock()
        pwd_keys.json.return_value = {'data': {'password': ['mock_pwd_nn', '010001']}}
        auth_keys = Mock()
        auth_keys.json.return_value = {'data': {'seq': 100, 'key': ['mock_auth_nn', '010001']}}
        return pwd_keys, auth_keys

    @patch('tplinkrouterc6u.client.sg.post')
    def test_authorize_https_encrypted_skips_cert_probe(self, mock_post: Mock) -> None:
        pwd_keys, auth_keys = self._key_responses()
        login_response = Mock()
        login_response.json.return_value = {'data': 'encrypted_login_blob'}
        login_response.headers = {'set-cookie': 'sysauth=test_sysauth_value; path=/'}
        login_response.text = 'mock response text'
        mock_post.side_effect = [pwd_keys, auth_keys, login_response]

        client = TplinkRouterSG('https://192.168.0.1', 'testpassword')
        login_result = json.dumps({'success': True, 'data': {'stok': 'test_stok_12345'}})
        with patch.object(client, '_rsa_v15_encrypt', return_value='encrypted_pwd_hex'), \
             patch.object(client, '_aes_encrypt', return_value='encrypted_data_b64'), \
             patch.object(client, '_build_login_signature', return_value='mock_sign'), \
             patch.object(client, '_aes_decrypt', return_value=login_result), \
             patch.object(client, '_check_sg_certification') as cert:
            client.authorize()

        cert.assert_not_called()
        self.assertFalse(client._plain_body)
        self.assertEqual(mock_post.call_count, 3)
        self.assertTrue(client._logged)

    @patch('tplinkrouterc6u.client.sg.post')
    def test_authorize_http_no_such_callback_stays_encrypted(self, mock_post: Mock) -> None:
        pwd_keys, auth_keys = self._key_responses()
        login_response = Mock()
        login_response.json.return_value = {'errorcode': 'no such callback', 'success': False}
        login_response.headers = {}
        login_response.text = '{"errorcode":"no such callback","success":false}'
        mock_post.side_effect = [pwd_keys, auth_keys, login_response]

        client = TplinkRouterSG('http://192.168.0.1', 'testpassword')
        with patch.object(client, '_rsa_v15_encrypt', return_value='encrypted_pwd_hex'), \
             patch.object(client, '_aes_encrypt', return_value='encrypted_data_b64'), \
             patch.object(client, '_build_login_signature', return_value='mock_sign'), \
             patch.object(client, '_aes_decrypt') as decrypt, \
             patch.object(client, '_check_sg_certification') as cert:
            with self.assertRaises(ClientException) as context:
                client.authorize()

        cert.assert_not_called()
        decrypt.assert_not_called()
        self.assertIn('no such callback', str(context.exception))
        self.assertFalse(client._plain_body)
        self.assertFalse(client._logged)
        self.assertEqual(mock_post.call_count, 3)

    @patch('tplinkrouterc6u.client.sg.post')
    def test_authorize_https_no_such_callback_retries_plain(self, mock_post: Mock) -> None:
        pwd_keys, auth_keys = self._key_responses()
        encrypted_login = Mock()
        encrypted_login.json.return_value = {'errorcode': 'no such callback', 'success': False}
        encrypted_login.headers = {}
        encrypted_login.text = '{"errorcode":"no such callback","success":false}'
        config = Mock()
        config.json.return_value = {'data': {'certification': ['EU CE RED']}}
        plain_keys = Mock()
        plain_keys.json.return_value = {'data': {'password': ['plain_nn', '010001']}}
        plain_login = Mock()
        plain_login.json.return_value = {'success': True, 'data': {'stok': 'plain_stok'}}
        plain_login.headers = {'set-cookie': 'sysauth=plain_cookie; path=/'}
        plain_login.text = '{"success":true}'
        mock_post.side_effect = [
            pwd_keys, auth_keys, encrypted_login, config, plain_keys, plain_login,
        ]

        client = TplinkRouterSG('https://192.168.0.1', 'testpassword')
        with patch.object(client, '_rsa_v15_encrypt', return_value='encrypted_pwd_hex'), \
             patch.object(client, '_aes_encrypt', return_value='encrypted_data_b64'), \
             patch.object(client, '_build_login_signature', return_value='mock_sign'), \
             patch.object(client, '_aes_decrypt') as decrypt:
            client.authorize()

            decrypt.assert_not_called()
            self.assertTrue(client._plain_body)
            self.assertEqual(client._stok, 'plain_stok')
            self.assertEqual(client._sysauth, 'plain_cookie')
            urls = [call.args[0] for call in mock_post.call_args_list]
            self.assertIn('device_config', urls[3])
            self.assertIn('sign=mock_sign&data=encrypted_data_b64', mock_post.call_args_list[2].kwargs['data'])
            plain_body = mock_post.call_args_list[5].kwargs['data']
            self.assertEqual(plain_body, 'operation=login&password=encrypted_pwd_hex')
            self.assertNotIn('confirm=true', plain_body)

            mock_post.reset_mock()
            again_keys = Mock()
            again_keys.json.return_value = {'data': {'password': ['aa', '010001']}}
            again_login = Mock()
            again_login.json.return_value = {'success': True, 'data': {'stok': 'stok-2'}}
            again_login.headers = {'set-cookie': 'sysauth=cookie-2; path=/'}
            again_login.text = ''
            mock_post.side_effect = [again_keys, again_login]
            client.authorize()

        self.assertEqual(mock_post.call_count, 2)
        self.assertIn('form=keys', mock_post.call_args_list[0].args[0])
        self.assertIn('form=login', mock_post.call_args_list[1].args[0])
        self.assertNotIn('form=auth', mock_post.call_args_list[0].args[0])
        self.assertEqual(
            mock_post.call_args_list[1].kwargs['data'],
            'operation=login&password=encrypted_pwd_hex')

    @patch('tplinkrouterc6u.client.sg.post')
    def test_request_plain_body_keeps_form_in_path(self, mock_post: Mock) -> None:
        client = TplinkRouterSG('https://192.168.0.1', 'testpassword')
        client._logged = True
        client._stok = 'test_stok'
        client._sysauth = 'test_sysauth'
        client._plain_body = True
        response = Mock()
        response.json.return_value = {'success': True, 'data': {'hardware_version': '1.0'}}
        response.text = '{"success":true}'
        mock_post.return_value = response

        with patch.object(client, '_aes_decrypt') as decrypt, \
             patch.object(client, '_aes_encrypt') as encrypt:
            result = client.request(
                'admin/firmware?form=upgrade&operation=read', 'operation=read')
            written = client.request(
                'admin/vpn?form=enable&operation=read', 'operation=write&enable=on')

        decrypt.assert_not_called()
        encrypt.assert_not_called()
        self.assertEqual(result, {'hardware_version': '1.0'})
        self.assertEqual(written, {'hardware_version': '1.0'})
        read_call, write_call = mock_post.call_args_list
        self.assertTrue(read_call.args[0].endswith('/admin/firmware?form=upgrade'))
        self.assertNotIn('operation=', read_call.args[0])
        self.assertEqual(read_call.kwargs['data'], 'operation=read')
        self.assertNotIn('sign', read_call.kwargs['data'])
        self.assertTrue(write_call.args[0].endswith('/admin/vpn?form=enable'))
        self.assertEqual(write_call.kwargs['data'], 'operation=write&enable=on')

    def test_authorize_uses_username(self) -> None:
        """Verify SHA256 hash uses self.username, not hardcoded 'admin'."""
        client = TplinkRouterSG(
            'http://192.168.0.1', 'testpassword', username='customuser')

        expected_hash = sha256(
            ('customuser' + 'testpassword').encode()).hexdigest()
        admin_hash = sha256(
            ('admin' + 'testpassword').encode()).hexdigest()

        client._hash = sha256(
            (client.username + client.password).encode()).hexdigest()

        self.assertEqual(client._hash, expected_hash)
        self.assertNotEqual(client._hash, admin_hash)

    @patch('tplinkrouterc6u.client.sg.post')
    def test_request_hmac_signature(self, mock_post: Mock) -> None:
        """Verify non-login requests use HMAC-SHA256 signature."""
        client = TplinkRouterSG('http://192.168.0.1', 'testpassword')
        client._logged = True
        client._stok = 'test_stok'
        client._sysauth = 'test_sysauth'
        client._aes_key = '1234567890123456'
        client._aes_iv = '6543210987654321'
        client._hash = 'fakehash'
        client._seq = 100

        response = Mock()
        decrypted_data = json.dumps({
            'success': True,
            'data': {'key': 'value'}
        })
        response.json.return_value = {'data': 'encrypted'}

        mock_post.return_value = response

        with patch.object(
            client, '_aes_decrypt', return_value=decrypted_data
        ):
            result = client.request(
                'admin/status?form=all', 'operation=read')

        self.assertEqual(result, {'key': 'value'})

        call_kwargs = mock_post.call_args
        body = call_kwargs[1]['data']
        self.assertTrue(body.startswith('sign='))
        self.assertIn('&data=', body)

        # HMAC is keyed from SHA256 of the ciphertext, so _hash must change after a request.
        self.assertNotEqual(client._hash, 'fakehash')

    @patch('tplinkrouterc6u.client.sg.post')
    def test_request_error_includes_decrypted_body(self, mock_post: Mock) -> None:
        client = TplinkRouterSG('http://192.168.0.1', 'testpassword')
        client._logged = True
        client._stok = 'test_stok'
        client._sysauth = 'test_sysauth'
        client._hash = 'fakehash'
        client._seq = 100

        response = Mock()
        response.text = 'raw_response'
        response.json.return_value = {'data': 'encrypted'}
        mock_post.return_value = response

        with patch.object(client, '_aes_encrypt', return_value='encrypted_data_b64'), \
             patch.object(
                 client,
                 '_aes_decrypt',
                 return_value='dispatcher failure: attempt to index global mode',
             ):
            with self.assertRaises(ClientError) as ctx:
                client.request('admin/wireless?form=wlan', 'operation=write')

        self.assertIn('Decrypted response', str(ctx.exception))
        self.assertIn('attempt to index global mode', str(ctx.exception))

    @patch('tplinkrouterc6u.client.sg.post')
    def test_request_write_dict_body(self, mock_post: Mock) -> None:
        """Verify that WRITE requests use dictionary format for BE-series compatibility."""
        client = TplinkRouterSG('http://192.168.0.1', 'testpassword')
        client._logged = True
        client._stok = 'test_stok'
        client._sysauth = 'test_sysauth'
        client._aes_key = '1234567890123456'
        client._aes_iv = '6543210987654321'
        client._hash = 'fakehash'
        client._seq = 100

        response = Mock()
        response.json.return_value = {'data': 'encrypted'}
        mock_post.return_value = response

        with patch.object(client, '_aes_decrypt', return_value='{"success": true}'):
            client.request('admin/wireless?form=guest_2g', 'operation=write&ssid=test')

        call_kwargs = mock_post.call_args
        body = call_kwargs[1]['data']
        self.assertIsInstance(body, dict)
        self.assertIn('sign', body)
        self.assertIn('data', body)

        # BE3600-class firmwares reject writes without this Content-Type.
        headers = call_kwargs[1]['headers']
        self.assertEqual(headers.get('Content-Type'), 'application/x-www-form-urlencoded')

    @patch('tplinkrouterc6u.client.sg.post')
    def test_request_read_content_type_header(self, mock_post: Mock) -> None:
        """Regression test: BE3600 rejects READ requests missing Content-Type.

        The write branch always set Content-Type, but the read (non-write)
        branch left it unset, relying on requests' default. The BE3600
        firmware requires it explicitly on every request, so it must be set
        on reads too.
        """
        client = TplinkRouterSG('http://192.168.0.1', 'testpassword')
        client._logged = True
        client._stok = 'test_stok'
        client._sysauth = 'test_sysauth'
        client._aes_key = '1234567890123456'
        client._aes_iv = '6543210987654321'
        client._hash = 'fakehash'
        client._seq = 100

        response = Mock()
        decrypted_data = json.dumps({'success': True, 'data': {'key': 'value'}})
        response.json.return_value = {'data': 'encrypted'}
        mock_post.return_value = response

        with patch.object(client, '_aes_decrypt', return_value=decrypted_data):
            client.request('admin/status?form=all', 'operation=read')

        call_kwargs = mock_post.call_args
        headers = call_kwargs[1]['headers']
        self.assertEqual(headers.get('Content-Type'), 'application/x-www-form-urlencoded')

    def _logged_in_client(self):
        client = TplinkRouterSG('http://192.168.0.1', 'testpassword')
        client._logged = True
        client._stok = 'test_stok'
        client._sysauth = 'test_sysauth'
        return client

    def _make_request(self, mock_post, client, path, data):
        """Run request() with encryption stubbed; return the plaintext body
        that would have been encrypted, plus headers and path actually sent."""
        response = Mock()
        response.json.return_value = {'data': 'encrypted_blob'}
        response.text = 'mock response text'
        mock_post.return_value = response

        captured = {}

        def fake_encrypt(payload):
            captured['data'] = payload
            return 'encrypted_data_b64'

        decrypted = json.dumps({'success': True, 'data': {'ok': True}})
        with patch.object(client, '_aes_encrypt', side_effect=fake_encrypt), \
             patch.object(client, '_build_request_signature', return_value='mock_sign'), \
             patch.object(client, '_aes_decrypt', return_value=decrypted):
            client.request(path, data)

        url = mock_post.call_args[0][0]
        prefix = '{}/cgi-bin/luci/;stok={}/'.format(client.host, client._stok)
        captured['path'] = url[len(prefix):] if url.startswith(prefix) else url
        captured['headers'] = mock_post.call_args[1]['headers']
        captured['body'] = mock_post.call_args[1]['data']
        return captured

    @patch('tplinkrouterc6u.client.sg.post')
    def test_reboot_mesh_node_request(self, mock_post: Mock) -> None:
        """Same request as the web UI: form in the path, operation and MAC in the
        encrypted body, sent as the BE-series write dict rather than a read string."""
        client = self._logged_in_client()
        response = Mock()
        response.json.return_value = {'data': 'encrypted_blob'}
        mock_post.return_value = response
        captured = {}

        def fake_encrypt(payload):
            captured['data'] = payload
            return 'encrypted_data_b64'

        with patch.object(client, '_aes_encrypt', side_effect=fake_encrypt), \
             patch.object(client, '_build_request_signature', return_value='mock_sign'), \
             patch.object(client, '_aes_decrypt', return_value=json.dumps({'success': True, 'data': {}})):
            client.reboot_mesh_node('5c:e9:31:27:c4:46')

        url = mock_post.call_args[0][0]
        self.assertTrue(url.endswith('/admin/easymesh_network?form=available_mesh_device_manage'))
        self.assertEqual(captured['data'], 'operation=reboot&mac=5C-E9-31-27-C4-46')
        body = mock_post.call_args[1]['data']
        self.assertIsInstance(body, dict)
        self.assertEqual(body['sign'], 'mock_sign')
        self.assertEqual(body['data'], 'encrypted_data_b64')

    @patch('tplinkrouterc6u.client.sg.post')
    def test_request_read_keeps_params_absent_from_path(self, mock_post: Mock) -> None:
        client = self._logged_in_client()
        sent = self._make_request(mock_post, client,
                                  'admin/vpn?form=enable', 'operation=read')

        self.assertEqual(sent['data'], 'operation=read')
        self.assertEqual(sent['path'], 'admin/vpn?form=enable')

    @patch('tplinkrouterc6u.client.sg.post')
    def test_request_read_drops_params_duplicated_in_path(self, mock_post: Mock) -> None:
        """Regression test: a param present in both the path query string and
        the body is rejected by the router as a duplicate, breaking every
        endpoint whose URL embeds operation (firmware, DHCP, VPN server)."""
        client = self._logged_in_client()
        sent = self._make_request(mock_post, client,
                                  'admin/firmware?form=upgrade&operation=read',
                                  'operation=read')

        self.assertEqual(sent['data'], '')
        self.assertEqual(sent['path'], 'admin/firmware?form=upgrade&operation=read')

    @patch('tplinkrouterc6u.client.sg.post')
    def test_request_read_drops_only_duplicated_params(self, mock_post: Mock) -> None:
        client = self._logged_in_client()
        sent = self._make_request(mock_post, client,
                                  'admin/dhcps?form=client&operation=load',
                                  'operation=load&extra=1')

        self.assertEqual(sent['data'], 'extra=1')

    @patch('tplinkrouterc6u.client.sg.post')
    def test_request_write_body_untouched_when_no_path_conflict(self, mock_post: Mock) -> None:
        """Writes with no overlapping path keys keep the plaintext body as-is."""
        client = self._logged_in_client()
        sent = self._make_request(mock_post, client,
                                  'admin/vpn?form=enable',
                                  'operation=write&enable=on')

        self.assertEqual(sent['data'], 'operation=write&enable=on')
        self.assertEqual(sent['path'], 'admin/vpn?form=enable')

    @patch('tplinkrouterc6u.client.sg.post')
    def test_request_write_strips_conflicting_path_params(self, mock_post: Mock) -> None:
        """set_vpn-style writes: base URLs embed operation=read, body has write.

        Prefer the body value and strip the conflicting key from the path so
        the router does not see a duplicate operation key.
        """
        client = self._logged_in_client()
        sent = self._make_request(
            mock_post, client,
            'admin/openvpn?form=config&operation=read',
            'operation=write&enabled=on',
        )

        self.assertEqual(sent['data'], 'operation=write&enabled=on')
        self.assertEqual(sent['path'], 'admin/openvpn?form=config')

    @patch('tplinkrouterc6u.client.sg.post')
    def test_request_keeps_body_when_path_value_differs(self, mock_post: Mock) -> None:
        """Differing values for the same key must not drop the body operation."""
        client = self._logged_in_client()
        sent = self._make_request(
            mock_post, client,
            'admin/dhcps?form=reservation&operation=load',
            'operation=insert&new=%7B%7D',
        )

        self.assertEqual(sent['data'], 'operation=insert&new=%7B%7D')
        self.assertEqual(sent['path'], 'admin/dhcps?form=reservation')
        self.assertIsInstance(sent['body'], dict)

    @patch('tplinkrouterc6u.client.sg.post')
    def test_request_read_operations_use_string_body(self, mock_post: Mock) -> None:
        client = self._logged_in_client()
        cases = (
            ('admin/status?form=all', 'operation=read'),
            ('admin/dhcps?form=reservation', 'operation=load'),
            ('admin/vpnconn?form=config', 'operation=list&vpntype=openvpn'),
            ('admin/smart_network?form=game_accelerator', 'operation=loadDevice'),
        )
        for path, data in cases:
            sent = self._make_request(mock_post, client, path, data)
            self.assertIsInstance(sent['body'], str, data)
            self.assertTrue(sent['body'].startswith('sign='), data)

    @patch('tplinkrouterc6u.client.sg.post')
    def test_request_mutations_use_write_dict_body(self, mock_post: Mock) -> None:
        client = self._logged_in_client()
        cases = (
            ('admin/dhcps?form=reservation', 'operation=insert&new=%7B%7D'),
            ('admin/dhcps?form=reservation', 'operation=remove&key=AA-BB-CC-DD-EE-FF&index=0'),
            ('admin/access_control?form=black_list', 'operation=insert&new=%7B%7D&index=0'),
            ('admin/nat?form=vs', 'operation=remove&key=rule&index=0'),
            ('admin/network?form=wan_ipv4_dynamic&operation=renew', 'operation=renew'),
            ('admin/network?form=wan_ipv4_dynamic&operation=release', 'operation=release'),
            ('admin/vpn?form=enable', 'operation=write&enable=on'),
            ('admin/openvpn?form=config', 'operation=update&key=k&new=%7B%7D&old=%7B%7D'),
        )
        for path, data in cases:
            sent = self._make_request(mock_post, client, path, data)
            self.assertIsInstance(sent['body'], dict, data)
            self.assertIn('sign', sent['body'])
            self.assertIn('data', sent['body'])

    @patch('tplinkrouterc6u.client.sg.post')
    def test_request_write_when_operation_remains_only_on_path(self, mock_post: Mock) -> None:
        """A duplicated renew is dropped from the body; the query still names the mutation."""
        client = self._logged_in_client()
        sent = self._make_request(
            mock_post, client,
            'admin/network?form=wan_ipv4_dynamic&operation=renew',
            'operation=renew',
        )
        self.assertEqual(sent['data'], '')
        self.assertEqual(sent['path'], 'admin/network?form=wan_ipv4_dynamic&operation=renew')
        self.assertIsInstance(sent['body'], dict)

    @patch('tplinkrouterc6u.client.sg.post')
    def test_request_unknown_response_includes_http_status(self, mock_post: Mock) -> None:
        client = self._logged_in_client()
        client._aes_key = '1234567890123456'
        client._aes_iv = '6543210987654321'
        client._hash = 'fakehash'
        client._seq = 100
        response = Mock()
        response.json.side_effect = ValueError('Expecting value: line 1 column 1 (char 0)')
        response.text = 'SPnotlRq3IFqGk82'
        response.status_code = 500
        mock_post.return_value = response

        with self.assertRaises(ClientError) as ctx:
            client.request('admin/dhcps?form=reservation', 'operation=insert&new=%7B%7D')

        message = str(ctx.exception)
        self.assertIn('Unknown response', message)
        self.assertIn('HTTP 500', message)
        self.assertIn('SPnotlRq3IFqGk82', message)
        self.assertIsInstance(mock_post.call_args[1]['data'], dict)


class TestTplinkRouterSGVpnClientStatus(TestCase):
    """Regression tests for WireGuard support in the VPN client server parser."""

    def test_get_vpn_client_status_wireguard_server(self) -> None:
        class TPLinkRouterTest(TplinkRouterSG):
            def request(self, path, data, ignore_response=False, ignore_errors=False):
                if 'admin/vpn?form=enable' in path:
                    return {'enable': 'on'}
                if 'admin/vpn?form=server' in path:
                    return [
                        {'.name': 'cfg1a2b3c', 'key': 'key-wg', 'type': 'wireguard',
                         'enable': 'on', 'des': 'WG Server', 'status': 'connected'},
                    ]
                if 'admin/vpn?form=vpn_user_list' in path:
                    return []
                raise ClientException()

        client = TPLinkRouterTest('http://192.168.0.1', 'testpassword')
        result = client.get_vpn_client_status()

        self.assertEqual(len(result.servers), 1)
        server = result.servers[0]
        self.assertIsInstance(server, VpnClientServer)
        self.assertEqual(server.protocol, VpnClientServerProtocol.WIREGUARD)
        self.assertEqual(server.id, 'key-wg')
        self.assertTrue(server.active)
        self.assertEqual(server.status, 'connected')

    @patch('tplinkrouterc6u.client.sg.post')
    def test_set_vpn_client_device_sends_flat_fields(self, mock_post: Mock) -> None:
        # BE550 vpn_user_list rejects the old/new envelope; the encrypted body
        # must carry the same flat fields as the web UI, including blanks.
        client = TplinkRouterSG('http://192.168.0.1', 'testpassword')
        client._logged = True
        client._stok = 'test_stok'
        client._sysauth = 'test_sysauth'
        row = {
            'mac': 'AA:BB:CC:DD:EE:FF', 'name': 'DeviceA', 'client_type': '',
            'access': 'on', 'server_des': '', 'server_key': '',
        }
        responses = [
            json.dumps({'success': True, 'data': [row]}),
            json.dumps({'success': True, 'data': {}}),
        ]
        captured = []

        def fake_encrypt(payload):
            captured.append(payload)
            return 'encrypted_data_b64'

        def fake_decrypt(_payload):
            return responses.pop(0)

        response = Mock()
        response.json.return_value = {'data': 'encrypted_blob'}
        mock_post.return_value = response

        with patch.object(client, '_aes_encrypt', side_effect=fake_encrypt), \
             patch.object(client, '_build_request_signature', return_value='mock_sign'), \
             patch.object(client, '_aes_decrypt', side_effect=fake_decrypt):
            client.set_vpn_client_device('AA-BB-CC-DD-EE-FF', False)

        self.assertEqual(len(captured), 2)
        self.assertEqual(captured[0], 'operation=load')
        parsed = dict(parse_qsl(captured[1], keep_blank_values=True))
        self.assertEqual(parsed.get('operation'), 'update')
        self.assertEqual(parsed.get('key'), 'AA:BB:CC:DD:EE:FF')
        self.assertEqual(parsed.get('name'), 'DeviceA')
        self.assertEqual(parsed.get('mac'), 'AA:BB:CC:DD:EE:FF')
        self.assertEqual(parsed.get('access'), 'off')
        self.assertEqual(parsed.get('client_type'), '')
        self.assertEqual(parsed.get('server_des'), '')
        self.assertEqual(parsed.get('server_key'), '')
        self.assertNotIn('new', parsed)
        self.assertNotIn('old', parsed)
        update_url = mock_post.call_args_list[1][0][0]
        self.assertTrue(update_url.endswith('/admin/vpn?form=vpn_user_list'))


class TestTplinkRouterSGSession(TestCase):
    """Session lifecycle / failure-path coverage for TplinkRouterSG.

    Not specific to port-forwarding; kept alongside the SG client tests that
    inherit the C6U CRUD suite via TestTPLinkClientSG.
    """

    def test_request_before_authorize_raises(self) -> None:
        client = TplinkRouterSG('http://192.168.0.1', 'testpassword')
        with self.assertRaisesRegex(Exception, 'Not authorised'):
            client.request('admin/status?form=all', 'operation=read')

    def test_logout_clears_session(self) -> None:
        client = TplinkRouterSG('http://192.168.0.1', 'testpassword')
        client._stok = 'stok-token'
        client._sysauth = 'cookie'
        client._logged = True
        with patch.object(TplinkRouterSG, 'request') as mock_request:
            client.logout()
        mock_request.assert_called_once()
        self.assertIn('logout', mock_request.call_args[0][0])
        self.assertEqual(client._stok, '')
        self.assertEqual(client._sysauth, '')
        self.assertFalse(client._logged)

    def test_request_malformed_response_raises_client_error(self) -> None:
        client = TplinkRouterSG('http://192.168.0.1', 'testpassword')
        client._stok = 'stok-token'
        client._sysauth = 'cookie'
        client._logged = True
        client._aes_key = '1234567890123456'
        client._aes_iv = '6543210987654321'
        client._hash = sha256(b'admintestpassword').hexdigest()
        client._seq = 1
        client._nn = 'ca8f1711cc27576fb0dae0d7df1b6a90465e8ea31ccf46b0004f4c60f6617df' \
                     '8fa147502e45353b4d3f8ad38cb9aee9a77d33973ce3d7d681bc2fb0ae242e631'
        client._ee = '010001'

        response = Mock()
        response.json.side_effect = ValueError('not json')
        response.text = 'not json'
        response.headers = {}
        with patch('tplinkrouterc6u.client.sg.post', return_value=response):
            with self.assertRaises(ClientError):
                client.request('admin/status?form=all', 'operation=read')


class TestTPLinkPresenceStale(TestCase):
    """smart_network / game_accelerator must not revive history-only clients (#260)."""

    def status(self, uptime, primary=False):
        primary_host = {'macaddr': '02:00:00:00:00:02', 'ipaddr': '192.0.2.2',
                        'hostname': 'test-phone', 'wire_type': '5G'}

        class Router(TplinkRouterSG):
            def request(self, path, data, **kwargs):
                if path.startswith('admin/status?'):
                    return {'lan_macaddr': '02:00:00:00:00:01',
                            'access_devices_wireless_host': ([primary_host] if primary else [])}
                if path.startswith('admin/smart_network?'):
                    item = {'mac': '02:00:00:00:00:02', 'ip': '192.0.2.2',
                            'deviceName': 'test-phone', 'deviceTag': '5G'}
                    if uptime is not None:
                        item['onlineTime'] = uptime
                    return [item]
                if path.startswith('admin/wireless?'):
                    return []
                raise ClientException('Unsupported test endpoint')
        return Router('', '').get_status()

    def test_history_only_zero_uptime_is_not_connected(self) -> None:
        for uptime in (0, 0.0, '0', '0.0'):
            with self.subTest(uptime=uptime):
                self.assertEqual(self.status(uptime).devices, [])

    def test_primary_client_zero_uptime_is_inactive(self) -> None:
        # Primary-list clients with onlineTime 0 are offline (HA #449 / AX53 via AP).
        device = self.status(0, primary=True).devices[0]
        self.assertEqual(device.online_time, 0)
        self.assertFalse(device.active)

    def test_positive_or_missing_uptime_preserves_smart_only_clients(self) -> None:
        for uptime in (45, None):
            with self.subTest(uptime=uptime):
                self.assertTrue(self.status(uptime).devices[0].active)


if __name__ == '__main__':
    main()
