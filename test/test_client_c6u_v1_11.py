from unittest import main, TestCase
from unittest.mock import patch, Mock
from json import loads
try:
    from .test_client_c6u import TestTPLinkClient
except ImportError:
    from test_client_c6u import TestTPLinkClient
from tplinkrouterc6u import TplinkRouter, TplinkRouterV1_11, ClientException
from tplinkrouterc6u.common.exception import ClientError, SessionExpired


class TestTPLinkClientV1_11(TestTPLinkClient):
    """Inherits all tests from TestTPLinkClient, using TplinkRouterV1_11."""

    router_class = TplinkRouterV1_11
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

    def test_supports_password_too_long(self) -> None:
        long_password = 'a' * 126
        client = TplinkRouterV1_11('http://192.168.0.1', long_password)
        self.assertFalse(client.supports())

    @patch('tplinkrouterc6u.client.c6u.EncryptionWrapper.rsa_encrypt')
    @patch('tplinkrouterc6u.client.c6u.post')
    def test_authorize_success(self, mock_post: Mock, mock_rsa: Mock) -> None:
        mock_rsa.return_value = 'encrypted_password_hex'

        keys_response = Mock()
        keys_response.json.return_value = {
            'success': True,
            'data': {
                'password': ['mock_nn_value', '010001']
            }
        }

        login_response = Mock()
        login_response.json.return_value = {
            'success': True,
            'data': {
                'stok': 'test_stok_12345'
            }
        }
        login_response.headers = {'set-cookie': 'sysauth=test_sysauth_cookie; path=/'}

        mock_post.side_effect = [keys_response, login_response]

        client = TplinkRouterV1_11('http://192.168.0.1', 'testpassword')
        client.authorize()

        self.assertTrue(client._logged)
        self.assertEqual(client._stok, 'test_stok_12345')
        self.assertEqual(client._sysauth, 'test_sysauth_cookie')
        self.assertEqual(mock_post.call_count, 2)

        first_call = mock_post.call_args_list[0]
        self.assertIn('login?form=keys', first_call[0][0])

        second_call = mock_post.call_args_list[1]
        self.assertIn('login?form=login', second_call[0][0])
        login_data = second_call[1]['data']
        self.assertTrue(login_data.startswith('operation=login&password='))

    @patch('tplinkrouterc6u.client.c6u.EncryptionWrapper.rsa_encrypt')
    @patch('tplinkrouterc6u.client.c6u.post')
    def test_authorize_failure(self, mock_post: Mock, mock_rsa: Mock) -> None:
        mock_rsa.return_value = 'encrypted_password_hex'

        keys_response = Mock()
        keys_response.json.return_value = {
            'success': True,
            'data': {
                'password': ['mock_nn_value', '010001']
            }
        }

        login_response = Mock()
        login_response.json.return_value = {
            'success': False,
            'data': {'errorcode': 'invalid password'}
        }
        login_response.headers = {}

        mock_post.side_effect = [keys_response, login_response]

        client = TplinkRouterV1_11('http://192.168.0.1', 'wrongpassword')

        with self.assertRaises(ClientException) as context:
            client.authorize()

        self.assertIn('Login failed', str(context.exception))
        self.assertIn('invalid password', str(context.exception))
        self.assertFalse(client._logged)

    @patch('tplinkrouterc6u.client.c6u.EncryptionWrapper.rsa_encrypt')
    @patch('tplinkrouterc6u.client.c6u.post')
    def test_authorize_refetches_rsa_key_every_login(self, mock_post: Mock, mock_rsa: Mock) -> None:
        """A key cached from supports() or a previous session must not survive a reboot."""
        mock_rsa.side_effect = lambda password, nn, ee: 'enc-' + nn

        def keys(nn: str) -> Mock:
            response = Mock()
            response.json.return_value = {
                'success': True,
                'data': {'password': [nn, '010001']},
            }
            return response

        def login() -> Mock:
            response = Mock()
            response.json.return_value = {'success': True, 'data': {'stok': 'stok'}}
            response.headers = {'set-cookie': 'sysauth=cookie; path=/'}
            return response

        mock_post.side_effect = [
            keys('nn-boot-1'), login(),
            keys('nn-boot-2'), login(),
        ]

        client = TplinkRouterV1_11('http://192.168.0.1', 'testpassword')
        client._pwdNN = 'stale-nn'
        client._pwdEE = 'stale-ee'
        client.authorize()
        client.authorize()

        self.assertEqual([call.args[1] for call in mock_rsa.call_args_list], ['nn-boot-1', 'nn-boot-2'])
        key_calls = [call for call in mock_post.call_args_list if 'form=keys' in call.args[0]]
        self.assertEqual(len(key_calls), 2)

    @patch('tplinkrouterc6u.client.c6u.EncryptionWrapper.rsa_encrypt')
    @patch('tplinkrouterc6u.client.c6u.post')
    def test_authorize_failure_reports_top_level_errorcode(self, mock_post: Mock, mock_rsa: Mock) -> None:
        mock_rsa.return_value = 'encrypted_password_hex'

        keys_response = Mock()
        keys_response.json.return_value = {
            'success': True,
            'data': {'password': ['mock_nn_value', '010001']},
        }
        login_response = Mock()
        login_response.json.return_value = {
            'errorcode': 'login failed',
            'success': False,
            'data': {'failureCount': 4, 'attemptsAllowed': 6, 'remainTime': 2},
        }
        login_response.headers = {}
        mock_post.side_effect = [keys_response, login_response]

        client = TplinkRouterV1_11('http://192.168.0.1', 'wrongpassword')

        with self.assertRaises(ClientException) as context:
            client.authorize()

        message = str(context.exception)
        self.assertIn('login failed', message)
        self.assertIn('failureCount=4', message)
        self.assertIn('attemptsAllowed=6', message)
        self.assertIn('remainTime=2', message)
        self.assertNotIn('unknown error', message)
        self.assertFalse(client._logged)


_LUA_VPN_ERROR = (
    'Failed to execute call dispatcher target for entry \'/admin/vpn\'.\n'
    'The called action terminated with an exception:\n'
    'bad argument #1 to \'find\' (string expected, got nil)'
)


def _logged_v1_11() -> TplinkRouterV1_11:
    client = TplinkRouterV1_11('http://192.168.0.1', 'password')
    client._logged = True
    client._stok = 'stok'
    client._sysauth = 'sysauth'
    return client


def _json_ok(data):
    response = Mock()
    response.json.return_value = {'success': True, 'data': data}
    response.text = ''
    return response


def _lua_error():
    response = Mock()
    response.json.side_effect = ValueError('Expecting value: line 1 column 1 (char 0)')
    response.text = _LUA_VPN_ERROR
    return response


class TestV1_11VpnClientTransport(TestCase):
    def _vpn_form_answers(self):
        return {
            'admin/vpn?form=enable': {'enable': 'on', 'type': '3', 'ipsec': '1'},
            'admin/vpn?form=server': [
                {'key': 'key-aaa', 'type': 'openvpn', 'enable': 'on', 'des': 'Nord', 'status': 'connected'},
            ],
            'admin/vpn?form=vpn_user_list': [
                {'mac': 'AA:BB:CC:DD:EE:FF', 'name': 'Phone', 'client_type': 'phone', 'access': 'off'},
            ],
        }

    @patch('tplinkrouterc6u.client.c6u.post')
    def test_vpn_client_status_retries_form_body_after_json_lua_error(self, mock_post: Mock) -> None:
        answers = self._vpn_form_answers()

        def fake_post(url, data=None, headers=None, **_kwargs):
            form = next(name for name in answers if name in url)
            if (headers or {}).get('Content-Type') == 'application/json':
                return _lua_error()
            self.assertEqual((headers or {}).get('Content-Type'), 'application/x-www-form-urlencoded')
            self.assertIsInstance(data, str)
            self.assertIn('operation=', data)
            self.assertNotIn('operation=', url.split('?', 1)[-1])
            return _json_ok(answers[form])

        mock_post.side_effect = fake_post
        client = _logged_v1_11()
        status = client.get_vpn_client_status()

        self.assertTrue(status.enabled)
        self.assertEqual(status.servers[0].id, 'key-aaa')
        self.assertEqual(status.devices[0].name, 'Phone')
        self.assertFalse(client._vpn_client_json)
        # The first form pays one JSON miss; later VPN forms stay on the form body.
        self.assertEqual(mock_post.call_count, 4)
        self.assertEqual(mock_post.call_args_list[0].kwargs['headers']['Content-Type'], 'application/json')
        for call in mock_post.call_args_list[1:]:
            self.assertEqual(call.kwargs['headers']['Content-Type'], 'application/x-www-form-urlencoded')

        mock_post.reset_mock()
        client.get_vpn_client_status()
        self.assertEqual(mock_post.call_count, 3)
        for call in mock_post.call_args_list:
            self.assertEqual(call.kwargs['headers']['Content-Type'], 'application/x-www-form-urlencoded')
            self.assertIsInstance(call.kwargs['data'], str)

    @patch('tplinkrouterc6u.client.c6u.post')
    def test_vpn_client_json_success_stays_on_json(self, mock_post: Mock) -> None:
        answers = self._vpn_form_answers()

        def fake_post(url, data=None, headers=None, **_kwargs):
            self.assertEqual((headers or {}).get('Content-Type'), 'application/json')
            form = next(name for name in answers if name in url)
            return _json_ok(answers[form])

        mock_post.side_effect = fake_post
        client = _logged_v1_11()
        client.get_vpn_client_status()
        self.assertTrue(client._vpn_client_json)
        self.assertEqual(mock_post.call_count, 3)

        mock_post.side_effect = lambda *args, **kwargs: _lua_error()
        with self.assertRaises(ClientError):
            client.get_vpn_client_status()
        self.assertEqual(mock_post.call_count, 4)

    @patch('tplinkrouterc6u.client.c6u.post')
    def test_vpn_client_session_expired_does_not_retry_form_body(self, mock_post: Mock) -> None:
        expired = Mock()
        expired.json.return_value = {'success': False, 'errorcode': 'timeout'}
        expired.text = ''
        mock_post.return_value = expired
        client = _logged_v1_11()

        with self.assertRaises(SessionExpired):
            client.get_vpn_client_status()

        self.assertEqual(mock_post.call_count, 1)
        self.assertIsNone(client._vpn_client_json)
        self.assertEqual(mock_post.call_args.kwargs['headers']['Content-Type'], 'application/json')

    @patch('tplinkrouterc6u.client.c6u.post')
    def test_non_vpn_request_stays_json_after_form_latch(self, mock_post: Mock) -> None:
        client = _logged_v1_11()
        client._vpn_client_json = False
        mock_post.return_value = _json_ok({'model': 'Archer AX73'})

        client.request('admin/firmware?form=upgrade', 'operation=read')

        self.assertEqual(mock_post.call_count, 1)
        self.assertEqual(mock_post.call_args.kwargs['headers']['Content-Type'], 'application/json')
        self.assertEqual(loads(mock_post.call_args.kwargs['data'])['operation'], 'read')

    @patch('tplinkrouterc6u.client.c6u.post')
    def test_classic_json_client_does_not_retry_vpn_as_form(self, mock_post: Mock) -> None:
        mock_post.return_value = _lua_error()
        client = TplinkRouter('http://192.168.0.1', 'password')
        client._logged = True
        client._stok = 'stok'
        client._sysauth = 'sysauth'
        with patch.object(client, '_prepare_data', return_value={'sign': 's', 'data': 'e'}):
            with self.assertRaises(ClientError):
                client.request('admin/vpn?form=enable', 'operation=read')

        self.assertEqual(mock_post.call_count, 1)
        self.assertEqual(mock_post.call_args.kwargs['headers']['Content-Type'], 'application/json')


if __name__ == '__main__':
    main()
