from unittest import main
from unittest.mock import patch, Mock
try:
    from .test_client_c6u import TestTPLinkClient
except ImportError:
    from test_client_c6u import TestTPLinkClient
from tplinkrouterc6u import TplinkRouterV1_11, ClientException


class TestTPLinkClientV1_11(TestTPLinkClient):
    """Inherits all tests from TestTPLinkClient, using TplinkRouterV1_11."""

    router_class = TplinkRouterV1_11
    firmware_path = 'admin/firmware?form=upgrade&operation=read'
    game_accelerator_path = 'admin/smart_network?form=game_accelerator&operation=loadDevice'
    easymesh_device_list_path = (
        'admin/easymesh_network?form=get_mesh_device_list_all&operation=read')
    onemesh_topology_path = 'admin/onemesh_network?form=mesh_topology&operation=read'
    openvpn_config_path = 'admin/openvpn?form=config&operation=read'
    pptpd_config_path = 'admin/pptpd?form=config&operation=read'
    vpn_uses_data_param = False

    # V1_11-specific tests only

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


if __name__ == '__main__':
    main()
