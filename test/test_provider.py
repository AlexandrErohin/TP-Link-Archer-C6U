from unittest import TestCase, main
from unittest.mock import Mock, patch

from requests.exceptions import ConnectionError

from tplinkrouterc6u.client.c1200 import TplinkC1200Router
from tplinkrouterc6u.client.vr import TPLinkVRClient
from tplinkrouterc6u.client.xdr import TPLinkXDRClient
from tplinkrouterc6u.common.dataclass import Firmware
from tplinkrouterc6u.common.exception import AuthorizeError, ClientException
from tplinkrouterc6u.provider import TplinkRouterProvider

ONLY_C1200 = {TplinkC1200Router.__name__: TplinkC1200Router}


@patch.object(TplinkRouterProvider, 'get_clients', return_value=ONLY_C1200)
class TestProviderGetClient(TestCase):
    """C1200 supports() only reads the RSA key, so get_client() must pick C1200 by a real login."""

    def test_c1200_is_not_chosen_by_supports(self, _get_clients) -> None:
        with patch.object(TplinkC1200Router, 'supports', return_value=True) as supports, \
                patch.object(TplinkC1200Router, 'authorize',
                             side_effect=ClientException('login failed')) as authorize, \
                patch.object(TPLinkVRClient, 'authorize', side_effect=ClientException('login failed')), \
                patch.object(TPLinkXDRClient, 'authorize', side_effect=ClientException('login failed')):
            with self.assertRaises(ClientException):
                TplinkRouterProvider.get_client('http://192.168.0.1', 'secret')

        supports.assert_not_called()
        authorize.assert_called_once()

    def test_c1200_is_chosen_after_successful_login(self, _get_clients) -> None:
        with patch.object(TplinkC1200Router, 'supports', return_value=True) as supports, \
                patch.object(TplinkC1200Router, 'authorize') as authorize:
            router = TplinkRouterProvider.get_client('http://192.168.0.1', 'secret')

        self.assertIsInstance(router, TplinkC1200Router)
        authorize.assert_called_once()
        supports.assert_not_called()
        self.assertFalse(router._status_traffic_enrich)

    def test_tplink_id_username_raises(self, _get_clients) -> None:
        with self.assertRaises(AuthorizeError) as ctx:
            TplinkRouterProvider.get_client('http://192.168.0.1', 'secret',
                                            username='user@example.com')
        self.assertIn('TP-Link ID', str(ctx.exception))
        self.assertIn('admin', str(ctx.exception))

    def test_c5400x_enables_traffic_enrich_after_pkcs1_login(self, _get_clients) -> None:
        def authorize(self):
            self._pkcs1 = True
            self._logged = True

        with patch.object(TplinkC1200Router, 'authorize', authorize), \
                patch.object(TplinkC1200Router, 'get_firmware',
                             return_value=Firmware('ArcherC5400X v1.0', 'ArcherC5400X', '1.2.1')):
            router = TplinkRouterProvider.get_client('http://192.168.0.1', 'secret')

        self.assertTrue(router._status_traffic_enrich)

    def test_non_c5400x_keeps_traffic_enrich_off(self, _get_clients) -> None:
        def authorize(self):
            self._pkcs1 = True
            self._logged = True

        with patch.object(TplinkC1200Router, 'authorize', authorize), \
                patch.object(TplinkC1200Router, 'get_firmware',
                             return_value=Firmware('Archer C1200 v1.0', 'Archer C1200', '1.0.0')):
            router = TplinkRouterProvider.get_client('http://192.168.0.1', 'secret')

        self.assertFalse(router._status_traffic_enrich)


class TestProviderSupportsErrors(TestCase):
    def test_get_client_continues_when_supports_raises(self) -> None:
        class RaisingClient:
            def __init__(self, host, password, username='admin', logger=None,
                         verify_ssl=True, timeout=30):
                self.host = host

            def supports(self):
                raise ConnectionError('Connection aborted.', 'BadStatusLine')

        class MatchingClient:
            def __init__(self, host, password, username='admin', logger=None,
                         verify_ssl=True, timeout=30):
                self.host = host

            def supports(self):
                return True

        logger = Mock()
        clients = {
            'RaisingClient': RaisingClient,
            'MatchingClient': MatchingClient,
        }
        with patch.object(TplinkRouterProvider, 'get_clients', return_value=clients):
            router = TplinkRouterProvider.get_client(
                'http://192.168.0.1', 'secret', logger=logger)

        self.assertIsInstance(router, MatchingClient)
        logger.debug.assert_called()
        self.assertIn('BadStatusLine', str(logger.debug.call_args[0][-1]))


if __name__ == '__main__':
    main()
