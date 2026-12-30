from http.client import BadStatusLine
from unittest import TestCase, main
from unittest.mock import Mock, patch

from requests.exceptions import ConnectionError

from tplinkrouterc6u import (
    TPLinkDecoClient,
    TPLinkXDRClient,
    TplinkC3200Router,
    TplinkRE235BERouter,
    TplinkRE330Router,
    TplinkRouter,
    TplinkRouterProvider,
)
from tplinkrouterc6u.client.c1200 import TplinkC1200Router


def _bad_status_line() -> ConnectionError:
    return ConnectionError(
        'Connection aborted.',
        BadStatusLine(
            'Host\x00 192.168.0.250\x00\x00User-Agent\x00 python-requests\x00\x00ConnectioHTTP/1.',
        ),
    )


class TestSupportsTransportErrors(TestCase):
    def test_deco_supports_false_on_malformed_status_line(self) -> None:
        client = TPLinkDecoClient('http://192.168.0.250', 'password')
        with patch('tplinkrouterc6u.client.c6u.post', side_effect=_bad_status_line()):
            self.assertFalse(client.supports())

    def test_classic_luci_supports_false_on_malformed_status_line(self) -> None:
        client = TplinkRouter('http://192.168.0.250', 'password')
        with patch('tplinkrouterc6u.client.c6u.post', side_effect=_bad_status_line()):
            self.assertFalse(client.supports())

    def test_re235be_supports_false_on_malformed_status_line(self) -> None:
        client = TplinkRE235BERouter('http://192.168.0.250', 'password')
        with patch('tplinkrouterc6u.client.re235be.post', side_effect=_bad_status_line()):
            self.assertFalse(client.supports())

    def test_xdr_supports_false_on_connection_error(self) -> None:
        client = TPLinkXDRClient('http://192.168.0.250', 'password')
        client._session.get = Mock(side_effect=_bad_status_line())
        self.assertFalse(client.supports())

    @patch('tplinkrouterc6u.client.c3200.requests.get', side_effect=_bad_status_line())
    def test_c3200_supports_false_on_connection_error(self, _mock_get: Mock) -> None:
        client = TplinkC3200Router('http://192.168.0.250', 'password')
        self.assertFalse(client.supports())


class TestProviderReachesRE330AfterLuciProbeError(TestCase):
    def test_get_client_selects_re330_when_luci_probe_raises(self) -> None:
        clients = {
            TPLinkDecoClient.__name__: TPLinkDecoClient,
            TplinkRE330Router.__name__: TplinkRE330Router,
            TplinkC1200Router.__name__: TplinkC1200Router,
        }
        with patch.object(TplinkRouterProvider, 'get_clients', return_value=clients), \
                patch('tplinkrouterc6u.client.c6u.post', side_effect=_bad_status_line()), \
                patch.object(TplinkRE330Router, 'supports', return_value=True):
            router = TplinkRouterProvider.get_client('http://192.168.0.250', 'password')

        self.assertIsInstance(router, TplinkRE330Router)


if __name__ == '__main__':
    main()
