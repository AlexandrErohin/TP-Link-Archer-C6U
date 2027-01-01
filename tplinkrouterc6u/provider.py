from logging import Logger

from tplinkrouterc6u.client.xdr import TPLinkXDRClient
from tplinkrouterc6u.common.exception import AuthorizeError, ClientException
from tplinkrouterc6u.client.c6u import TplinkRouter, TplinkRouterV1_11
from tplinkrouterc6u.client.ax72 import TplinkRouterAX72
from tplinkrouterc6u.client.sg import TplinkRouterSG
from tplinkrouterc6u.client.deco import TPLinkDecoClient
from tplinkrouterc6u.client.deco_sg import TplinkDecoSGRouter
from tplinkrouterc6u.client.halo_h50g import TplinkHaloH50GRouter
from tplinkrouterc6u.client_abstract import AbstractRouter
from tplinkrouterc6u.client.mr import TPLinkMRClient, TPLinkMRClientGCM, TPLinkMR600Client
from tplinkrouterc6u.client.c50 import TPLinkC50Client
from tplinkrouterc6u.client.wr841 import TPLinkWR841NClient
from tplinkrouterc6u.client.mr200 import TPLinkMR200Client
from tplinkrouterc6u.client.mr6400v7 import TPLinkMR6400v7Client
from tplinkrouterc6u.client.ex import TPLinkEXClient, TPLinkEXClientGCM, TPLinkEXClientGCMOAEP
from tplinkrouterc6u.client.c5400x import TplinkC5400XRouter
from tplinkrouterc6u.client.re813xe import TplinkRE813XERouter
from tplinkrouterc6u.client.re235be import TplinkRE235BERouter
from tplinkrouterc6u.client.pgw2440 import TplinkPGW2440Router
from tplinkrouterc6u.client.c3200 import TplinkC3200Router
from tplinkrouterc6u.client.c1200 import TplinkC1200Router
from tplinkrouterc6u.client.c80 import TplinkC80Router
from tplinkrouterc6u.client.vr import TPLinkVRClient
from tplinkrouterc6u.client.vr400v2 import TPLinkVR400v2Client
from tplinkrouterc6u.client.r import TPLinkRClient
from tplinkrouterc6u.client.er import TPLinkERClient
from tplinkrouterc6u.client.wdr import TplinkWDRRouter
from tplinkrouterc6u.client.re330 import TplinkRE330Router
from tplinkrouterc6u.client.deco_e4r import TplinkDecoE4RRouter
from tplinkrouterc6u.client.eap115 import TPLinkEAP115Client
from tplinkrouterc6u.client.cpe210 import TPLinkCPE210Client
from tplinkrouterc6u.client.sg108e import TPLinkSG108EClient
from tplinkrouterc6u.client.vr1200v import TplinkVR1200vRouter
from tplinkrouterc6u.client.re365 import TplinkRE365Router
from tplinkrouterc6u.client.wa850re import TplinkWA850RERouter
from tplinkrouterc6u.discovery import DetectionResult


class TplinkRouterProvider:
    @staticmethod
    def get_client(host: str, password: str, username: str = 'admin', logger: Logger = None,
                   verify_ssl: bool = True, timeout: int = 30) -> AbstractRouter:
        """Auto-select a client by trying supports() in turn.

        Clients matched via supports() are not yet authorized; call authorize()
        before using them. A supports() exception is treated as a failed match so
        one protocol probe cannot abort detection. TplinkC1200Router is an
        exception: it is skipped in the loop (its supports() only reads the RSA
        key) and returned only after a successful login, so that session is
        already authorized. See also get_client_safe() for a passive-first
        alternative that always returns a logged-in session.
        """
        if username and '@' in username:
            raise AuthorizeError(
                'For local login use `admin` or `user` and the local password; '
                'TP-Link ID login is not supported')

        for client_name, client in TplinkRouterProvider.get_clients().items():
            # C1200 supports() only reads the RSA key; it is checked by a real login below
            if client is TplinkC1200Router:
                continue
            router = client(host, password, username, logger, verify_ssl, timeout)
            try:
                matched = router.supports()
            except Exception as exc:
                # A probe aimed at another protocol must not abort detection.
                matched = False
                if logger is not None:
                    logger.debug(
                        'TplinkRouterProvider: supports() failed for %s (%s): %s',
                        host, client.__name__, exc,
                    )
            else:
                if not matched and logger is not None:
                    logger.debug('TplinkRouterProvider: supports() failed for %s (%s)', host, client.__name__)
            if matched:
                if logger is not None:
                    logger.info(
                        'TplinkRouterProvider: supports() returned True for %s, client chosen: %s',
                        host, client.__name__,
                    )
                return router

        message = ('Login failed! Please check if your router local password is correct,'
                   'check if the default router username is correct or '
                   'try to use web encrypted password instead. Check the documentation!')
        router = TplinkC1200Router(host, password, username, logger, verify_ssl, timeout)
        try:
            router.authorize()
            if logger is not None:
                logger.info(
                    'TplinkRouterProvider: authorize() succeeded for %s, client chosen: %s',
                    host, TplinkC1200Router.__name__,
                )
            # C1200 turns Traffic Monitor enrich off; C5400X needs it and reaches here with PKCS#1.
            if router._pkcs1:
                try:
                    firmware = router.get_firmware()
                    label = '{} {}'.format(firmware.model or '', firmware.hardware_version or '')
                    if 'C5400X' in label.upper():
                        router._status_traffic_enrich = True
                except Exception:
                    pass
            return router
        except Exception:
            pass

        for client in [TPLinkVRClient, TPLinkXDRClient]:
            router = client(host, password, username, None, verify_ssl, timeout)
            try:
                router.authorize()
                message = ('Your router might be supported by {}. Please open the issue here '
                           'https://github.com/AlexandrErohin/TP-Link-Archer-C6U').format(router.__class__)
                break
            except Exception:
                pass

        raise ClientException(message)

    @staticmethod
    def discover(host: str, verify_ssl: bool = True, timeout: int = 30) -> DetectionResult:
        """Fingerprint known LuCI families without sending credentials."""
        from tplinkrouterc6u.discovery import discover_router
        return discover_router(host, verify_ssl=verify_ssl, timeout=timeout)

    @staticmethod
    def get_client_safe(host: str, password: str, username: str = 'admin',
                        logger: Logger = None, verify_ssl: bool = True,
                        timeout: int = 30) -> AbstractRouter:
        """Select one client passively, then authorize at most once.

        Unlike get_client(), this never tries multiple client implementations
        or silently falls back to another authentication path. Unsupported
        families must be selected explicitly or use legacy discovery.
        Returns an already-authorized session; get_client() by contrast
        returns a client on which authorize() still has to be called.
        """
        from tplinkrouterc6u.discovery import DetectionError
        result = TplinkRouterProvider.discover(host, verify_ssl, timeout)
        # AX72 is omitted: a 512-bit auth key is ambiguous with cert-less SG
        # (e.g. Archer BE600 US). Pick TplinkRouterAX72 explicitly or use get_client().
        clients = {
            'TplinkRouterSG': TplinkRouterSG,
            'TplinkRouterAX72': TplinkRouterAX72,
            'TplinkRouterV1_11': TplinkRouterV1_11,
            'TplinkRouter': TplinkRouter,
        }
        cls = clients.get(result.client_name)
        if cls is None:
            raise DetectionError(
                'Router protocol not identified by read-only fingerprint; '
                'select a client explicitly instead of trying passwords.')
        router = cls(host, password, username, logger, verify_ssl, timeout)
        # Classic LuCI historically retries login on malformed/403 responses.
        # For safe detection, a failed login must never trigger a second try.
        if isinstance(router, TplinkRouter):
            router._retry_login_on_403 = False
        router.authorize()
        return router

    @staticmethod
    def get_clients() -> dict[str, type[AbstractRouter]]:
        return {
            TplinkPGW2440Router.__name__: TplinkPGW2440Router,
            TplinkRE813XERouter.__name__: TplinkRE813XERouter,
            TplinkC5400XRouter.__name__: TplinkC5400XRouter,
            TPLinkVRClient.__name__: TPLinkVRClient,
            TPLinkEXClientGCMOAEP.__name__: TPLinkEXClientGCMOAEP,
            TPLinkEXClientGCM.__name__: TPLinkEXClientGCM,
            TPLinkEXClient.__name__: TPLinkEXClient,
            TplinkVR1200vRouter.__name__: TplinkVR1200vRouter,
            TPLinkC50Client.__name__: TPLinkC50Client,
            TPLinkWR841NClient.__name__: TPLinkWR841NClient,
            TPLinkMRClientGCM.__name__: TPLinkMRClientGCM,
            TPLinkMRClient.__name__: TPLinkMRClient,
            TPLinkMR200Client.__name__: TPLinkMR200Client,
            TPLinkMR6400v7Client.__name__: TPLinkMR6400v7Client,
            TPLinkVR400v2Client.__name__: TPLinkVR400v2Client,
            TPLinkMR600Client.__name__: TPLinkMR600Client,
            TplinkDecoSGRouter.__name__: TplinkDecoSGRouter,
            TplinkHaloH50GRouter.__name__: TplinkHaloH50GRouter,
            TPLinkDecoClient.__name__: TPLinkDecoClient,
            TPLinkXDRClient.__name__: TPLinkXDRClient,
            TPLinkRClient.__name__: TPLinkRClient,
            TPLinkERClient.__name__: TPLinkERClient,
            TplinkRouterSG.__name__: TplinkRouterSG,
            TplinkRouterV1_11.__name__: TplinkRouterV1_11,
            TplinkRouterAX72.__name__: TplinkRouterAX72,
            TplinkRouter.__name__: TplinkRouter,
            TplinkRE235BERouter.__name__: TplinkRE235BERouter,
            TplinkC80Router.__name__: TplinkC80Router,
            TplinkWDRRouter.__name__: TplinkWDRRouter,
            TplinkRE330Router.__name__: TplinkRE330Router,
            TplinkWA850RERouter.__name__: TplinkWA850RERouter,
            TplinkRE365Router.__name__: TplinkRE365Router,
            TplinkDecoE4RRouter.__name__: TplinkDecoE4RRouter,
            TplinkC3200Router.__name__: TplinkC3200Router,
            TPLinkEAP115Client.__name__: TPLinkEAP115Client,
            TPLinkCPE210Client.__name__: TPLinkCPE210Client,
            TPLinkSG108EClient.__name__: TPLinkSG108EClient,
            TplinkC1200Router.__name__: TplinkC1200Router,
        }
