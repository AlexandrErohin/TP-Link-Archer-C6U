"""HTTPS session setup for firmware that still needs legacy TLS renegotiation."""

import ssl

from requests import Session
from requests.adapters import HTTPAdapter


def build_legacy_ssl_context(verify_ssl: bool) -> ssl.SSLContext:
    """Return a client context that can talk to legacy-renegotiation HTTPS stacks.

    Built without ``create_default_context()``: that helper always loads system
    CAs from disk, which Home Assistant treats as blocking I/O on the event
    loop. CAs are loaded only when certificate verification is enabled.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # OpenSSL 3 rejects these servers unless the client opts into the old
    # renegotiation handshake (UNSAFE_LEGACY_RENEGOTIATION_DISABLED).
    if hasattr(ssl, 'OP_LEGACY_SERVER_CONNECT'):
        ctx.options |= ssl.OP_LEGACY_SERVER_CONNECT
    if verify_ssl is False:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_default_certs()
    return ctx


class LegacyHTTPSAdapter(HTTPAdapter):
    """Send HTTPS through a prepared SSL context.

    ``requests`` accepts ``Session.verify`` only as a bool or a CA path. Passing
    an ``ssl.SSLContext`` there raises ``TypeError`` before the handshake.
    """

    def __init__(self, ssl_context: ssl.SSLContext, **kwargs) -> None:
        self.ssl_context = ssl_context
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs) -> None:
        kwargs['ssl_context'] = self.ssl_context
        super().init_poolmanager(*args, **kwargs)

    def proxy_manager_for(self, proxy, **kwargs):
        kwargs['ssl_context'] = self.ssl_context
        return super().proxy_manager_for(proxy, **kwargs)


def configure_session_tls(session: Session, host: str, verify_ssl: bool) -> None:
    """Apply ``verify_ssl`` and, for HTTPS hosts, mount the legacy TLS adapter."""
    if verify_ssl is False:
        session.verify = False
    if host.startswith('https://'):
        session.mount('https://', LegacyHTTPSAdapter(build_legacy_ssl_context(verify_ssl)))
