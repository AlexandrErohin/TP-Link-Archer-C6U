"""Unit tests for the TP-Link TL-WA850RE client, run against a local fake device."""

import json
import threading
import unittest
from hashlib import md5
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from tplinkrouterc6u import Connection, TplinkRE365Router, TplinkWA850RERouter
from tplinkrouterc6u.common.exception import AuthorizeError, ClientException
from tplinkrouterc6u.provider import TplinkRouterProvider

NONCE = "4000a8c0167c2f3f"
PASSWORD = "test-password"


def _md5(text):
    return md5(text.encode()).hexdigest().upper()


class FakeDevice(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _reply(self, payload, code=200, cookie=False):
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(code)
        if cookie and self.server.send_cookie:
            self.send_header("Set-Cookie", f"COOKIE={NONCE}; PATH=/; MAXAGE=9999; VERSION=1")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._reply(b"<html></html>", cookie=True)

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        form = {k: v[0] for k, v in form.items()}
        srv = self.server
        srv.calls.append((self.path, form))
        if self.path == "/data/lang.json":
            return self._reply({"success": True, "data": {
                "force": False, "locale": "en_US", "model": srv.model, "cookie": NONCE}})
        if self.path == "/data/login.type.json":
            return self._reply({"success": True, "data": {
                "passwordOnly": True, "isSetup": srv.is_setup}})
        if self.path == "/data/login.json":
            if form.get("encoded") == _md5(f"{_md5(PASSWORD)}:{NONCE}") and form.get("nonce") == NONCE:
                srv.logged_in = True
                return self._reply({"success": True})
            return self._reply({"success": False, "errorcode": "login failed",
                                "data": {"failureCount": 1, "attemptsAllowed": 9}})
        if not srv.logged_in:
            return self._reply({"success": False, "errorcode": "timeout"})
        data = {
            "/data/status.json": {
                "wireless_2g_enable": "on", "wireless_5g_enable": "off", "wirelessCount": 1,
                "wirelessGrid": [{"name": "Phone", "ipaddr": "192.168.0.10",
                                  "mac": "74-D4-35-A1-87-50", "type": "2.4G"}]},
            "/data/status_lan_ipv4.json": {"lan_macaddr": "00-14-78-B1-09-45"},
            "/data/firmware.set.json": {
                "firmware_version": "1.0.0", "hardware_version": "TL-WA850RE v5.0"},
        }.get(self.path)
        if data is None:
            return self._reply(b"<H1>404</H1>", 404)
        self._reply({"success": True, "data": data})


class TestWA850REClient(unittest.TestCase):
    def setUp(self):
        self.device = HTTPServer(("127.0.0.1", 0), FakeDevice)
        self.device.calls = []
        self.device.model = "TL-WA850RE"
        self.device.is_setup = True
        self.device.logged_in = False
        self.device.send_cookie = True
        threading.Thread(target=self.device.serve_forever, args=(0.01,), daemon=True).start()
        self.host = f"http://127.0.0.1:{self.device.server_port}"
        self.router = TplinkWA850RERouter(self.host, PASSWORD, timeout=5)

    def tearDown(self):
        self.router._session.close()
        self.device.shutdown()
        self.device.server_close()

    def paths(self):
        return [path for path, _ in self.device.calls]

    def test_supports_logs_in(self):
        self.assertTrue(self.router.supports())
        self.assertIn("/data/login.json", self.paths())
        self.assertTrue(self.router._authorized)

    def test_supports_rejects_wrong_password(self):
        self.router.password = "wrong"
        self.assertFalse(self.router.supports())
        self.assertFalse(self.router._authorized)

    def test_status(self):
        self.router.authorize()
        status = self.router.get_status()
        self.assertEqual(status.wifi_clients_total, 1)
        self.assertEqual(status.devices[0].hostname, "Phone")
        self.assertEqual(status.devices[0].ipaddr, "192.168.0.10")
        self.assertEqual(status.devices[0].type, Connection.HOST_2G)
        self.assertEqual(status.lan_macaddr, "00-14-78-B1-09-45")
        self.assertIs(status.wifi_2g_enable, True)
        self.assertIsNone(status.wifi_5g_enable)  # 2.4 GHz only

    def test_firmware_model_from_lang(self):
        self.router.authorize()
        firmware = self.router.get_firmware()
        self.assertEqual(firmware.model, "TL-WA850RE")
        self.assertEqual(firmware.hardware_version, "TL-WA850RE v5.0")
        self.assertEqual(firmware.firmware_version, "1.0.0")

    def test_nonce_falls_back_to_lang(self):
        self.device.send_cookie = False
        self.router.authorize()
        self.assertTrue(self.router._authorized)

    def test_wrong_password_is_tried_once(self):
        self.router.password = "wrong"
        with self.assertRaisesRegex(AuthorizeError, "login failed, attempts left: 9"):
            self.router.authorize()
        self.assertEqual(self.paths().count("/data/login.json"), 1)
        self.assertFalse(self.router._authorized)

    def test_never_sets_password_on_unconfigured_device(self):
        self.device.is_setup = False
        with self.assertRaisesRegex(ClientException, "initial setup"):
            self.router.authorize()
        self.assertNotIn("/data/login.json", self.paths())

    def test_status_errors_use_wa850re_label(self):
        self.router.authorize()
        self.device.logged_in = True
        original = FakeDevice.do_POST

        def missing_grid(handler):
            form = parse_qs(handler.rfile.read(int(handler.headers["Content-Length"])).decode())
            form = {k: v[0] for k, v in form.items()}
            handler.server.calls.append((handler.path, form))
            if handler.path == "/data/status.json":
                return handler._reply({"success": True, "data": {"wirelessCount": 1}})
            return original(handler)

        FakeDevice.do_POST = missing_grid
        try:
            with self.assertRaisesRegex(ClientException, "WA850RE: wirelessGrid"):
                self.router.get_status()
        finally:
            FakeDevice.do_POST = original

    def test_expired_session_allows_new_login(self):
        self.router.authorize()
        self.device.logged_in = False
        with self.assertRaisesRegex(ClientException, "session expired"):
            self.router.get_status()
        self.router.authorize()
        self.assertEqual(self.router.get_status().wifi_clients_total, 1)

    def test_failed_logout_still_clears_session(self):
        self.router.authorize()
        with self.assertRaises(Exception):
            self.router.logout()
        self.assertFalse(self.router._authorized)

    def test_unimplemented_operations(self):
        for operation in (self.router.reboot, self.router.get_ipv4_status,
                          lambda: self.router.set_wifi(Connection.HOST_2G, True)):
            with self.assertRaises(NotImplementedError):
                operation()

    def test_provider_order(self):
        clients = list(TplinkRouterProvider.get_clients())
        self.assertLess(clients.index(TplinkWA850RERouter.__name__),
                        clients.index(TplinkRE365Router.__name__))

    def test_provider_selects_client(self):
        router = TplinkRouterProvider.get_client(self.host, PASSWORD, timeout=5)
        self.assertIs(type(router), TplinkWA850RERouter)


if __name__ == "__main__":
    unittest.main()
