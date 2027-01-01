"""Unit tests for the Omada gateway (ER605) client, run against a local fake gateway."""

from http.server import BaseHTTPRequestHandler, HTTPServer
from json import dumps, loads
from threading import Thread
from unittest import TestCase, main
from urllib.parse import parse_qs

from Crypto.PublicKey import RSA
from tplinkrouterc6u import Connection, TPLinkERClient, TplinkRouterProvider
from tplinkrouterc6u.common.exception import AuthorizeError, ClientError, ClientException, SessionExpired

KEY = RSA.generate(2048)
PASSWORD = 'test-password'
UPTIME = 531462
STOK = '0123456789abcdef0123456789abcdef'
COOKIE = 'fedcba9876543210'

LAN = {'t_name': 'LAN1', 't_label': 'LAN1', 't_type': 'physical', 't_proto': 'static', 't_isup': True,
       'macaddr': '00-00-00-00-00-01', 'ipaddr': '192.168.0.1', 'netmask': '255.255.255.0'}
WAN1 = {'t_name': 'WAN1', 't_label': 'WAN', 't_type': 'pppoe', 't_proto': 'pppoe', 't_isup': True,
        'macaddr': '00-00-00-00-00-02', 'ipaddr': '203.0.113.7', 'netmask': '255.255.255.255',
        'gateway': '203.0.113.1', 'dns1': '192.0.2.53', 'dns2': '192.0.2.54', 'second_conn': False}
WAN2 = {'t_name': 'WAN2', 't_label': 'WAN/LAN1', 't_type': 'physical', 't_proto': 'dhcp', 't_isup': True,
        'macaddr': '00-00-00-00-00-03', 'ipaddr': '198.51.100.7', 'netmask': '255.255.255.0',
        'gateway': '198.51.100.1', 'dns1': '192.0.2.55', 'dns2': '0.0.0.0', 'second_conn': False}


def forms():
    return {
        'admin/firmware?form=upgrade': {'hardware_version': 'ER605 v2.0', 'model': 'ER605',
                                        'firmware_version': '2.2.6 Build 20240718 Rel.82712'},
        'admin/sys_status?form=all_usage': {'cpu_usage': {'core1': 2, 'core2': 4, 'core3': 0, 'core4': 6},
                                            'mem_usage': {'mem': 24}},
        'admin/interface?form=status2': {'normal': [WAN1, WAN2, LAN], 'vpn': {}},
        'admin/arplist?form=getlist': [
            {'mac': '00-00-00-00-00-10', 'ipaddr': '192.168.0.10', 'interface': 'LAN1', 'status': '0'},
            {'mac': '00-00-00-00-00-11', 'ipaddr': '192.168.0.11', 'interface': 'LAN1', 'status': '0'},
            {'mac': '00-00-00-00-00-11', 'ipaddr': '192.168.0.12', 'interface': 'LAN1', 'status': '0'},
            {'mac': '00-00-00-00-00-00', 'ipaddr': '192.168.0.13', 'interface': 'LAN1', 'status': '0'},
            {'mac': '00-00-00-00-00-20', 'ipaddr': '203.0.113.1', 'interface': 'WAN1', 'status': '0'},
        ],
        'admin/dhcps?form=client': [
            {'name': 'phone', 'macaddr': '00-00-00-00-00-10', 'ipaddr': '192.168.0.10', 'leasetime': '86400',
             'interface': 'LAN1'},
        ],
        'admin/dhcps?form=reservation': [
            {'id': '1', 'mac': '00-00-00-00-00-10', 'ip': '192.168.0.10', 'note': 'phone', 'enable': 'on',
             'interface': 'LAN1'},
            {'id': '2', 'mac': '00-00-00-00-00-11', 'ip': '192.168.0.11', 'note': '', 'enable': 'off',
             'interface': 'LAN1'},
        ],
        'admin/switch?form=state': [
            {'port': '1', 'state': 'disconnected', 'speed': '---', 'duplex': '---', 'flowcontrol': 'off'},
            {'port': '2', 'state': 'connected', 'speed': '1000M', 'duplex': 'Full', 'flowcontrol': 'off'},
        ],
    }


class FakeGateway(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, payload, status=200, cookie=None):
        body = payload.encode() if isinstance(payload, str) else dumps(payload).encode()
        self.send_response(status)
        if cookie:
            self.send_header('Set-Cookie', cookie)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.reply('<h1>Not Found</h1>', 404)

    def do_POST(self):
        gateway = self.server
        body = parse_qs(self.rfile.read(int(self.headers.get('Content-Length', 0))).decode(errors='replace'))
        prefix, _, rest = self.path.partition(';stok=')
        stok, _, form = rest.partition('/')
        if prefix != '/cgi-bin/luci/':
            return self.reply('<h1>Not Found</h1>', 404)
        if form == 'locale?form=lang' and body.get('operation') == ['read']:
            return self.reply({'id': 1, 'result': {'uptime': UPTIME, 'model': 'ER605'}, 'error_code': '0'})
        if 'data' not in body:
            return self.reply('Failed to execute call dispatcher target', 500)

        call = loads(body['data'][0])
        gateway.calls.append((form, call['method']))
        if form == 'login?form=login':
            return self.login(call)
        if stok != STOK or 'sysauth={}'.format(COOKIE) not in self.headers.get('Cookie', ''):
            return self.reply({'id': 1, 'error_code': '704'})
        if form in gateway.errors:
            return self.reply({'id': 1, 'error_code': gateway.errors[form]})
        if (form, call['method']) in (('admin/system?form=logout', 'set'), ('admin/firmware?form=config', 'reboot')):
            return self.reply({'id': 1, 'error_code': '0'})
        if call['method'] == 'get' and form in gateway.forms:
            return self.reply({'id': 1, 'result': gateway.forms[form], 'others': {}, 'error_code': '0'})
        self.reply('attempt to index a nil value', 500)

    def login(self, call):
        gateway = self.server
        if call['method'] == 'get':
            return self.reply({'id': 1, 'result': {'password': [format(KEY.n, 'x'), format(KEY.e, 'x')]},
                               'error_code': '0'})
        gateway.logins += 1
        block = pow(int(call['params']['password'], 16), KEY.d, KEY.n).to_bytes(KEY.size_in_bytes(), 'big')
        secret = block.rstrip(b'\0').decode()
        code = gateway.login_error
        if code == '0' and (call['params']['username'], secret) != ('admin', '{}_{}'.format(PASSWORD, UPTIME)):
            code = '700'
        if code != '0':
            return self.reply({'id': 1, 'error_code': code})
        self.reply({'id': 1, 'result': {'stok': STOK}, 'error_code': '0'},
                   cookie='sysauth={}; path=/cgi-bin/luci/;stok={}'.format(COOKIE, STOK))


class TestTPLinkERClient(TestCase):
    def setUp(self) -> None:
        self.gateway = HTTPServer(('127.0.0.1', 0), FakeGateway)
        self.gateway.calls = []
        self.gateway.logins = 0
        self.gateway.login_error = '0'
        self.gateway.errors = {}
        self.gateway.forms = forms()
        Thread(target=self.gateway.serve_forever, args=(0.01,), daemon=True).start()
        self.host = 'http://127.0.0.1:{}'.format(self.gateway.server_port)
        self.client = TPLinkERClient(self.host, PASSWORD, timeout=5)

    def tearDown(self) -> None:
        self.client._session.close()
        self.gateway.shutdown()
        self.gateway.server_close()

    def test_supports_does_not_log_in(self) -> None:
        self.assertTrue(self.client.supports())
        self.assertEqual(self.gateway.logins, 0)

    def test_supports_rejects_other_answers(self) -> None:
        archer = {'success': True, 'data': {'password': [format(KEY.n, 'x'), format(KEY.e, 'x')]}}
        for answer in (archer, {'error_code': '1014'}, {'error_code': '0', 'result': {}},
                       {'error_code': '0', 'result': {'password': ['', '']}}):
            with self.subTest(answer=answer):
                self.client._post = lambda path, body: answer
                self.assertFalse(self.client.supports())

    def test_supports_is_false_when_unreachable(self) -> None:
        self.assertFalse(TPLinkERClient('http://127.0.0.1:1', PASSWORD, timeout=1).supports())

    def test_provider_selects_client_without_a_login(self) -> None:
        router = TplinkRouterProvider.get_client(self.host, PASSWORD, timeout=5)
        self.assertIs(type(router), TPLinkERClient)
        # Failed logins lock the gateway, so detection must not spend any.
        self.assertEqual(self.gateway.logins, 0)

    def test_authorize_and_logout(self) -> None:
        self.client.authorize()
        self.assertEqual(self.client.get_firmware().model, 'ER605')
        self.client.logout()
        self.assertEqual(self.gateway.calls[-1], ('admin/system?form=logout', 'set'))
        with self.assertRaises(ClientException):
            self.client.get_firmware()
        calls = len(self.gateway.calls)
        self.client.logout()
        self.assertEqual(len(self.gateway.calls), calls)

    def test_authorize_again(self) -> None:
        self.client.authorize()
        self.client.authorize()
        self.assertEqual(self.client.get_firmware().model, 'ER605')

    def test_wrong_password(self) -> None:
        with self.assertRaises(AuthorizeError):
            TPLinkERClient(self.host, 'wrong', timeout=5).authorize()
        self.assertEqual(self.gateway.logins, 1)

    def test_refused_login(self) -> None:
        for code, error, text in (('709', AuthorizeError, 'locked'), ('710', ClientException, 'Another user'),
                                  ('404', ClientException, '404')):
            with self.subTest(code=code):
                self.gateway.login_error = code
                with self.assertRaisesRegex(ClientException, text) as caught:
                    self.client.authorize()
                self.assertIs(type(caught.exception), error)

    def test_lost_session(self) -> None:
        self.client.authorize()
        self.client._stok = 'f' * 32
        with self.assertRaises(SessionExpired):
            self.client.get_status()
        # There is nothing left to log out of.
        self.client.logout()
        self.assertEqual(self.client._stok, '')

    def test_failed_logout_can_be_retried(self) -> None:
        self.client.authorize()
        self.gateway.errors['admin/system?form=logout'] = '404'
        with self.assertRaises(ClientError):
            self.client.logout()
        self.gateway.errors.clear()
        self.client.logout()
        self.assertEqual(self.gateway.calls.count(('admin/system?form=logout', 'set')), 2)

    def test_errors_do_not_contain_the_session_token(self) -> None:
        self.client.authorize()
        self.gateway.forms.clear()
        with self.assertRaises(ClientError) as caught:
            self.client.get_firmware()
        self.assertIn('admin/firmware?form=upgrade', str(caught.exception))
        self.assertNotIn(STOK, str(caught.exception))

    def test_get_firmware(self) -> None:
        self.client.authorize()
        firmware = self.client.get_firmware()
        self.assertEqual(firmware.hardware_version, 'ER605 v2.0')
        self.assertEqual(firmware.model, 'ER605')
        self.assertEqual(firmware.firmware_version, '2.2.6 Build 20240718 Rel.82712')

    def test_get_status(self) -> None:
        self.client.authorize()
        status = self.client.get_status()
        self.assertEqual(status.lan_macaddr, '00-00-00-00-00-01')
        self.assertEqual(status.lan_ipv4_addr, '192.168.0.1')
        self.assertEqual(status.wan_macaddr, '00-00-00-00-00-02')
        self.assertEqual(status.wan_ipv4_addr, '203.0.113.7')
        self.assertEqual(status.wan_ipv4_gateway, '203.0.113.1')
        self.assertEqual(status.conn_type, 'pppoe')
        self.assertEqual(status.internet_status, 'connected')
        self.assertEqual(status.cpu_usage, 0.03)
        self.assertEqual(status.mem_usage, 0.24)
        self.assertIsNone(status.wifi_2g_enable)
        self.assertIsNone(status.wan_ipv4_uptime)
        self.assertEqual(status.wired_total, 2)
        self.assertEqual(status.clients_total, 2)
        self.assertEqual([(device.type, device.macaddr, device.ipaddr, device.hostname) for device in status.devices],
                         [(Connection.WIRED, '00-00-00-00-00-10', '192.168.0.10', 'phone'),
                          (Connection.WIRED, '00-00-00-00-00-11', '192.168.0.11', '')])

    def test_get_status_uses_the_wan_that_is_up(self) -> None:
        self.gateway.forms['admin/interface?form=status2']['normal'] = [{**WAN1, 't_isup': False}, WAN2, LAN]
        self.client.authorize()
        status = self.client.get_status()
        self.assertEqual(status.wan_ipv4_addr, '198.51.100.7')
        self.assertEqual(status.conn_type, 'dhcp')
        self.assertEqual(status.internet_status, 'connected')

    def test_get_status_with_every_wan_down(self) -> None:
        self.gateway.forms['admin/interface?form=status2']['normal'] = [
            {**WAN1, 't_isup': False}, {**WAN2, 't_isup': False}, LAN]
        self.client.authorize()
        status = self.client.get_status()
        self.assertEqual(status.wan_macaddr, '00-00-00-00-00-02')
        self.assertEqual(status.internet_status, 'disconnected')

    def test_get_status_without_a_wan(self) -> None:
        self.gateway.forms['admin/interface?form=status2']['normal'] = [LAN]
        self.client.authorize()
        status = self.client.get_status()
        self.assertEqual(status.lan_macaddr, '00-00-00-00-00-01')
        self.assertIsNone(status.wan_macaddr)
        self.assertIsNone(status.wan_ipv4_addr)
        self.assertIsNone(status.internet_status)

    def test_get_status_without_a_lan(self) -> None:
        self.gateway.forms['admin/interface?form=status2'] = {'normal': {}, 'vpn': {}}
        self.client.authorize()
        with self.assertRaises(ClientError):
            self.client.get_status()

    def test_get_status_without_dhcp_server(self) -> None:
        self.gateway.errors['admin/dhcps?form=client'] = '1014'
        self.client.authorize()
        self.assertEqual([device.hostname for device in self.client.get_status().devices], ['', ''])

    def test_get_status_does_not_hide_a_lost_session(self) -> None:
        self.gateway.errors['admin/dhcps?form=client'] = '704'
        self.client.authorize()
        with self.assertRaises(SessionExpired):
            self.client.get_status()

    def test_get_status_does_not_hide_a_failed_client_list(self) -> None:
        self.gateway.errors['admin/arplist?form=getlist'] = '404'
        self.client.authorize()
        with self.assertRaises(ClientError):
            self.client.get_status()

    def test_get_status_without_usage(self) -> None:
        self.gateway.forms['admin/sys_status?form=all_usage'] = {'cpu_usage': {}}
        self.client.authorize()
        status = self.client.get_status()
        self.assertIsNone(status.cpu_usage)
        self.assertIsNone(status.mem_usage)

    def test_usage_outside_the_scale_is_unknown(self) -> None:
        for value in (120, -1, 'nan', None, 'busy'):
            with self.subTest(value=value):
                self.assertIsNone(self.client._usage({'core1': 10, 'core2': value}))
        self.assertEqual(self.client._usage({'core1': 0, 'core2': '100'}), 0.5)

    def test_get_status_with_an_unknown_wan_state(self) -> None:
        self.gateway.forms['admin/interface?form=status2']['normal'] = [{'t_name': 'WAN1'}, LAN]
        self.client.authorize()
        self.assertIsNone(self.client.get_status().internet_status)

    def test_malformed_rows_are_not_dropped(self) -> None:
        self.client.authorize()
        for rows in ([None], [{'mac': '00-00-00-00-00-10', 'interface': 'LAN1'}, 'row'], 'rows'):
            with self.subTest(rows=rows):
                self.gateway.forms['admin/arplist?form=getlist'] = rows
                with self.assertRaises(ClientError):
                    self.client.get_status()

    def test_get_ipv4_status(self) -> None:
        self.client.authorize()
        status = self.client.get_ipv4_status()
        self.assertEqual(status.lan_macaddr, '00-00-00-00-00-01')
        self.assertEqual(status.lan_ipv4_ipaddr, '192.168.0.1')
        self.assertEqual(status.lan_ipv4_netmask, '255.255.255.0')
        self.assertEqual(status.wan_macaddr, '00-00-00-00-00-02')
        self.assertEqual(status.wan_ipv4_ipaddr, '203.0.113.7')
        self.assertEqual(status.wan_ipv4_gateway, '203.0.113.1')
        self.assertEqual(status.wan_ipv4_conntype, 'pppoe')
        self.assertEqual(status.wan_ipv4_netmask, '255.255.255.255')
        self.assertEqual(status.wan_ipv4_pridns, '192.0.2.53')
        self.assertEqual(status.wan_ipv4_snddns, '192.0.2.54')
        self.assertIsNone(status.lan_ipv4_dhcp_enable)

    def test_get_ipv4_dhcp_leases(self) -> None:
        self.client.authorize()
        leases = self.client.get_ipv4_dhcp_leases()
        self.assertEqual([(lease.macaddr, lease.ipaddr, lease.hostname, lease.lease_time) for lease in leases],
                         [('00-00-00-00-00-10', '192.168.0.10', 'phone', '86400')])

    def test_get_ipv4_reservations(self) -> None:
        self.client.authorize()
        self.assertEqual([(item.macaddr, item.ipaddr, item.hostname, item.enabled)
                          for item in self.client.get_ipv4_reservations()],
                         [('00-00-00-00-00-10', '192.168.0.10', 'phone', True),
                          ('00-00-00-00-00-11', '192.168.0.11', '', False)])

    def test_empty_tables(self) -> None:
        # The gateway sends {} instead of []
        for form in ('admin/dhcps?form=client', 'admin/dhcps?form=reservation', 'admin/arplist?form=getlist'):
            self.gateway.forms[form] = {}
        self.client.authorize()
        self.assertEqual(self.client.get_ipv4_dhcp_leases(), [])
        self.assertEqual(self.client.get_ipv4_reservations(), [])
        self.assertEqual(self.client.get_status().clients_total, 0)

    def test_get_port_status(self) -> None:
        self.client.authorize()
        self.assertEqual([(port.port, port.link_up, port.negotiated_speed, port.negotiated_duplex)
                          for port in self.client.get_port_status()],
                         [(1, False, None, None), (2, True, 1000, 'full')])

    def test_get_port_status_with_an_unknown_state(self) -> None:
        self.gateway.forms['admin/switch?form=state'] = [{'port': '1'}, {'port': '2', 'state': 'testing'}]
        self.client.authorize()
        self.assertEqual([port.link_up for port in self.client.get_port_status()], [None, None])

    def test_get_port_status_without_a_port_number(self) -> None:
        self.client.authorize()
        for row in ({'state': 'connected'}, {'port': 'unknown'}, {'port': None}):
            with self.subTest(row=row):
                self.gateway.forms['admin/switch?form=state'] = [row]
                with self.assertRaises(ClientError):
                    self.client.get_port_status()

    def test_reboot(self) -> None:
        self.client.authorize()
        self.client.reboot()
        self.assertEqual(self.gateway.calls[-1], ('admin/firmware?form=config', 'reboot'))

    def test_set_wifi_is_not_supported(self) -> None:
        with self.assertRaises(NotImplementedError):
            self.client.set_wifi(Connection.HOST_2G, True)


if __name__ == '__main__':
    main()
