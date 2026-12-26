from base64 import b64decode, b64encode
from binascii import a2b_hex
from hashlib import md5
from json import dumps, loads
from unittest import TestCase, main
from unittest.mock import Mock
from urllib.parse import parse_qs, unquote, urlparse

from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.PublicKey import RSA
from macaddress import EUI48

from tplinkrouterc6u import TplinkHaloH50GRouter, ClientException, Connection
from tplinkrouterc6u.client.c80 import TplinkC80Router

PASSWORD = 'secret-pw'
KEY = 'b.,(mWsSX>EVbwz{<g0ei}1ht|J4R[WF'
DICTIONARY = 'S>yCec$[jH>T|WGZCWzDrFYZ7XVkJeB3{3W4VGXJmm~GG65^Wjj,,Ja{m2iu+}6P{3D3[9s5AX,m4*APlLrP'
LOGIN_SCRIPT = ('s.su.encrypt(e[3],s.encrypt.MD5(o),e[4]);'
                's.ajax({url:s.su.url("?code=7&asyn=0"),data:n.rsaEncrypt(o)})')

DEVICE_LIST = {'device_list': [
    {'nickname': 'office', 'role': 'master', 'mac': '30-16-9D-ED-B8-1C', 'device_model': 'H50G',
     'hardware_ver': '1.0', 'software_ver': '1.1.18 Build 20250521 Rel. 15325', 'device_ip': '192.168.20.212',
     'group_status': 'connected', 'inet_status': 'online', 'port_count': 3},
    {'nickname': 'basement', 'role': 'slave', 'mac': '30-16-9D-ED-B8-5C', 'device_model': 'H50G',
     'hardware_ver': '1.0', 'software_ver': '1.1.18 Build 20250521 Rel. 15325', 'device_ip': '192.168.20.86',
     'group_status': 'connected', 'inet_status': 'online', 'previous': '30-16-9D-ED-B8-1C', 'port_count': 3},
]}
CLIENT_LIST = {'client_list': [
    {'mac': '5C-17-CF-A2-69-18', 'ip': '192.168.20.110', 'name': 'cGhvbmU=', 'online': True,
     'wire_type': 'wireless', 'connection_type': 'band5', 'interface': 'main', 'down_speed': 10, 'up_speed': 2},
    {'mac': '10-7B-44-92-D7-7C', 'ip': '192.168.20.1', 'name': 'cGM=', 'online': True,
     'wire_type': 'wired', 'connection_type': 'wired', 'interface': 'main'},
    {'mac': '58-32-77-9B-38-57', 'ip': '192.168.20.4', 'name': '', 'online': False,
     'wire_type': 'wireless', 'connection_type': 'band2_4', 'interface': 'main'},
]}
CLIENTS_BY_NODE = {
    '30-16-9D-ED-B8-1C': {'client_list': [CLIENT_LIST['client_list'][0]]},
    '30-16-9D-ED-B8-5C': {'client_list': [CLIENT_LIST['client_list'][1]]},
}
WLAN = {'band2_4': {'host': {'enable': True}, 'guest': {'enable': False}},
        'band5_1': {'host': {'enable': True}, 'guest': {'enable': True}}}
WAN = {'wan': {'dial_type': 'dynamic_ip', 'ip_info': {'ip': '192.168.20.212', 'mask': '255.255.255.0',
                                                      'gateway': '192.168.20.254', 'dns1': '192.168.20.253'}},
       'lan': {'ip_info': {'ip': '192.168.20.212', 'mask': '255.255.255.0'}}}


class FakeHalo:
    """Implements the router side of the protocol, with real RSA/AES, as a requests.Session stand-in."""

    def __init__(self, password: str = PASSWORD) -> None:
        self.password = password
        self.rsa = RSA.generate(1024)
        self.seq = 1234
        self.aes_key = None
        self.aes_iv = None
        self.logged_in = False
        self.forms = {
            '/admin/device?form=device_list': DEVICE_LIST,
            '/admin/client?form=client_list': CLIENT_LIST,
            '/admin/wireless?form=wlan': WLAN,
            '/admin/network?form=wan_ipv4': WAN,
            '/admin/device?form=system': {},
            '/admin/network?form=performance': {'cpu_usage': 0.31, 'mem_usage': 0.58},
        }
        self.received = []
        self.verify = True

    def _response(self, status: int, text: str) -> Mock:
        response = Mock()
        response.status_code = status
        response.text = text
        return response

    def _rsa_decrypt(self, hex_data: str) -> str:
        return PKCS1_v1_5.new(self.rsa).decrypt(a2b_hex(hex_data), None).decode()

    def get(self, url: str, timeout=None) -> Mock:
        return self._response(200, LOGIN_SCRIPT)

    def post(self, url: str, data=None, timeout=None, headers=None) -> Mock:
        parsed = urlparse(url)
        query = parse_qs(parsed.query)
        token = query.get('id', [None])[0]
        expected = TplinkC80Router._encrypt_password(KEY, md5(self.password.encode()).hexdigest(), DICTIONARY)

        if parsed.path == '/' and 'code' in query:
            code = query['code'][0]
            if code == '2':
                return self._response(401, '00007\r\n00004\r\n00000\r\n{}\r\n{}\r\n00000'.format(KEY, DICTIONARY))
            if code == '16' and data == 'enable':
                return self._response(200, '00000')
            if code == '16' and data == 'get':
                return self._response(200, '00000\r\n{:x}\r\n{:X}\r\n{}'.format(
                    self.rsa.e, self.rsa.n, self.seq))
            if code == '7':
                if token != expected or self._rsa_decrypt(data) != self.password:
                    return self._response(401, '00007\r\n00005\r\n00001')
                self.logged_in = True
                return self._response(200, '00000')
            if code == '16' and data.startswith('set ') and self.logged_in:
                aes = dict(part.split('=') for part in self._rsa_decrypt(data[4:]).split('&'))
                self.aes_key, self.aes_iv = aes['k'].encode(), aes['i'].encode()
                return self._response(200, '00000')
            return self._response(403, '')

        if not self.logged_in or token != expected:
            return self._response(403, '')
        body = dict(part.split('=', 1) for part in data.split('&'))
        sign = ''.join(self._rsa_decrypt(body['sign'][pos:pos + 256]) for pos in range(0, len(body['sign']), 256))
        assert sign.endswith('&s={}'.format(self.seq + len(body['data']))), sign
        cipher = AES.new(self.aes_key, AES.MODE_CBC, self.aes_iv)
        raw = cipher.decrypt(b64decode(body['data']))
        request = loads(raw[:-raw[-1]].decode())
        form = unquote(parsed.path) + '?' + parsed.query.split('&id=')[0]
        self.received.append((form, request))

        if form == '/admin/system?form=logout':
            self.logged_in = False
            return self._response(200, '{}')
        if form == '/admin/client?form=client_list':
            device_mac = (request.get('params') or {}).get('device_mac', 'default')
            if device_mac == 'default':
                result = CLIENT_LIST
            else:
                result = CLIENTS_BY_NODE.get(str(device_mac).replace(':', '-').upper(), {'client_list': []})
        else:
            result = self.forms.get(form)
        reply = dumps({'error_code': 0, 'result': result} if result is not None else {'error_code': -1})
        pad = 16 - len(reply) % 16
        cipher = AES.new(self.aes_key, AES.MODE_CBC, self.aes_iv)
        return self._response(200, b64encode(cipher.encrypt((reply + chr(pad) * pad).encode())).decode())


class TestTplinkHaloH50GRouter(TestCase):
    def _client(self, fake: FakeHalo, password: str = PASSWORD) -> TplinkHaloH50GRouter:
        client = TplinkHaloH50GRouter('http://192.168.20.212', password)
        client._session = fake
        return client

    def test_supports(self) -> None:
        self.assertTrue(self._client(FakeHalo()).supports())

    def test_supports_rejects_other_challenge(self) -> None:
        fake = FakeHalo()
        fake.post = Mock(return_value=Mock(status_code=200, text='00000\r\n'))
        self.assertFalse(self._client(fake).supports())

    def test_supports_rejects_plain_c80_login(self) -> None:
        fake = FakeHalo()
        fake.get = Mock(return_value=Mock(status_code=200, text='securityEncode(pwd) ?code=7'))
        self.assertFalse(self._client(fake).supports())

    def test_authorize_wrong_password(self) -> None:
        with self.assertRaises(ClientException):
            self._client(FakeHalo(), 'wrong').authorize()

    def test_firmware_and_mesh_nodes(self) -> None:
        client = self._client(FakeHalo())
        client.authorize()
        firmware = client.get_firmware()
        self.assertEqual(firmware.model, 'H50G')
        self.assertEqual(firmware.firmware_version, '1.1.18 Build 20250521 Rel. 15325')
        nodes = client.get_mesh_nodes()
        self.assertEqual([n.name for n in nodes], ['office', 'basement'])
        self.assertEqual(nodes[1].parent_macaddr, '30-16-9D-ED-B8-1C')
        self.assertEqual(nodes[1].ipaddr, '192.168.20.86')

    def test_status(self) -> None:
        client = self._client(FakeHalo())
        client.authorize()
        status = client.get_status()
        self.assertEqual(status.clients_total, 2)
        self.assertEqual(status.wired_total, 1)
        self.assertEqual(status.wifi_clients_total, 1)
        self.assertTrue(status.wifi_2g_enable)
        self.assertFalse(status.guest_2g_enable)
        self.assertTrue(status.guest_5g_enable)
        self.assertEqual(status.cpu_usage, 0.31)
        self.assertEqual(status.mem_usage, 0.58)
        self.assertEqual(status.devices[0].type, Connection.HOST_5G)
        self.assertEqual(status.devices[0].macaddress, EUI48('5C-17-CF-A2-69-18'))
        self.assertEqual(status.devices[0].hostname, 'phone')
        self.assertIsNone(status.devices[0].ap_name)
        self.assertEqual(client.get_ipv4_status().wan_ipv4_gateway, '192.168.20.254')

    def test_get_mesh_clients(self) -> None:
        fake = FakeHalo()
        client = self._client(fake)
        client.authorize()
        fake.received.clear()
        aps = client.get_mesh_clients()
        self.assertEqual([ap.name for ap in aps], ['office', 'basement'])
        self.assertEqual([mesh_client.macaddr for mesh_client in aps[0].clients], ['5C-17-CF-A2-69-18'])
        self.assertEqual([mesh_client.macaddr for mesh_client in aps[1].clients], ['10-7B-44-92-D7-7C'])
        requested = [body['params']['device_mac'] for form, body in fake.received
                     if form == '/admin/client?form=client_list']
        self.assertEqual(requested, ['30-16-9D-ED-B8-1C', '30-16-9D-ED-B8-5C'])

    def test_reauthorizes_when_session_is_evicted(self) -> None:
        fake = FakeHalo()
        client = self._client(fake)
        client.authorize()
        fake.logged_in = False  # e.g. the app logged in and took the single admin session
        self.assertEqual(client.get_firmware().model, 'H50G')

    def test_reboot_sends_mac_list(self) -> None:
        """reboot() reuses the Deco mac_list payload (not verified on H50G hardware)."""
        fake = FakeHalo()
        client = self._client(fake)
        client.authorize()
        fake.received.clear()
        client.reboot()
        reboot_calls = [(form, body) for form, body in fake.received
                        if form == '/admin/device?form=system']
        self.assertEqual(len(reboot_calls), 1)
        self.assertEqual(reboot_calls[0][1]['operation'], 'reboot')
        self.assertEqual(
            reboot_calls[0][1]['params']['mac_list'],
            [{'mac': '30-16-9D-ED-B8-1C'}, {'mac': '30-16-9D-ED-B8-5C'}],
        )

    def test_set_wifi_not_supported_and_logout(self) -> None:
        fake = FakeHalo()
        client = self._client(fake)
        client.authorize()
        with self.assertRaises(NotImplementedError):
            client.set_wifi(Connection.GUEST_2G, True)
        client.logout()
        self.assertFalse(fake.logged_in)


if __name__ == '__main__':
    main()
