from unittest import main, TestCase
from json import dumps
from macaddress import EUI48
from ipaddress import IPv4Address, IPv6Address
from datetime import datetime
from tplinkrouterc6u import (
    TPLinkMRClient,
    Connection,
    Firmware,
    Status,
    Device,
    IPv4Reservation,
    IPv4DHCPLease,
    IPv4Status,
    IPv6Status,
    ClientError,
    ClientException,
    SMS,
    LTEStatus,
    ServingCell,
    VPNStatus,
    VPN,
    DSLStatus,
)


class TestTPLinkMRClient(TestCase):
    _FAKE_NN = 'AB' * 64
    _FAKE_EE = '010001'

    def _client_with_rsa_response(self, response: str) -> TPLinkMRClient:
        client = TPLinkMRClient('', '')
        client._request = lambda url, *args, **kwargs: (200, response)
        return client

    def test_req_rsa_key_js_vars(self) -> None:
        response = ('var ee="{}";\nvar nn="{}";\nvar seq="382829019";\n$.ret=0;'
                    .format(self._FAKE_EE, self._FAKE_NN))
        client = self._client_with_rsa_response(response)

        self.assertEqual(client._req_rsa_key(), (self._FAKE_NN, self._FAKE_EE, 382829019))

    def test_req_rsa_key_json(self) -> None:
        # Archer MR600 v5 fw 1.7.0 returns the RSA key as JSON
        response = ('{{"ee":"{}","nn":"{}","userSetting":1,"seq":"382829019","ret":0}}'
                    .format(self._FAKE_EE, self._FAKE_NN))
        client = self._client_with_rsa_response(response)

        self.assertEqual(client._req_rsa_key(), (self._FAKE_NN, self._FAKE_EE, 382829019))

    def test_req_rsa_key_json_embedded_in_wrapper(self) -> None:
        response = ('[cgi]0\n{{"ee":"{}","nn":"{}","seq":"382829019","ret":0}}[error]0\n'
                    .format(self._FAKE_EE, self._FAKE_NN))
        client = self._client_with_rsa_response(response)

        self.assertEqual(client._req_rsa_key(), (self._FAKE_NN, self._FAKE_EE, 382829019))

    def test_req_rsa_key_json_error_ret(self) -> None:
        response = '{{"ee":"{}","nn":"{}","seq":"1","ret":1}}'.format(self._FAKE_EE, self._FAKE_NN)
        client = self._client_with_rsa_response(response)

        with self.assertRaises(ClientException):
            client._req_rsa_key()

    def test_parse_ret_val_js_and_json(self) -> None:
        client = TPLinkMRClient('', '')

        self.assertEqual(client._parse_ret_val('$.ret=0;'), 0)
        self.assertEqual(client._parse_ret_val('{"ret":0}'), 0)
        self.assertEqual(client._parse_ret_val('{"ret":"0"}'), 0)
        self.assertEqual(client._parse_ret_val('{"ret":71233}'), 71233)
        # /cgi/logout answer of Archer MR600 v5 fw 1.7.0
        self.assertEqual(client._parse_ret_val('[cgi]0\n{"ret":0}[error]0\n'), 0)
        self.assertEqual(client._parse_ret_val('$.ret=-1;'), -1)
        self.assertEqual(client._parse_ret_val('{"ret":-1}'), -1)
        for response in ('garbage', '$.ret=;', '$.ret=abc;'):
            with self.subTest(response=response), self.assertRaises(AssertionError):
                client._parse_ret_val(response)

    def test_logout_negative_ret_keeps_the_token(self) -> None:
        client = TPLinkMRClient('', '')
        client._token = 'token'
        for response in ('$.ret=-1;', '{"ret":-1}'):
            client.req_act = lambda acts, response=response: (response, None)  # type: ignore[method-assign]
            with self.subTest(response=response), self.assertRaises(ClientException) as error:
                client.logout()
            self.assertIn('Logout failed. Error code: -1', str(error.exception))
            self.assertEqual(client._token, 'token')

        client.req_act = lambda acts: ('$.ret=0;', None)  # type: ignore[method-assign]
        client.logout()
        self.assertIsNone(client._token)

    def test_req_login_negative_ret(self) -> None:
        # Archer MR200 v5 answers /cgi/login with -1 while /cgi/getParm reports userSetting=0
        client = TPLinkMRClient('', 'password')
        client._nn = self._FAKE_NN
        client._ee = self._FAKE_EE
        client._seq = 1
        client._prepare_data = lambda data, is_login: ('s' * 256, 'cipher')  # type: ignore[method-assign]

        for response in ('$.ret=-1;', '{"ret":-1}'):
            client._request = lambda url, *args, **kwargs: (200, response)  # type: ignore[method-assign]
            with self.subTest(response=response), self.assertRaises(ClientException) as error:
                client._req_login()
            self.assertIn('Login failed. Unknown error code: -1', str(error.exception))

    def test_req_login_wrong_password_js_and_json(self) -> None:
        client = TPLinkMRClient('', 'bad')
        client._nn = self._FAKE_NN
        client._ee = self._FAKE_EE
        client._seq = 1
        client._prepare_data = lambda data, is_login: ('s' * 256, 'cipher')  # type: ignore[method-assign]

        client._request = (  # type: ignore[method-assign]
            lambda url, *args, **kwargs: (
                200,
                '$.ret=71233;\nvar currAuthTimes=2;\nvar currForbidTime=0;',
            )
        )
        with self.assertRaises(ClientException) as js_err:
            client._req_login()
        self.assertIn('wrong password', str(js_err.exception))
        self.assertIn('Auth times: 2/5', str(js_err.exception))

        client._request = (  # type: ignore[method-assign]
            lambda url, *args, **kwargs: (200, '{"ret":71233}')
        )
        with self.assertRaises(ClientException) as json_err:
            client._req_login()
        self.assertIn('wrong password', str(json_err.exception))
        self.assertNotIn('Auth times', str(json_err.exception))

    def test_merge_response(self) -> None:
        response = '''[1,1,0,0,0,0]0
X_TP_MACAddress=mac1
IPInterfaceIPAddress=192.168.4.1
[1,1,1,0,0,0]1
enable=1
MACAddress=mac2
externalIPAddress=192.168.30.55
defaultGateway=192.168.30.1
name=ipoe_1_d
subnetMask=255.255.255.0
DNSServers=192.168.3.1,0.0.0.0
[2,1,1,0,0,0]1
enable=0
MACAddress=
externalIPAddress=0.0.0.0
defaultGateway=0.0.0.0
name=LTE
subnetMask=0.0.0.0
DNSServers=0.0.0.0,0.0.0.0
[1,1,0,0,0,0]2
enable=1
X_TP_Band=2.4GHz
[1,2,0,0,0,0]2
enable=1
X_TP_Band=5GHz
[1,1,0,0,0,0]3
enable=0
name=wlan1
[1,2,0,0,0,0]3
enable=1
name=wlan6
[1,2,0,0,0,0]5
test=10
[error]0'''
        client = TPLinkMRClient('', '')
        result = client._merge_response(response)
        self.assertEqual(len(result), 5)
        self.assertEqual(len(result['1']), 2)
        self.assertEqual(len(result['2']), 2)
        self.assertEqual(len(result['3']), 2)
        self.assertEqual(result['0']['X_TP_MACAddress'], 'mac1')
        self.assertEqual(result['1'][0]['name'], 'ipoe_1_d')
        self.assertEqual(result['1'][1]['name'], 'LTE')
        self.assertEqual(result['2'][0]['X_TP_Band'], '2.4GHz')
        self.assertEqual(result['2'][1]['X_TP_Band'], '5GHz')
        self.assertEqual(result['3'][0]['name'], 'wlan1')
        self.assertEqual(result['3'][1]['name'], 'wlan6')
        self.assertEqual(len(result['5']), 1)
        self.assertEqual(result['5']['test'], '10')

    def test_merge_response_value_with_equals(self) -> None:
        """ACT values may contain '=' (e.g. SMS URLs); split only on the first '=' (#231)."""
        response = '''[1,0,0,0,0,0]0
index=1
from=123
content=Visit https://example.com/page?id=1
receivedTime=2024-01-01 12:00:00
unread=1
[error]0
'''
        client = TPLinkMRClient('', '')
        result = client._merge_response(response)
        self.assertEqual(result['0']['content'], 'Visit https://example.com/page?id=1')
        self.assertEqual(result['0']['from'], '123')

    def test_merge_response_no_response(self) -> None:
        response = '''
name=wlan6
[error]0

'''
        client = TPLinkMRClient('', '')
        result = client._merge_response(response)

        self.assertEqual(result, [])

    def test_firmware(self) -> None:
        response = '''
[0,0,0,0,0,0]0
hardwareVersion=Archer MR200 v5.3
modelName=Archer MR200
softwareVersion=1.1
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        result = client.get_firmware()

        self.assertIsInstance(result, Firmware)
        self.assertEqual(result.hardware_version, 'Archer MR200 v5.3')
        self.assertEqual(result.hardware_version, 'Archer MR200 v5.3')
        self.assertEqual(result.model, 'Archer MR200')
        self.assertEqual(result.firmware_version, '1.1')

    def test_get_status_with_5G(self) -> None:
        response = '''[1,1,0,0,0,0]0
X_TP_MACAddress=a0:28:84:de:dd:5c
IPInterfaceIPAddress=192.168.4.1
[2,1,1,0,0,0]1
enable=0
MACAddress=
externalIPAddress=0.0.0.0
defaultGateway=0.0.0.0
name=LTE
subnetMask=0.0.0.0
DNSServers=0.0.0.0,0.0.0.0
[1,1,1,0,0,0]1
enable=1
MACAddress=bf:75:44:4c:dc:9e
externalIPAddress=192.168.30.55
defaultGateway=192.168.30.1
name=ipoe_1_d
subnetMask=255.255.255.0
DNSServers=192.168.3.1,0.0.0.0
[1,1,0,0,0,0]2
enable=1
X_TP_Band=2.4GHz
[1,2,0,0,0,0]2
enable=0
X_TP_Band=5GHz
[1,1,0,0,0,0]3
enable=0
name=wlan1
[1,2,0,0,0,0]3
enable=1
name=wlan6
[1,0,0,0,0,0]4
IPAddress=192.168.30.10
MACAddress=66:e2:02:bd:b5:1b
hostName=host1
X_TP_ConnType=0
active=1
[2,0,0,0,0,0]4
IPAddress=192.168.30.11
MACAddress=f4:a3:86:2d:41:b5
hostName=host2
X_TP_ConnType=3
active=1
[1,1,1,0,0,0]5
associatedDeviceMACAddress=f4:a3:86:2d:41:b5
X_TP_TotalPacketsSent=176
X_TP_TotalPacketsReceived=467
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        status = client.get_status()

        self.assertIsInstance(status, Status)
        self.assertEqual(status.wan_macaddr, 'BF-75-44-4C-DC-9E')
        self.assertIsInstance(status.wan_macaddress, EUI48)
        self.assertEqual(status.lan_macaddr, 'A0-28-84-DE-DD-5C')
        self.assertIsInstance(status.lan_macaddress, EUI48)
        self.assertEqual(status.wan_ipv4_addr, '192.168.30.55')
        self.assertIsInstance(status.lan_ipv4_address, IPv4Address)
        self.assertEqual(status.lan_ipv4_addr, '192.168.4.1')
        self.assertEqual(status.wan_ipv4_gateway, '192.168.30.1')
        self.assertIsInstance(status.wan_ipv4_address, IPv4Address)
        self.assertEqual(status.wired_total, 1)
        self.assertEqual(status.wifi_clients_total, 1)
        self.assertEqual(status.guest_clients_total, 0)
        self.assertEqual(status.clients_total, 2)
        self.assertEqual(status.guest_2g_enable, False)
        self.assertEqual(status.guest_5g_enable, True)
        self.assertEqual(status.iot_2g_enable, None)
        self.assertEqual(status.iot_5g_enable, None)
        self.assertEqual(status.wifi_2g_enable, True)
        self.assertEqual(status.wifi_5g_enable, False)
        self.assertEqual(status.wan_ipv4_uptime, None)
        self.assertEqual(status.mem_usage, None)
        self.assertEqual(status.cpu_usage, None)
        self.assertEqual(len(status.devices), 2)
        self.assertIsInstance(status.devices[0], Device)
        self.assertEqual(status.devices[0].type, Connection.WIRED)
        self.assertEqual(status.devices[0].macaddr, '66-E2-02-BD-B5-1B')
        self.assertIsInstance(status.devices[0].macaddress, EUI48)
        self.assertEqual(status.devices[0].ipaddr, '192.168.30.10')
        self.assertIsInstance(status.devices[0].ipaddress, IPv4Address)
        self.assertEqual(status.devices[0].hostname, 'host1')
        self.assertEqual(status.devices[0].packets_sent, None)
        self.assertEqual(status.devices[0].packets_received, None)
        self.assertIsInstance(status.devices[1], Device)
        self.assertEqual(status.devices[1].type, Connection.HOST_5G)
        self.assertEqual(status.devices[1].macaddr, 'F4-A3-86-2D-41-B5')
        self.assertIsInstance(status.devices[1].macaddress, EUI48)
        self.assertEqual(status.devices[1].ipaddr, '192.168.30.11')
        self.assertIsInstance(status.devices[1].ipaddress, IPv4Address)
        self.assertEqual(status.devices[1].hostname, 'host2')
        self.assertEqual(status.devices[1].packets_sent, 176)
        self.assertEqual(status.devices[1].packets_received, 467)

    def test_get_status_without_5G(self) -> None:
        response = '''[1,1,0,0,0,0]0
X_TP_MACAddress=a0:28:84:de:dd:5c
IPInterfaceIPAddress=192.168.4.1
[1,1,1,0,0,0]1
enable=0
MACAddress=bf:75:44:4c:dc:9e
externalIPAddress=192.168.30.55
defaultGateway=192.168.30.1
name=ipoe_1_d
subnetMask=255.255.255.0
DNSServers=192.168.3.1,0.0.0.0
[1,1,0,0,0,0]2
enable=1
X_TP_Band=2.4GHz
[1,1,0,0,0,0]3
enable=0
name=wlan1
[1,0,0,0,0,0]4
IPAddress=192.168.30.10
MACAddress=66:e2:02:bd:b5:1b
hostName=host1
X_TP_ConnType=0
active=1
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        status = client.get_status()

        self.assertEqual(status.wan_macaddr, 'BF-75-44-4C-DC-9E')
        self.assertEqual(status.lan_macaddr, 'A0-28-84-DE-DD-5C')
        self.assertEqual(status.wan_ipv4_addr, '192.168.30.55')
        self.assertEqual(status.lan_ipv4_addr, '192.168.4.1')
        self.assertEqual(status.wan_ipv4_gateway, '192.168.30.1')
        self.assertEqual(status.wired_total, 1)
        self.assertEqual(status.wifi_clients_total, 0)
        self.assertEqual(status.guest_clients_total, 0)
        self.assertEqual(status.clients_total, 1)
        self.assertEqual(status.guest_2g_enable, False)
        self.assertEqual(status.guest_5g_enable, None)
        self.assertEqual(status.iot_2g_enable, None)
        self.assertEqual(status.iot_5g_enable, None)
        self.assertEqual(status.wifi_2g_enable, True)
        self.assertEqual(status.wifi_5g_enable, None)
        self.assertEqual(status.wan_ipv4_uptime, None)
        self.assertEqual(status.mem_usage, None)
        self.assertEqual(status.cpu_usage, None)
        self.assertEqual(len(status.devices), 1)
        self.assertIsInstance(status.devices[0], Device)
        self.assertEqual(status.devices[0].type, Connection.WIRED)
        self.assertEqual(status.devices[0].macaddr, '66-E2-02-BD-B5-1B')
        self.assertIsInstance(status.devices[0].macaddress, EUI48)
        self.assertEqual(status.devices[0].ipaddr, '192.168.30.10')
        self.assertIsInstance(status.devices[0].ipaddress, IPv4Address)
        self.assertEqual(status.devices[0].hostname, 'host1')
        self.assertEqual(status.devices[0].packets_sent, None)
        self.assertEqual(status.devices[0].packets_received, None)

    def test_get_status_with_wlan_dev(self) -> None:
        response = '''
[1,1,0,0,0,0]0
X_TP_MACAddress=a0:28:84:de:dd:5c
IPInterfaceIPAddress=192.168.4.1
[1,1,1,0,0,0]1
enable=0
MACAddress=bf:75:44:4c:dc:9e
externalIPAddress=192.168.30.55
defaultGateway=192.168.30.1
name=ipoe_1_d
subnetMask=255.255.255.0
DNSServers=192.168.3.1,0.0.0.0
[1,1,0,0,0,0]2
enable=1
X_TP_Band=2.4GHz
[1,1,0,0,0,0]3
enable=0
name=wlan1
[1,1,1,0,0,0]5
associatedDeviceMACAddress=f4:a3:86:2d:41:b8
X_TP_TotalPacketsSent=176
X_TP_TotalPacketsReceived=467
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        status = client.get_status()

        self.assertEqual(status.wan_macaddr, 'BF-75-44-4C-DC-9E')
        self.assertEqual(status.lan_macaddr, 'A0-28-84-DE-DD-5C')
        self.assertEqual(status.wan_ipv4_addr, '192.168.30.55')
        self.assertEqual(status.lan_ipv4_addr, '192.168.4.1')
        self.assertEqual(status.wan_ipv4_gateway, '192.168.30.1')
        self.assertEqual(status.conn_type, 'ipoe_1_d')
        self.assertEqual(status.wired_total, 0)
        self.assertEqual(status.wifi_clients_total, 1)
        self.assertEqual(status.guest_clients_total, 0)
        self.assertEqual(status.clients_total, 1)
        self.assertEqual(status.guest_2g_enable, False)
        self.assertEqual(status.guest_5g_enable, None)
        self.assertEqual(status.guest_6g_enable, None)
        self.assertEqual(status.iot_2g_enable, None)
        self.assertEqual(status.iot_5g_enable, None)
        self.assertEqual(status.iot_6g_enable, None)
        self.assertEqual(status.wifi_2g_enable, True)
        self.assertEqual(status.wifi_5g_enable, None)
        self.assertEqual(status.wifi_6g_enable, None)
        self.assertEqual(status.wan_ipv4_uptime, None)
        self.assertEqual(status.mem_usage, None)
        self.assertEqual(status.cpu_usage, None)
        self.assertEqual(len(status.devices), 1)
        self.assertEqual(status.devices[0].type, Connection.HOST_2G)
        self.assertEqual(status.devices[0].macaddr, 'F4-A3-86-2D-41-B8')
        self.assertEqual(status.devices[0].ipaddr, '0.0.0.0')
        self.assertEqual(status.devices[0].hostname, '')
        self.assertEqual(status.devices[0].packets_sent, 176)
        self.assertEqual(status.devices[0].packets_received, 467)

    def test_get_status_cpu_and_memory(self) -> None:
        # The MR/VR family reports CPU and memory through DAILY_PROC_STAT and
        # DAILY_MEM_STAT. CPUUsage is a comma separated list with a trailing
        # separator; the first value is the one the web UI displays.
        # Captured from an Archer VR2100v.
        status_response = '''[1,1,0,0,0,0]0
X_TP_MACAddress=6C:5A:B0:56:1E:00
IPInterfaceIPAddress=192.168.1.1
[1,1,0,0,0,0]2
enable=1
X_TP_Band=2.4GHz
[1,1,0,0,0,0]3
enable=1
name=wlan1
[error]0

'''
        usage_response = '''[0,0,0,0,0,0]0
CPUUsage=3,4,2,0,8,
[0,0,0,0,0,0]1
total=236832
free=79996
[error]0

'''
        asked = []

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                if data_str is not None and 'DAILY_PROC_STAT' in data_str:
                    asked.append(data_str)
                    return 200, usage_response
                return 200, status_response

        client = TPLinkMRClientTest('', '')
        status = client.get_status()

        self.assertEqual(status.cpu_usage, 0.03)
        self.assertAlmostEqual(status.mem_usage, (236832 - 79996) / 236832)
        # Guard the exact object names: a typo in either would otherwise still
        # satisfy a substring based stub.
        self.assertIn('[DAILY_PROC_STAT#', asked[0])
        self.assertIn('[DAILY_MEM_STAT#', asked[0])

    def test_get_status_cpu_and_memory_queried_once_when_unsupported(self) -> None:
        # A firmware that does not know the DAILY_* objects must be asked only
        # once: these devices have a fragile web server, so get_status() must
        # not spend a doomed round trip on every poll. Same contract as the
        # _ipv6_support probe.
        status_response = '''[1,1,0,0,0,0]0
X_TP_MACAddress=6C:5A:B0:56:1E:00
IPInterfaceIPAddress=192.168.1.1
[1,1,0,0,0,0]2
enable=1
X_TP_Band=2.4GHz
[1,1,0,0,0,0]3
enable=1
name=wlan1
[error]0

'''
        calls = []

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                if data_str is not None and 'DAILY_' in data_str:
                    calls.append(data_str)
                    return 200, '[error]9804\n\n'
                return 200, status_response

        client = TPLinkMRClientTest('', '')
        status = client.get_status()
        client.get_status()
        client.get_status()

        self.assertEqual(len(calls), 1)
        self.assertFalse(client._usage_support)
        self.assertIsNone(status.cpu_usage)
        self.assertIsNone(status.mem_usage)

        # Same contract when the request fails outright rather than returning
        # an empty result.
        failing = []

        class TPLinkMRClientRaising(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                if data_str is not None and 'DAILY_' in data_str:
                    failing.append(data_str)
                    return 500, ''
                return 200, status_response

        client = TPLinkMRClientRaising('', '')
        client.get_status()
        client.get_status()

        self.assertEqual(len(failing), 1)
        self.assertFalse(client._usage_support)

    def test_get_status_memory_survives_unparsable_cpu(self) -> None:
        # A CPUUsage value this client cannot parse must not discard the memory
        # reading that came back in the same response.
        status_response = '''[1,1,0,0,0,0]0
X_TP_MACAddress=6C:5A:B0:56:1E:00
IPInterfaceIPAddress=192.168.1.1
[1,1,0,0,0,0]2
enable=1
X_TP_Band=2.4GHz
[1,1,0,0,0,0]3
enable=1
name=wlan1
[error]0

'''
        usage_response = '''[0,0,0,0,0,0]0
CPUUsage=n/a,4,2,0,8,
[0,0,0,0,0,0]1
total=236832
free=79996
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                if data_str is not None and 'DAILY_PROC_STAT' in data_str:
                    return 200, usage_response
                return 200, status_response

        status = TPLinkMRClientTest('', '').get_status()

        self.assertIsNone(status.cpu_usage)
        self.assertAlmostEqual(status.mem_usage, (236832 - 79996) / 236832)

    def test_get_status_cpu_and_memory_absent(self) -> None:
        # Firmwares without the DAILY_* objects must leave both fields at None
        # rather than raising out of get_status(), and must clear the latch so
        # later polls do not keep asking.
        status_response = '''[1,1,0,0,0,0]0
X_TP_MACAddress=6C:5A:B0:56:1E:00
IPInterfaceIPAddress=192.168.1.1
[1,1,0,0,0,0]2
enable=1
X_TP_Band=2.4GHz
[1,1,0,0,0,0]3
enable=1
name=wlan1
[error]0

'''
        calls = []

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                if data_str is not None and 'DAILY_' in data_str:
                    calls.append(data_str)
                    return 200, '[error]9804\n\n'
                return 200, status_response

        client = TPLinkMRClientTest('', '')
        status = client.get_status()
        client.get_status()

        self.assertIsNone(status.cpu_usage)
        self.assertIsNone(status.mem_usage)
        self.assertFalse(client._usage_support)
        self.assertEqual(len(calls), 1)

    def test_get_status_cpu_survives_single_slot_unwrap(self) -> None:
        # When only DAILY_PROC_STAT is present, req_act unwraps the single-slot
        # reply to a bare dict; get_status must still read CPUUsage from it.
        status_response = '''[1,1,0,0,0,0]0
X_TP_MACAddress=6C:5A:B0:56:1E:00
IPInterfaceIPAddress=192.168.1.1
[1,1,0,0,0,0]2
enable=1
X_TP_Band=2.4GHz
[1,1,0,0,0,0]3
enable=1
name=wlan1
[error]0

'''
        usage_response = '''[0,0,0,0,0,0]0
CPUUsage=7,1,0,
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                if data_str is not None and 'DAILY_PROC_STAT' in data_str:
                    return 200, usage_response
                return 200, status_response

        status = TPLinkMRClientTest('', '').get_status()

        self.assertEqual(status.cpu_usage, 0.07)
        self.assertIsNone(status.mem_usage)

    def test_get_dsl_status(self) -> None:
        # WAN_DSL_INTF_CFG returns one entry per WAN interface slot; only the
        # DSL one carries data. Captured from an Archer VR2100v on VDSL2.
        # Noise margin and attenuation arrive in tenths of a dB.
        response = '''[1,0,0,0,0,0]0
status=Up
modulationType=VDSL2
X_TP_AnnexType=Annex auto
upstreamCurrRate=10799
downstreamCurrRate=32864
upstreamMaxRate=11503
downstreamMaxRate=43643
upstreamNoiseMargin=63
downstreamNoiseMargin=58
upstreamAttenuation=25
downstreamAttenuation=182
X_TP_UpTime=318046
[2,0,0,0,0,0]0
status=Disabled
modulationType=
X_TP_AnnexType=Annex auto
upstreamCurrRate=0
downstreamCurrRate=0
upstreamMaxRate=0
downstreamMaxRate=0
upstreamNoiseMargin=0
downstreamNoiseMargin=0
upstreamAttenuation=0
downstreamAttenuation=0
X_TP_UpTime=0
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        dsl = client.get_dsl_status()

        self.assertIsInstance(dsl, DSLStatus)
        self.assertEqual(dsl.status, 'Up')
        self.assertTrue(dsl.is_up)
        self.assertEqual(dsl.modulation, 'VDSL2')
        self.assertEqual(dsl.annex, 'Annex auto')
        self.assertEqual(dsl.upstream_curr_rate, 10799)
        self.assertEqual(dsl.downstream_curr_rate, 32864)
        self.assertEqual(dsl.upstream_max_rate, 11503)
        self.assertEqual(dsl.downstream_max_rate, 43643)
        self.assertEqual(dsl.upstream_noise_margin, 6.3)
        self.assertEqual(dsl.downstream_noise_margin, 5.8)
        self.assertEqual(dsl.upstream_attenuation, 2.5)
        self.assertEqual(dsl.downstream_attenuation, 18.2)
        self.assertEqual(dsl.uptime, 318046)

    def test_get_dsl_status_no_dsl_interface(self) -> None:
        # Cellular-only and Ethernet-WAN models report every slot as Disabled.
        response = '''[1,0,0,0,0,0]0
status=Disabled
modulationType=
X_TP_AnnexType=Annex auto
upstreamCurrRate=0
downstreamCurrRate=0
upstreamMaxRate=0
downstreamMaxRate=0
upstreamNoiseMargin=0
downstreamNoiseMargin=0
upstreamAttenuation=0
downstreamAttenuation=0
X_TP_UpTime=0
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        dsl = client.get_dsl_status()

        self.assertIsInstance(dsl, DSLStatus)
        self.assertIsNone(dsl.status)
        self.assertFalse(dsl.is_up)
        self.assertIsNone(dsl.downstream_curr_rate)

    def test_get_dsl_status_line_not_in_first_slot(self) -> None:
        # The DSL slot is not guaranteed to come first; every slot must be scanned.
        response = '''[1,0,0,0,0,0]0
status=Disabled
modulationType=
X_TP_AnnexType=Annex auto
upstreamCurrRate=0
downstreamCurrRate=0
upstreamMaxRate=0
downstreamMaxRate=0
upstreamNoiseMargin=0
downstreamNoiseMargin=0
upstreamAttenuation=0
downstreamAttenuation=0
X_TP_UpTime=0
[2,0,0,0,0,0]0
status=Up
modulationType=VDSL2
X_TP_AnnexType=Annex auto
upstreamCurrRate=10799
downstreamCurrRate=32864
upstreamMaxRate=11503
downstreamMaxRate=43643
upstreamNoiseMargin=63
downstreamNoiseMargin=58
upstreamAttenuation=25
downstreamAttenuation=182
X_TP_UpTime=318046
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        dsl = TPLinkMRClientTest('', '').get_dsl_status()

        self.assertTrue(dsl.is_up)
        self.assertEqual(dsl.modulation, 'VDSL2')
        self.assertEqual(dsl.downstream_curr_rate, 32864)
        self.assertEqual(dsl.downstream_noise_margin, 5.8)

    def test_get_dsl_status_no_instances(self) -> None:
        # A firmware with no WAN_DSL_INTF_CFG instance answers with no slots at all.
        response = '''[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        dsl = TPLinkMRClientTest('', '').get_dsl_status()

        self.assertIsInstance(dsl, DSLStatus)
        self.assertIsNone(dsl.status)
        self.assertFalse(dsl.is_up)

    def test_get_dsl_status_line_down(self) -> None:
        # A Down (or Initializing) slot is still the active DSL interface: keep
        # stats for monitoring, but is_up stays False.
        response = '''[1,0,0,0,0,0]0
status=Down
modulationType=VDSL2
X_TP_AnnexType=Annex auto
upstreamCurrRate=0
downstreamCurrRate=0
upstreamMaxRate=11503
downstreamMaxRate=43643
upstreamNoiseMargin=0
downstreamNoiseMargin=0
upstreamAttenuation=25
downstreamAttenuation=182
X_TP_UpTime=0
[2,0,0,0,0,0]0
status=Disabled
modulationType=
X_TP_AnnexType=Annex auto
upstreamCurrRate=0
downstreamCurrRate=0
upstreamMaxRate=0
downstreamMaxRate=0
upstreamNoiseMargin=0
downstreamNoiseMargin=0
upstreamAttenuation=0
downstreamAttenuation=0
X_TP_UpTime=0
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        dsl = TPLinkMRClientTest('', '').get_dsl_status()

        self.assertEqual(dsl.status, 'Down')
        self.assertFalse(dsl.is_up)
        self.assertEqual(dsl.modulation, 'VDSL2')
        self.assertEqual(dsl.downstream_curr_rate, 0)
        self.assertEqual(dsl.downstream_max_rate, 43643)
        self.assertEqual(dsl.downstream_attenuation, 18.2)

    def test_get_dsl_status_malformed_numbers(self) -> None:
        # Non-numeric CGI fields must not raise; pollers get None instead.
        response = '''[1,0,0,0,0,0]0
status=Up
modulationType=VDSL2
X_TP_AnnexType=Annex auto
upstreamCurrRate=N/A
downstreamCurrRate=
upstreamMaxRate=11503
downstreamMaxRate=bad
upstreamNoiseMargin=xx
downstreamNoiseMargin=58
upstreamAttenuation=25
downstreamAttenuation=182
X_TP_UpTime=
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        dsl = TPLinkMRClientTest('', '').get_dsl_status()

        self.assertTrue(dsl.is_up)
        self.assertIsNone(dsl.upstream_curr_rate)
        self.assertIsNone(dsl.downstream_curr_rate)
        self.assertEqual(dsl.upstream_max_rate, 11503)
        self.assertIsNone(dsl.downstream_max_rate)
        self.assertIsNone(dsl.upstream_noise_margin)
        self.assertEqual(dsl.downstream_noise_margin, 5.8)
        self.assertEqual(dsl.upstream_attenuation, 2.5)
        self.assertIsNone(dsl.uptime)

    def test_get_status_mr6400(self) -> None:
        response = '''
[1,1,0,0,0,0]0
X_TP_MACAddress=30:DE:3B:15:D0:22
IPInterfaceIPAddress=192.168.1.1
[2,1,1,0,0,0]1
enable=0
MACAddress=
externalIPAddress=0.0.0.0
defaultGateway=0.0.0.0
[1,1,0,0,0,0]2
enable=0
X_TP_Band=2.4GHz
[1,1,0,0,0,0]3
enable=0
name=wlan1
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        status = client.get_status()

        self.assertEqual(status.wan_macaddr, None)
        self.assertEqual(status.lan_macaddr, '30-DE-3B-15-D0-22')
        self.assertEqual(status.wan_ipv4_addr, '0.0.0.0')
        self.assertEqual(status.lan_ipv4_addr, '192.168.1.1')
        self.assertEqual(status.wan_ipv4_gateway, '0.0.0.0')
        self.assertEqual(status.wired_total, 0)
        self.assertEqual(status.wifi_clients_total, 0)
        self.assertEqual(status.guest_clients_total, 0)
        self.assertEqual(status.clients_total, 0)
        self.assertEqual(status.guest_2g_enable, False)
        self.assertEqual(status.guest_5g_enable, None)
        self.assertEqual(status.iot_2g_enable, None)
        self.assertEqual(status.iot_5g_enable, None)
        self.assertEqual(status.wifi_2g_enable, False)
        self.assertEqual(status.wifi_5g_enable, None)
        self.assertEqual(status.wan_ipv4_uptime, None)
        self.assertEqual(status.mem_usage, None)
        self.assertEqual(status.cpu_usage, None)
        self.assertEqual(len(status.devices), 0)

    def test_get_status_two_lan_ip(self) -> None:
        response = '''[1,1,0,0,0,0]0
X_TP_MACAddress=f5:e4:3b:e9:bf:c7
IPInterfaceIPAddress=192.168.1.1
[1,2,0,0,0,0]0
X_TP_MACAddress=4f5:e4:3b:e9:bf:c7
IPInterfaceIPAddress=192.168.0.110
[1,1,1,0,0,0]1
enable=0
MACAddress=bf:75:44:4c:dc:9e
externalIPAddress=192.168.30.55
defaultGateway=192.168.30.1
name=ipoe_1_d
subnetMask=255.255.255.0
DNSServers=192.168.3.1,0.0.0.0
[1,1,0,0,0,0]2
enable=1
X_TP_Band=2.4GHz
[1,1,0,0,0,0]3
enable=0
name=wlan1
[error]0
'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        status = client.get_status()

        self.assertIsInstance(status, Status)
        self.assertEqual(status.wan_macaddr, 'BF-75-44-4C-DC-9E')
        self.assertIsInstance(status.wan_macaddress, EUI48)
        self.assertEqual(status.lan_macaddr, 'F5-E4-3B-E9-BF-C7')
        self.assertIsInstance(status.lan_macaddress, EUI48)
        self.assertEqual(status.wan_ipv4_addr, '192.168.30.55')
        self.assertIsInstance(status.lan_ipv4_address, IPv4Address)
        self.assertEqual(status.lan_ipv4_addr, '192.168.1.1')
        self.assertEqual(status.wan_ipv4_gateway, '192.168.30.1')
        self.assertIsInstance(status.wan_ipv4_address, IPv4Address)
        self.assertEqual(status.wired_total, 0)
        self.assertEqual(status.wifi_clients_total, 0)
        self.assertEqual(status.guest_clients_total, 0)
        self.assertEqual(status.iot_clients_total, None)
        self.assertEqual(status.clients_total, 0)
        self.assertEqual(status.guest_2g_enable, False)
        self.assertEqual(status.guest_5g_enable, None)
        self.assertEqual(status.iot_2g_enable, None)
        self.assertEqual(status.iot_5g_enable, None)
        self.assertEqual(status.wifi_2g_enable, True)
        self.assertEqual(status.wifi_5g_enable, None)
        self.assertEqual(status.wan_ipv4_uptime, None)
        self.assertEqual(status.mem_usage, None)
        self.assertEqual(status.cpu_usage, None)
        self.assertEqual(len(status.devices), 0)

    def test_get_ipv4_reservations(self) -> None:
        response = '''
[1,1,0,0,0,0]0
enable=1
chaddr=bf:75:44:4c:dc:9e
yiaddr=192.168.8.21
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        result = client.get_ipv4_reservations()

        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], IPv4Reservation)
        self.assertEqual(result[0].macaddr, 'BF-75-44-4C-DC-9E')
        self.assertEqual(result[0].ipaddr, '192.168.8.21')
        self.assertEqual(result[0].hostname, '')
        self.assertEqual(result[0].enabled, True)

    def test_get_ipv4_reservations_no_reservations(self) -> None:
        response = '''
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        result = client.get_ipv4_reservations()

        self.assertEqual(len(result), 0)

    def test_get_ipv4_dhcp_leases_no_leases(self) -> None:
        response = '''
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        result = client.get_ipv4_dhcp_leases()

        self.assertEqual(len(result), 0)

    def test_get_ipv4_dhcp_leases(self) -> None:
        response = '''
[1,0,0,0,0,0]0
IPAddress=192.168.32.175
MACAddress=bf:75:44:4c:dc:9e
hostName=name1
leaseTimeRemaining=85841
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        result = client.get_ipv4_dhcp_leases()

        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], IPv4DHCPLease)
        self.assertEqual(result[0].macaddr, 'BF-75-44-4C-DC-9E')
        self.assertEqual(result[0].ipaddr, '192.168.32.175')
        self.assertEqual(result[0].hostname, 'name1')
        self.assertEqual(result[0].lease_time, '23:50:41')

    def test_get_ipv4_dhcp_leases_permanent(self) -> None:
        response = '''
[1,0,0,0,0,0]0
IPAddress=192.168.32.175
MACAddress=bf:75:44:4c:dc:9e
hostName=name1
leaseTimeRemaining=-1
[2,0,0,0,0,0]0
IPAddress=192.168.32.176
MACAddress=a0:28:84:de:dd:5c
hostName=name2
leaseTimeRemaining=86372
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        result = client.get_ipv4_dhcp_leases()

        self.assertEqual(len(result), 2)
        self.assertEqual(result[0].macaddr, 'BF-75-44-4C-DC-9E')
        self.assertEqual(result[0].ipaddr, '192.168.32.175')
        self.assertEqual(result[0].hostname, 'name1')
        self.assertEqual(result[0].lease_time, 'Permanent')
        self.assertEqual(result[1].macaddr, 'A0-28-84-DE-DD-5C')
        self.assertEqual(result[1].ipaddr, '192.168.32.176')
        self.assertEqual(result[1].hostname, 'name2')
        self.assertEqual(result[1].lease_time, '23:59:32')

    def test_get_ipv4_status(self) -> None:
        response = '''
[1,1,0,0,0,0]0
X_TP_MACAddress=bf:75:44:4c:dc:9e
IPInterfaceIPAddress=192.168.5.1
IPInterfaceSubnetMask=255.255.255.0
[1,0,0,0,0,0]1
DHCPServerEnable=1
[1,1,1,0,0,0]2
enable=0
MACAddress=
externalIPAddress=0.0.0.0
defaultGateway=0.0.0.0
name=ipoe_1_d
subnetMask=0.0.0.0
DNSServers=0.0.0.0,0.0.0.0
[2,1,1,0,0,0]2
enable=1
MACAddress=a0:28:84:de:dd:5c
externalIPAddress=10.10.11.5
defaultGateway=11.11.11.11
name=LTE
subnetMask=1.1.1.1
DNSServers=7.7.7.7,2.2.2.2
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        result = client.get_ipv4_status()

        self.assertIsInstance(result, IPv4Status)
        self.assertEqual(result.wan_macaddr, 'A0-28-84-DE-DD-5C')
        self.assertEqual(result.wan_ipv4_ipaddr, '10.10.11.5')
        self.assertEqual(result.wan_ipv4_gateway, '11.11.11.11')
        self.assertEqual(result.wan_ipv4_conntype, 'LTE')
        self.assertEqual(result.wan_ipv4_netmask, '1.1.1.1')
        self.assertEqual(result.wan_ipv4_pridns, '7.7.7.7')
        self.assertEqual(result.wan_ipv4_snddns, '2.2.2.2')
        self.assertEqual(result.lan_macaddr, 'BF-75-44-4C-DC-9E')
        self.assertEqual(result.lan_ipv4_ipaddr, '192.168.5.1')
        self.assertEqual(result.lan_ipv4_netmask, '255.255.255.0')
        self.assertEqual(result.lan_ipv4_dhcp_enable, True)
        self.assertEqual(result.remote, None)

    def test_get_ipv4_status_empty(self) -> None:
        response = '''
[1,1,0,0,0,0]0
[1,1,0,0,0,0]1
[1,1,1,0,0,0]2
[2,1,1,0,0,0]2
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        result = client.get_ipv4_status()

        self.assertIsInstance(result, IPv4Status)
        self.assertEqual(result.lan_macaddr, '00-00-00-00-00-00')
        self.assertEqual(result.wan_ipv4_conntype, '')
        self.assertEqual(result.lan_ipv4_ipaddr, '0.0.0.0')
        self.assertEqual(result.lan_ipv4_netmask, '0.0.0.0')
        self.assertEqual(result.lan_ipv4_dhcp_enable, False)

    def test_get_ipv4_status_one_wlan(self) -> None:
        response = '''
[1,1,0,0,0,0]0
X_TP_MACAddress=bf:75:44:4c:dc:9e
IPInterfaceIPAddress=192.168.5.1
IPInterfaceSubnetMask=255.255.255.0
[1,0,0,0,0,0]1
DHCPServerEnable=1
[1,1,1,0,0,0]2
enable=0
MACAddress=bf:75:44:4c:dc:7e
externalIPAddress=0.0.0.0
defaultGateway=0.0.0.0
name=ipoe_1_d
subnetMask=0.0.0.0
DNSServers=0.0.0.0,0.0.0.0
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        result = client.get_ipv4_status()

        self.assertIsInstance(result, IPv4Status)
        self.assertEqual(result.wan_macaddr, 'BF-75-44-4C-DC-7E')
        self.assertEqual(result.wan_ipv4_ipaddr, '0.0.0.0')
        self.assertEqual(result.wan_ipv4_gateway, '0.0.0.0')
        self.assertEqual(result.wan_ipv4_conntype, 'ipoe_1_d')
        self.assertEqual(result.wan_ipv4_netmask, '0.0.0.0')
        self.assertEqual(result.wan_ipv4_pridns, '0.0.0.0')
        self.assertEqual(result.wan_ipv4_snddns, '0.0.0.0')
        self.assertEqual(result.lan_macaddr, 'BF-75-44-4C-DC-9E')
        self.assertEqual(result.lan_ipv4_ipaddr, '192.168.5.1')
        self.assertEqual(result.lan_ipv4_netmask, '255.255.255.0')
        self.assertEqual(result.lan_ipv4_dhcp_enable, True)
        self.assertEqual(result.remote, None)

    def test_get_ipv6_status(self) -> None:
        response = '''[2,1,1,0,0,0]0
enable=1
connectionStatus=Connected
connectionType=IP_Routed
name=ipoe_0_d
X_TP_IPv6Enabled=1
X_TP_IPv6ConnStatus=Connected
X_TP_IPv6AddressingType=DHCPv6
X_TP_ExternalIPv6Address=2401:0005:1000::48
X_TP_PrefixLength=64
X_TP_DefaultIPv6Gateway=fe80::e803:0000:0000:3040
X_TP_IPv6DNSServers=2401:380:1::61,2401:380:1::62
X_TP_SitePrefix=2401:0005:0000:4800::
X_TP_SitePrefixLength=56
[3,1,1,0,0,0]0
enable=0
connectionStatus=Disconnected
connectionType=IP_Routed
name=dhcp_USB_4G
X_TP_IPv6Enabled=0
X_TP_IPv6ConnStatus=Unconfigured
X_TP_IPv6AddressingType=DHCPv6
X_TP_ExternalIPv6Address=::
X_TP_PrefixLength=0
X_TP_DefaultIPv6Gateway=::
X_TP_IPv6DNSServers=::,::
X_TP_SitePrefix=
X_TP_SitePrefixLength=64
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        result = client.get_ipv6_status()

        self.assertIsInstance(result, IPv6Status)
        self.assertEqual(result.wan_ipv6_enabled, True)
        self.assertEqual(result.wan_ipv6_addr, '2401:5:1000::48')
        self.assertEqual(result.wan_ipv6_gateway, 'fe80::e803:0:0:3040')
        self.assertEqual(result.wan_ipv6_pridns, IPv6Address('2401:380:1::61'))
        self.assertEqual(result.wan_ipv6_snddns, IPv6Address('2401:380:1::62'))
        self.assertEqual(result.ipv6_site_prefix, '2401:5:0:4800::')
        self.assertEqual(result.ipv6_site_prefix_length, '56')
        self.assertEqual(result.wan_ipv6_conn_status, 'Connected')
        self.assertEqual(result.wan_ipv6_conntype, 'IP_Routed')
        self.assertEqual(result.wan_ipv6_addr_type, 'DHCPv6')

    def test_set_wifi(self) -> None:
        response = '''
[error]0

'''

        check_url = ''
        check_data = ''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                nonlocal check_url, check_data
                check_url = url
                check_data = data_str
                return 200, response

        client = TPLinkMRClientTest('', '')
        client.set_wifi(Connection.HOST_2G, True)

        self.assertIn('http:///cgi_gdpr?_=', check_url)
        self.assertEqual(check_data, '2\r\n[LAN_WLAN#1,1,0,0,0,0#0,0,0,0,0,0]0,1\r\nenable=1\r\n')

    def test_send_sms(self) -> None:
        response = '''
[error]0

'''

        check_url = ''
        check_data = ''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                nonlocal check_url, check_data
                check_url = url
                check_data = data_str
                return 200, response

        client = TPLinkMRClientTest('', '')
        client.send_sms('534324724234', 'test sms')

        self.assertIn('http:///cgi_gdpr?_=', check_url)
        self.assertEqual(check_data, ('2\r\n[LTE_SMS_SENDNEWMSG#0,0,0,0,0,0#0,0,0,0,0,0]0,3\r\nindex=1\r\n'
                                      'to=534324724234\r\ntextContent=test sms\r\n'))

    def test_send_sms_multiline(self) -> None:
        response = '''
[error]0

'''

        check_data = ''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                nonlocal check_data
                check_data = data_str
                return 200, response

        client = TPLinkMRClientTest('', '')
        client.send_sms('534324724234', 'Line one\nLine two')

        self.assertEqual(check_data, ('2\r\n[LTE_SMS_SENDNEWMSG#0,0,0,0,0,0#0,0,0,0,0,0]0,3\r\nindex=1\r\n'
                                      'to=534324724234\r\ntextContent=Line one\x12Line two\r\n'))

    def test_send_sms_invalid_phone_number(self) -> None:
        client = TPLinkMRClient('', '')

        with self.assertRaises(ClientException):
            client.send_sms('534324724234\n', 'test sms')

    def test_get_sms_multiline_content(self) -> None:
        response = '''[1,0,0,0,0,0]1
index=1
from=sender1
content=Line one\x12Line two
receivedTime=2024-11-15 22:28:09
unread=0
[error]0
'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        messages = client.get_sms()

        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0].content, 'Line one\nLine two')

    def test_get_sms_content_with_equals(self) -> None:
        response = '''[1,0,0,0,0,0]1
index=1
from=sender1
content=Visit https://example.com/page?id=1
receivedTime=2024-11-15 22:28:09
unread=0
[error]0
'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        messages = client.get_sms()

        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0].content, 'Visit https://example.com/page?id=1')

    def test_send_ussd(self) -> None:
        responses = ['''[error]0

''', '''[0,0,0,0,0,0]0
sessionStatus=1
sendResult=1
response=
ussdStatus=0
[error]0

''', '''[0,0,0,0,0,0]0
sessionStatus=0
sendResult=1
response=some text
ussdStatus=1
[error]0

''']

        check_url = []
        check_data = []

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                check_url.append(url)
                check_data.append(data_str)
                return 200, responses.pop(0)

        client = TPLinkMRClientTest('', '')

        self.assertEqual('some text', client.send_ussd('534324724234'))

        self.assertIn('http:///cgi_gdpr?_=', check_url.pop(0))
        self.assertEqual(check_data.pop(0),
                         '2\r\n[LTE_USSD#0,0,0,0,0,0#0,0,0,0,0,0]0,2\r\naction=1\r\nreqContent=534324724234\r\n')

        self.assertIn('http:///cgi_gdpr?_=', check_url.pop(0))
        self.assertEqual(check_data.pop(0),
                         ('1\r\n[LTE_USSD#0,0,0,0,0,0#0,0,0,0,0,0]0,4\r\nsessionStatus\r\n'
                          'sendResult\r\nresponse\r\nussdStatus\r\n'))

    def test_send_ussd_error(self) -> None:
        responses = ['''[error]0

''', '''[0,0,0,0,0,0]0
sessionStatus=1
sendResult=1
response=
ussdStatus=0
[error]0

''', '''[0,0,0,0,0,0]0
sessionStatus=0
sendResult=1
response=
ussdStatus=2
[error]0

''']

        check_url = []
        check_data = []

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                check_url.append(url)
                check_data.append(data_str)
                return 200, responses.pop(0)

        client = TPLinkMRClientTest('', '')

        with self.assertRaises(ClientError) as context:
            client.send_ussd('534324724234')

        self.assertTrue('Cannot send USSD!' in str(context.exception))

        self.assertIn('http:///cgi_gdpr?_=', check_url.pop(0))
        self.assertEqual(check_data.pop(0),
                         '2\r\n[LTE_USSD#0,0,0,0,0,0#0,0,0,0,0,0]0,2\r\naction=1\r\nreqContent=534324724234\r\n')

        self.assertIn('http:///cgi_gdpr?_=', check_url.pop(0))
        self.assertEqual(check_data.pop(0),
                         ('1\r\n[LTE_USSD#0,0,0,0,0,0#0,0,0,0,0,0]0,4\r\nsessionStatus\r\nsendResult\r\n'
                          'response\r\nussdStatus\r\n'))

    def test_get_sms(self) -> None:
        response = '''[1,0,0,0,0,0]1
index=3
from=sender1
content=text second
receivedTime=2024-11-15 22:28:09
unread=1
[2,0,0,0,0,0]1
index=2
from=sender2
content=text first
receivedTime=2024-11-15 22:23:59
unread=0
[error]0
'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        messages = client.get_sms()

        self.assertEqual(len(messages), 2)
        self.assertIsInstance(messages[0], SMS)
        self.assertEqual(messages[0].id, 1)
        self.assertEqual(messages[0].sender, 'sender1')
        self.assertEqual(messages[0].content, 'text second')
        self.assertEqual(messages[0].received_at, datetime.fromisoformat('2024-11-15 22:28:09'))
        self.assertEqual(messages[0].unread, True)
        self.assertIsInstance(messages[1], SMS)
        self.assertEqual(messages[1].id, 2)
        self.assertEqual(messages[1].sender, 'sender2')
        self.assertEqual(messages[1].content, 'text first')
        self.assertEqual(messages[1].received_at, datetime.fromisoformat('2024-11-15 22:23:59'))
        self.assertEqual(messages[1].unread, False)

    def test_get_sms_empty(self) -> None:
        response = '''[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        messages = client.get_sms()

        self.assertEqual([], messages)

    def test_set_sms_read(self) -> None:
        response = '''
[error]0

'''

        check_url = ''
        check_data = ''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                nonlocal check_url, check_data
                check_url = url
                check_data = data_str
                return 200, response

        client = TPLinkMRClientTest('', '')
        client.set_sms_read(SMS(2, '', '', datetime.now(), True))

        self.assertIn('http:///cgi_gdpr?_=', check_url)
        self.assertEqual(check_data, '2\r\n[LTE_SMS_RECVMSGENTRY#2,0,0,0,0,0#0,0,0,0,0,0]0,1\r\nunread=0\r\n')

    def test_delete_sms(self) -> None:
        response = '''
[error]0

'''

        check_url = ''
        check_data = ''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                nonlocal check_url, check_data
                check_url = url
                check_data = data_str
                return 200, response

        client = TPLinkMRClientTest('', '')
        client.delete_sms(SMS(2, '', '', datetime.now(), True))

        self.assertIn('http:///cgi_gdpr?_=', check_url)
        self.assertEqual(check_data, '4\r\n[LTE_SMS_RECVMSGENTRY#2,0,0,0,0,0#0,0,0,0,0,0]0,0\r\n\r\n')

    def test_get_lte_status(self) -> None:
        response = '''[2,1,0,0,0,0]0
enable=1
connectStatus=4
networkType=3
roamingStatus=0
simStatus=3
[2,0,0,0,0,0]1
dataLimit=0
enablePaymentDay=0
curStatistics=0
totalStatistics=32779416.0000
enableDataLimit=0
limitation=0
curRxSpeed=85
curTxSpeed=1492
[2,1,0,0,0,0]2
smsUnreadCount=0
ussdStatus=0
smsSendResult=3
sigLevel=0
rfInfoRsrp=-105
rfInfoRsrq=-20
rfInfoSnr=-44
[2,1,0,0,0,0]3
spn=Full name
ispName=Name
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        status = client.get_lte_status()

        self.assertIsInstance(status, LTEStatus)
        self.assertEqual(status.enable, 1)
        self.assertEqual(status.connect_status, 4)
        self.assertEqual(status.network_type, 3)
        self.assertEqual(status.sim_status, 3)
        self.assertEqual(status.total_statistics, 32779416)
        self.assertEqual(status.cur_rx_speed, 85)
        self.assertEqual(status.cur_tx_speed, 1492)
        self.assertEqual(status.sms_unread_count, 0)
        self.assertEqual(status.sig_level, 0)
        self.assertEqual(status.rsrp, -105)
        self.assertEqual(status.rsrq, -20)
        self.assertEqual(status.snr, -44)
        self.assertEqual(status.isp_name, 'Name')

    def test_get_lte_status_wrong(self) -> None:
        response = '''[2,1,0,0,0,0]0
enable=1
connectStatus=1
networkType=2
roamingStatus=0
simStatus=1
[2,0,0,0,0,0]1
dataLimit=0
enablePaymentDay=0
curStatistics=0
totalStatistics=32779416.0000
enableDataLimit=0
limitation=0
curRxSpeed=0
curTxSpeed=0
[2,1,0,0,0,0]2
smsUnreadCount=0
ussdStatus=0
smsSendResult=3
sigLevel=2
rfInfoRsrp=0
rfInfoRsrq=0
rfInfoSnr=0
[2,1,0,0,0,0]3
spn=Full name
ispName=Name
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        status = client.get_lte_status()

        self.assertIsInstance(status, LTEStatus)

    # LTE_NET_STATUS as sent by TL-MR110 v3 fw 1.7.0 (signal values made up)
    _NET_STATUS_RESPONSE = '''[2,1,0,0,0,0]0
networkType={network_type}
[2,1,0,0,0,0]1
rfInfoBand={band}
rfInfoChannel={channel}
rfInfoRssi=0
rfInfoRsrp=-98
rfInfoRsrq=-12
[error]0

'''

    _CELL_LOCK_RESPONSE = '''[0,0,0,0,0,0]0
rfInfoCellIDLock={lock}
rfInfoEARFCN={channel}
rfInfoPCI=211
rfInfoCellID=1A2B3C
[error]0

'''

    def _serving_cell_client(self, network_type='3', band='145', channel='6300', lock='0',
                             lock_channel=None, cell_lock_response=None):
        requests = []
        net_response = self._NET_STATUS_RESPONSE.format(network_type=network_type, band=band, channel=channel)
        if cell_lock_response is None:
            cell_lock_response = self._CELL_LOCK_RESPONSE.format(
                lock=lock, channel=channel if lock_channel is None else lock_channel)

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                requests.append(data_str)
                return 200, cell_lock_response if 'LTE_CELL_LOCK' in data_str else net_response

        return TPLinkMRClientTest('', ''), requests

    def test_get_lte_serving_cells(self) -> None:
        client, requests = self._serving_cell_client()

        cells = client.get_lte_serving_cells()

        self.assertEqual(cells, [ServingCell(
            network_type=3, band=20, arfcn=6300, rsrp=-98, rsrq=-12, rssi=None, pci=211, cell_id=0x1A2B3C)])
        self.assertEqual(requests, [
            '1&1\r\n'
            '[WAN_LTE_LINK_CFG#2,1,0,0,0,0#0,0,0,0,0,0]0,1\r\nnetworkType\r\n'
            '[LTE_NET_STATUS#2,1,0,0,0,0#0,0,0,0,0,0]1,5\r\n'
            'rfInfoBand\r\nrfInfoChannel\r\nrfInfoRssi\r\nrfInfoRsrp\r\nrfInfoRsrq\r\n',
            '1\r\n'
            '[LTE_CELL_LOCK#0,0,0,0,0,0#0,0,0,0,0,0]0,4\r\n'
            'rfInfoCellIDLock\r\nrfInfoEARFCN\r\nrfInfoPCI\r\nrfInfoCellID\r\n',
        ])

    def test_get_lte_serving_cells_band_from_active_band_value(self) -> None:
        for raw, band in (('120', 1), ('122', 3), ('126', 7), ('145', 20), ('158', 28), ('149', 41)):
            with self.subTest(raw=raw):
                client, _ = self._serving_cell_client(band=raw)
                self.assertEqual(client.get_lte_serving_cells()[0].band, band)

    def test_get_lte_serving_cells_lte_plus_reports_anchor(self) -> None:
        client, _ = self._serving_cell_client(network_type='7')

        cells = client.get_lte_serving_cells()

        self.assertEqual(len(cells), 1)
        self.assertEqual(cells[0].network_type, 3)

    def test_get_lte_serving_cells_not_on_lte(self) -> None:
        for network_type, band, channel in (('0', '0', '0'), ('2', '87', '3034'), ('3', '-1', '0'),
                                            ('3', '17', '6300'), ('3', '145', '0')):
            with self.subTest(network_type=network_type, band=band, channel=channel):
                client, requests = self._serving_cell_client(network_type=network_type, band=band,
                                                             channel=channel)
                self.assertEqual(client.get_lte_serving_cells(), [])
                self.assertEqual(len(requests), 1)

    def test_get_lte_serving_cells_cell_lock_on(self) -> None:
        # with the lock on, LTE_CELL_LOCK holds the lock target, not the serving cell
        client, _ = self._serving_cell_client(lock='1')

        cell = client.get_lte_serving_cells()[0]

        self.assertEqual((cell.band, cell.arfcn, cell.rsrp), (20, 6300, -98))
        self.assertIsNone(cell.pci)
        self.assertIsNone(cell.cell_id)

    def test_get_lte_serving_cells_cell_lock_other_channel(self) -> None:
        client, _ = self._serving_cell_client(lock_channel='1300')

        cell = client.get_lte_serving_cells()[0]

        self.assertIsNone(cell.pci)
        self.assertIsNone(cell.cell_id)

    def test_get_lte_serving_cells_without_cell_lock(self) -> None:
        client, requests = self._serving_cell_client(cell_lock_response='[error]9003\n\n')

        first = client.get_lte_serving_cells()
        second = client.get_lte_serving_cells()

        self.assertEqual(first, second)
        self.assertEqual((first[0].band, first[0].pci, first[0].cell_id), (20, None, None))
        # firmware without a cell lock is asked only once
        self.assertEqual(sum('LTE_CELL_LOCK' in r for r in requests), 1)

    def test_get_lte_serving_cells_cell_lock_http_error(self) -> None:
        requests = []

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                requests.append(data_str)
                if 'LTE_CELL_LOCK' in data_str:
                    return 500, ''
                return 200, TestTPLinkMRClient._NET_STATUS_RESPONSE.format(
                    network_type='3', band='122', channel='1300')

        client = TPLinkMRClientTest('', '')
        first = client.get_lte_serving_cells()
        second = client.get_lte_serving_cells()

        self.assertEqual(first, [ServingCell(network_type=3, band=3, arfcn=1300, rsrp=-98, rsrq=-12)])
        self.assertEqual(first, second)
        # HTTP 500 latches cell-lock permanently (same as a missing object)
        self.assertEqual(sum('LTE_CELL_LOCK' in r for r in requests), 1)

    def test_get_lte_serving_cells_empty_act_reply(self) -> None:
        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, '[error]9003\n\n'

        self.assertEqual(TPLinkMRClientTest('', '').get_lte_serving_cells(), [])

    def test_get_vpn_status(self) -> None:
        response = '''[0,0,0,0,0,0]0
enable=1
[0,0,0,0,0,0]1
enable=0
[1,0,0,0,0,0]2
connAct=0
[2,0,0,0,0,0]2
connAct=0
[3,0,0,0,0,0]2
connAct=0
[4,0,0,0,0,0]2
connAct=0
[5,0,0,0,0,0]2
connAct=1
[6,0,0,0,0,0]2
connAct=1
[7,0,0,0,0,0]2
connAct=0
[8,0,0,0,0,0]2
connAct=0
[9,0,0,0,0,0]2
connAct=0
[10,0,0,0,0,0]2
connAct=0
[1,0,0,0,0,0]3
connAct=0
[2,0,0,0,0,0]3
connAct=0
[3,0,0,0,0,0]3
connAct=0
[4,0,0,0,0,0]3
connAct=0
[5,0,0,0,0,0]3
connAct=0
[6,0,0,0,0,0]3
connAct=0
[7,0,0,0,0,0]3
connAct=0
[8,0,0,0,0,0]3
connAct=0
[9,0,0,0,0,0]3
connAct=0
[10,0,0,0,0,0]3
connAct=0
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        status = client.get_vpn_status()

        self.assertIsInstance(status, VPNStatus)
        self.assertEqual(status.openvpn_enable, True)
        self.assertEqual(status.pptpvpn_enable, False)
        self.assertEqual(status.openvpn_clients_total, 2)
        self.assertEqual(status.pptpvpn_clients_total, 0)

    def test_set_vpn(self) -> None:
        response = '''
[error]0

'''

        check_url = ''
        check_data = ''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                nonlocal check_url, check_data
                check_url = url
                check_data = data_str
                return 200, response

        client = TPLinkMRClientTest('', '')
        client.set_vpn(VPN.OPEN_VPN, True)

        self.assertIn('http:///cgi_gdpr?_=', check_url)
        self.assertEqual(check_data, '2\r\n[OPENVPN#0,0,0,0,0,0#0,0,0,0,0,0]0,1\r\nenable=1\r\n')

    def test_get_status_enriches_devices_with_traffic_stats(self) -> None:
        status_response = '''[1,1,0,0,0,0]0
X_TP_MACAddress=a0:28:84:de:dd:5c
IPInterfaceIPAddress=192.168.4.1
[1,1,1,0,0,0]1
enable=1
MACAddress=bf:75:44:4c:dc:9e
externalIPAddress=192.168.1.1
defaultGateway=192.168.1.254
name=pppoe
[1,1,0,0,0,0]2
enable=1
X_TP_Band=2.4GHz
[1,1,0,0,0,0]3
enable=0
name=wlan1
[1,0,0,0,0,0]4
IPAddress=192.168.4.10
MACAddress=AA:BB:CC:DD:EE:01
hostName=Phone
X_TP_ConnType=1
active=1
[2,0,0,0,0,0]4
IPAddress=192.168.4.11
MACAddress=AA:BB:CC:DD:EE:02
hostName=Server
X_TP_ConnType=0
active=1
[error]0

'''
        stat_response = '''[1,0,0,0,0,0]0
macAddress=AA:BB:CC:DD:EE:01
currBytesRx=100
currBytesTx=200
totalBytesRx=1000
totalBytesTx=2000
[2,0,0,0,0,0]0
macAddress=AA:BB:CC:DD:EE:02
currBytesRx=1000
currBytesTx=500
totalBytesRx=100000
totalBytesTx=50000
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                if data_str and 'STAT_ENTRY' in data_str:
                    return 200, stat_response
                return 200, status_response

        client = TPLinkMRClientTest('', '')
        status = client.get_status()

        self.assertEqual(len(status.devices), 2)

        phone = next(d for d in status.devices if d.macaddr == 'AA-BB-CC-DD-EE-01')
        self.assertEqual(phone.down_speed, 100)
        self.assertEqual(phone.up_speed, 200)
        self.assertEqual(phone.traffic_usage, 3000)

        server = next(d for d in status.devices if d.macaddr == 'AA-BB-CC-DD-EE-02')
        self.assertEqual(server.down_speed, 1000)
        self.assertEqual(server.up_speed, 500)
        self.assertEqual(server.traffic_usage, 150000)

    def test_get_status_with_ipv6(self) -> None:
        """IPv6 fields on Status come from an auxiliary WAN_IP_CONN request.

        Sample body shaped after the VR1600v capture attached to PR #195
        (IPv6-responses-mr-style.txt); attrs limited to what get_status asks for.
        """
        status_response = '''[1,1,0,0,0,0]0
X_TP_MACAddress=a0:28:84:de:dd:5c
IPInterfaceIPAddress=192.168.4.1
[1,1,1,0,0,0]1
enable=1
MACAddress=bf:75:44:4c:dc:9e
externalIPAddress=100.0.0.73
defaultGateway=100.0.0.1
name=ipoe_0_d
[1,1,0,0,0,0]2
enable=1
X_TP_Band=2.4GHz
[1,1,0,0,0,0]3
enable=0
name=wlan1
[error]0

'''
        # From IPv6-responses-mr-style.txt (WAN_IP_CONN entries), as a single-act reply.
        ipv6_response = '''[2,1,1,0,0,0]0
enable=1
X_TP_IPv6Enabled=1
X_TP_ExternalIPv6Address=2401:0005:1000::48
[3,1,1,0,0,0]0
enable=0
X_TP_IPv6Enabled=0
X_TP_ExternalIPv6Address=::
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                if data_str and 'X_TP_IPv6Enabled' in data_str:
                    return 200, ipv6_response
                if data_str and 'STAT_ENTRY' in data_str:
                    return 200, '[error]0\n'
                return 200, status_response

        client = TPLinkMRClientTest('', '')
        status = client.get_status()

        self.assertTrue(client._ipv6_support)
        self.assertTrue(status.wan_ipv6_enabled)
        self.assertEqual(status.wan_ipv6_addr, '2401:5:1000::48')
        self.assertIsInstance(status._wan_ipv6_addr, IPv6Address)

    def test_get_status_ipv6_skips_disabled_wan_entries(self) -> None:
        """When several WAN_IP_CONN rows exist, disabled ones are skipped."""
        status_response = '''[1,1,0,0,0,0]0
X_TP_MACAddress=a0:28:84:de:dd:5c
IPInterfaceIPAddress=192.168.4.1
[1,1,1,0,0,0]1
enable=1
MACAddress=bf:75:44:4c:dc:9e
externalIPAddress=192.168.1.1
defaultGateway=192.168.1.254
name=pppoe
[1,1,0,0,0,0]2
enable=1
X_TP_Band=2.4GHz
[1,1,0,0,0,0]3
enable=0
name=wlan1
[error]0

'''
        # Disabled USB/4G first, then enabled ipoe — mirrors the capture order reversed
        # to prove the enable filter, not "last item wins".
        ipv6_response = '''[3,1,1,0,0,0]0
enable=0
X_TP_IPv6Enabled=0
X_TP_ExternalIPv6Address=::
[2,1,1,0,0,0]0
enable=1
X_TP_IPv6Enabled=1
X_TP_ExternalIPv6Address=2401:0005:1000::48
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                if data_str and 'X_TP_IPv6Enabled' in data_str:
                    return 200, ipv6_response
                return 200, status_response

        client = TPLinkMRClientTest('', '')
        status = client.get_status()

        self.assertTrue(status.wan_ipv6_enabled)
        self.assertEqual(status.wan_ipv6_addr, '2401:5:1000::48')

    def test_get_status_ipv6_unsupported_disables_flag(self) -> None:
        """A failing IPv6 probe must not break get_status; further probes stop."""
        status_response = '''[1,1,0,0,0,0]0
X_TP_MACAddress=a0:28:84:de:dd:5c
IPInterfaceIPAddress=192.168.4.1
[1,1,1,0,0,0]1
enable=1
MACAddress=bf:75:44:4c:dc:9e
externalIPAddress=192.168.1.1
defaultGateway=192.168.1.254
name=pppoe
[1,1,0,0,0,0]2
enable=1
X_TP_Band=2.4GHz
[1,1,0,0,0,0]3
enable=0
name=wlan1
[error]0

'''
        ipv6_calls = {'n': 0}

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                if data_str and 'X_TP_IPv6Enabled' in data_str:
                    ipv6_calls['n'] += 1
                    raise ClientError('IPv6 attrs not supported')
                return 200, status_response

        client = TPLinkMRClientTest('', '')
        status = client.get_status()

        self.assertFalse(client._ipv6_support)
        self.assertIsNone(status.wan_ipv6_enabled)
        self.assertIsNone(status.wan_ipv6_addr)
        self.assertEqual(ipv6_calls['n'], 1)

        client.get_status()
        self.assertEqual(ipv6_calls['n'], 1)

    def test_get_status_ipv6_tolerates_missing_enable(self) -> None:
        """Missing enable must not permanently disable IPv6 via KeyError."""
        status_response = '''[1,1,0,0,0,0]0
X_TP_MACAddress=a0:28:84:de:dd:5c
IPInterfaceIPAddress=192.168.4.1
[1,1,1,0,0,0]1
enable=1
MACAddress=bf:75:44:4c:dc:9e
externalIPAddress=192.168.1.1
defaultGateway=192.168.1.254
name=pppoe
[1,1,0,0,0,0]2
enable=1
X_TP_Band=2.4GHz
[1,1,0,0,0,0]3
enable=0
name=wlan1
[error]0

'''
        ipv6_response = '''[2,1,1,0,0,0]0
X_TP_IPv6Enabled=1
X_TP_ExternalIPv6Address=2401:0005:1000::48
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                if data_str and 'X_TP_IPv6Enabled' in data_str:
                    return 200, ipv6_response
                return 200, status_response

        client = TPLinkMRClientTest('', '')
        status = client.get_status()

        self.assertTrue(client._ipv6_support)
        self.assertTrue(status.wan_ipv6_enabled)
        self.assertEqual(status.wan_ipv6_addr, '2401:5:1000::48')

    def test_get_status_ewan_connected(self) -> None:
        """Ethernet WAN connectionStatus/X_TP_IfName come from the main WAN_IP_CONN act.

        Shape after VR1600v / VR400 captures attached to PR #224.
        """
        response = '''[1,1,0,0,0,0]0
X_TP_MACAddress=a0:28:84:de:dd:5c
IPInterfaceIPAddress=192.168.4.1
[2,1,1,0,0,0]1
enable=1
MACAddress=bf:75:44:4c:dc:9e
externalIPAddress=192.168.30.55
defaultGateway=192.168.30.1
name=ipoe_1_d
connectionStatus=Connected
X_TP_IfName=eth1.0
[3,1,1,0,0,0]1
enable=0
MACAddress=
externalIPAddress=0.0.0.0
defaultGateway=0.0.0.0
name=LTE
connectionStatus=Disconnected
X_TP_IfName=lte0
[1,1,0,0,0,0]2
enable=1
X_TP_Band=2.4GHz
[1,1,0,0,0,0]3
enable=0
name=wlan1
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        status = client.get_status()

        self.assertTrue(status.ewan_connected)
        self.assertEqual(status.internet_status, 'connected')
        self.assertEqual(status.wan_ipv4_addr, '192.168.30.55')
        self.assertEqual(status.conn_type, 'ipoe_1_d')

    def test_get_status_ewan_disconnected(self) -> None:
        response = '''[1,1,0,0,0,0]0
X_TP_MACAddress=a0:28:84:de:dd:5c
IPInterfaceIPAddress=192.168.4.1
[2,1,1,0,0,0]1
enable=1
MACAddress=bf:75:44:4c:dc:9e
externalIPAddress=0.0.0.0
defaultGateway=0.0.0.0
name=ipoe_1_d
connectionStatus=Disconnected
X_TP_IfName=eth0.5.0
[1,1,0,0,0,0]2
enable=1
X_TP_Band=2.4GHz
[1,1,0,0,0,0]3
enable=0
name=wlan1
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        status = client.get_status()

        self.assertFalse(status.ewan_connected)
        self.assertEqual(status.internet_status, 'disconnected')

    def test_get_status_ewan_none_without_eth_ifname(self) -> None:
        response = '''[1,1,0,0,0,0]0
X_TP_MACAddress=a0:28:84:de:dd:5c
IPInterfaceIPAddress=192.168.4.1
[1,1,1,0,0,0]1
enable=1
MACAddress=bf:75:44:4c:dc:9e
externalIPAddress=192.168.30.55
defaultGateway=192.168.30.1
name=ipoe_1_d
[1,1,0,0,0,0]2
enable=1
X_TP_Band=2.4GHz
[1,1,0,0,0,0]3
enable=0
name=wlan1
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        status = client.get_status()

        self.assertIsNone(status.ewan_connected)
        self.assertIsNone(status.internet_status)

    def test_get_status_internet_status_lte_only(self) -> None:
        """Enabled LTE WAN sets internet_status; ewan_connected stays None without eth."""
        response = '''[1,1,0,0,0,0]0
X_TP_MACAddress=a0:28:84:de:dd:5c
IPInterfaceIPAddress=192.168.4.1
[2,1,1,0,0,0]1
enable=0
MACAddress=
externalIPAddress=0.0.0.0
defaultGateway=0.0.0.0
name=ipoe_1_d
connectionStatus=Disconnected
X_TP_IfName=eth1.0
[3,1,1,0,0,0]1
enable=1
MACAddress=bf:75:44:4c:dc:9e
externalIPAddress=10.20.30.40
defaultGateway=10.20.30.1
name=LTE
connectionStatus=Connected
X_TP_IfName=lte0
[1,1,0,0,0,0]2
enable=1
X_TP_Band=2.4GHz
[1,1,0,0,0,0]3
enable=0
name=wlan1
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        status = client.get_status()

        self.assertIsNone(status.ewan_connected)
        self.assertEqual(status.internet_status, 'connected')
        self.assertEqual(status.conn_type, 'LTE')

    def test_get_status_internet_status_connecting(self) -> None:
        response = '''[1,1,0,0,0,0]0
X_TP_MACAddress=a0:28:84:de:dd:5c
IPInterfaceIPAddress=192.168.4.1
[1,1,1,0,0,0]1
enable=1
MACAddress=bf:75:44:4c:dc:9e
externalIPAddress=0.0.0.0
defaultGateway=0.0.0.0
name=ipoe_1_d
connectionStatus=Connecting
X_TP_IfName=eth1.0
[1,1,0,0,0,0]2
enable=1
X_TP_Band=2.4GHz
[1,1,0,0,0,0]3
enable=0
name=wlan1
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        status = client.get_status()

        self.assertFalse(status.ewan_connected)
        self.assertEqual(status.internet_status, 'connecting')

    def test_get_status_ewan_missing_connection_status(self) -> None:
        """Missing connectionStatus must not crash eth WAN parsing; fields stay unset/false."""
        response = '''[1,1,0,0,0,0]0
X_TP_MACAddress=a0:28:84:de:dd:5c
IPInterfaceIPAddress=192.168.4.1
[1,1,1,0,0,0]1
enable=1
MACAddress=bf:75:44:4c:dc:9e
externalIPAddress=192.168.30.55
defaultGateway=192.168.30.1
name=ipoe_1_d
X_TP_IfName=eth1.0
[1,1,0,0,0,0]2
enable=1
X_TP_Band=2.4GHz
[1,1,0,0,0,0]3
enable=0
name=wlan1
[error]0

'''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                return 200, response

        client = TPLinkMRClientTest('', '')
        status = client.get_status()

        self.assertFalse(status.ewan_connected)
        self.assertIsNone(status.internet_status)

    def test_set_ewan_connect_renew(self) -> None:
        wan_common_response = '''[1,0,0,0,0,0]0
WANAccessType=DSL
[2,0,0,0,0,0]0
WANAccessType=Ethernet
[3,0,0,0,0,0]0
WANAccessType=USB_3G
[error]0

'''
        op_response = '''
[error]0

'''
        check_data = ''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                nonlocal check_data
                if data_str and 'WAN_COMMON_INTF_CFG' in data_str:
                    return 200, wan_common_response
                check_data = data_str
                return 200, op_response

        client = TPLinkMRClientTest('', '')
        client.set_ewan_connect(True)

        self.assertEqual(check_data, '7\r\n[ACT_DHCP_RENEW#2,1,1,0,0,0#0,0,0,0,0,0]0,0\r\n\r\n')

    def test_set_ewan_connect_release(self) -> None:
        wan_common_response = '''[1,0,0,0,0,0]0
WANAccessType=DSL
[2,0,0,0,0,0]0
WANAccessType=Ethernet
[3,0,0,0,0,0]0
WANAccessType=USB_3G
[error]0

'''
        op_response = '''
[error]0

'''
        check_data = ''

        class TPLinkMRClientTest(TPLinkMRClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
                nonlocal check_data
                if data_str and 'WAN_COMMON_INTF_CFG' in data_str:
                    return 200, wan_common_response
                check_data = data_str
                return 200, op_response

        client = TPLinkMRClientTest('', '')
        client.set_ewan_connect(False)

        self.assertEqual(check_data, '7\r\n[ACT_DHCP_RELEASE#2,1,1,0,0,0#0,0,0,0,0,0]0,0\r\n\r\n')

    def _onemesh_topo_dict(self) -> dict:
        return {
            'mac': '24-00-00-00-00-18',
            'ip': '192.168.1.1',
            'name': 'VR400',
            'model': 'Archer VR400',
            'device_type': 'WirelessRouter',
            'ncli_num': 2,
            'nclis': [
                {'mac': '34-00-00-00-00-A8', 'name': 'phone', 'ip': '192.168.1.10',
                 'wire_type': '2.4G', 'guest': 'NON_GUEST', 'device_type': 'phone'},
                {'name': 'missing-mac-skipped'},
            ],
            'sclis': [
                {
                    'mac': '60-00-00-00-00-F5',
                    'ip': '192.168.1.2',
                    'name': 'RE200',
                    'model': 'RE200',
                    'status': 'connected',
                    'device_type': 'RangeExtender',
                    'location': 'Upstairs',
                    'ncli_num': 1,
                    'signal': 3,
                    'mac_24g': '60-00-00-00-00-F6',
                    'mac_5g': '60-00-00-00-00-F7',
                    'link_speed_24g': 144000,
                    'link_speed_5g': '867000',
                    'nclis': [
                        {'mac': 'E8-00-00-00-00-BE', 'name': 'laptop', 'ip': '192.168.1.20',
                         'connection_type': '5G', 'device_type': 'pc'},
                    ],
                },
            ],
        }

    def test_get_mesh_nodes_onemesh(self) -> None:
        topo = dumps(self._onemesh_topo_dict(), separators=(',', ':'))
        oids: list[str] = []

        class TPLinkMRClientTest(TPLinkMRClient):
            def req_act(self, acts):
                oid = acts[0].oid
                oids.append(oid)
                if oid == 'ONEMESH':
                    return '', {'enable': '1'}
                if oid == 'ONEMESH_RT':
                    return '', {}
                if oid == 'ONEMESH_TOPO':
                    # Single act row arrives as a dict from req_act / _merge_response.
                    return '', {'topo': topo}
                raise ClientError(oid)

        client = TPLinkMRClientTest('', '')
        nodes = client.get_mesh_nodes()

        self.assertEqual(oids, ['ONEMESH', 'ONEMESH_RT', 'ONEMESH_TOPO'])
        self.assertTrue(client._onemesh)
        self.assertFalse(client._onemesh_probe)
        self.assertEqual(len(nodes), 2)
        self.assertEqual(nodes[0].role, 'main_router')
        self.assertTrue(nodes[0].is_main_router)
        self.assertEqual(nodes[0].mesh_type, 'onemesh')
        self.assertEqual(nodes[0].macaddr, '24-00-00-00-00-18')
        self.assertEqual(nodes[0].client_num, 2)
        self.assertEqual(nodes[1].role, 'extender')
        self.assertEqual(nodes[1].macaddr, '60-00-00-00-00-F5')
        self.assertEqual(nodes[1].parent_macaddr, '24-00-00-00-00-18')
        self.assertEqual(nodes[1].client_num, 1)
        self.assertEqual(nodes[1].signal_level, 3)
        self.assertEqual(nodes[1].status, 'connected')
        self.assertEqual(nodes[1].location, 'Upstairs')

    def test_get_mesh_clients_onemesh(self) -> None:
        topo = dumps(self._onemesh_topo_dict(), separators=(',', ':'))
        oids: list[str] = []

        class TPLinkMRClientTest(TPLinkMRClient):
            def req_act(self, acts):
                oid = acts[0].oid
                oids.append(oid)
                if oid == 'ONEMESH':
                    return '', {'enable': '1'}
                if oid == 'ONEMESH_RT':
                    return '', {}
                if oid == 'ONEMESH_TOPO':
                    return '', {'topo': topo}
                raise ClientError(oid)

        client = TPLinkMRClientTest('', '')
        # Call clients first: must still probe with GET ONEMESH before SET.
        result = client.get_mesh_clients()

        self.assertEqual(oids[:3], ['ONEMESH', 'ONEMESH_RT', 'ONEMESH_TOPO'])
        self.assertEqual(len(result), 2)
        self.assertEqual(result[0].name, 'VR400')
        self.assertEqual(result[0].macaddr, '24-00-00-00-00-18')
        self.assertEqual(len(result[0].clients), 1)
        self.assertEqual(result[0].clients[0].hostname, 'phone')
        self.assertEqual(result[0].clients[0].connection_type, '2.4G')
        self.assertEqual(result[0].clients[0].guest, 'NON_GUEST')
        self.assertEqual(result[0].clients[0].device_type, 'phone')
        self.assertEqual(result[1].name, 'RE200')
        self.assertEqual(result[1].macaddr_24g, '60-00-00-00-00-F6')
        self.assertEqual(result[1].link_speed_24g, 144000)
        self.assertEqual(result[1].link_speed_5g, 867000)
        self.assertEqual(len(result[1].clients), 1)
        self.assertEqual(result[1].clients[0].connection_type, '5G')
        self.assertEqual(result[1].clients[0].device_type, 'pc')

    def test_get_mesh_nodes_onemesh_multiline_topo(self) -> None:
        topo = dumps(self._onemesh_topo_dict(), separators=(',', ':'))
        mid = len(topo) // 2
        part1 = topo[:mid]
        part2 = topo[mid:]

        class TPLinkMRClientTest(TPLinkMRClient):
            def req_act(self, acts):
                oid = acts[0].oid
                if oid == 'ONEMESH':
                    return '', {'enable': '1'}
                if oid == 'ONEMESH_RT':
                    return '', {}
                if oid == 'ONEMESH_TOPO':
                    return '', [{'topo': part1}, {'topo': part2}]
                raise ClientError(oid)

        client = TPLinkMRClientTest('', '')
        nodes = client.get_mesh_nodes()
        self.assertEqual(len(nodes), 2)
        self.assertEqual(nodes[0].name, 'VR400')
        self.assertEqual(nodes[1].name, 'RE200')

    def test_get_mesh_nodes_returns_empty_when_unsupported(self) -> None:
        oids: list[str] = []

        class TPLinkMRClientTest(TPLinkMRClient):
            def req_act(self, acts):
                oids.append(acts[0].oid)
                raise ClientError('unsupported')

        client = TPLinkMRClientTest('', '')
        self.assertEqual(client.get_mesh_nodes(), [])
        self.assertFalse(client._onemesh)
        self.assertEqual(oids, ['ONEMESH'])
        # Latched off: no further OID traffic.
        self.assertEqual(client.get_mesh_nodes(), [])
        self.assertEqual(client.get_mesh_clients(), [])
        self.assertEqual(oids, ['ONEMESH'])

    def test_get_mesh_clients_returns_empty_when_probe_empty(self) -> None:
        oids: list[str] = []

        class TPLinkMRClientTest(TPLinkMRClient):
            def req_act(self, acts):
                oids.append(acts[0].oid)
                if acts[0].oid == 'ONEMESH':
                    return '', []
                raise ClientError(acts[0].oid)

        client = TPLinkMRClientTest('', '')
        self.assertEqual(client.get_mesh_clients(), [])
        self.assertFalse(client._onemesh)
        self.assertEqual(oids, ['ONEMESH'])
        self.assertNotIn('ONEMESH_RT', oids)

    def test_get_mesh_topo_parse_error_latches_off(self) -> None:
        oids: list[str] = []

        class TPLinkMRClientTest(TPLinkMRClient):
            def req_act(self, acts):
                oid = acts[0].oid
                oids.append(oid)
                if oid == 'ONEMESH':
                    return '', {'enable': '1'}
                if oid == 'ONEMESH_RT':
                    return '', {}
                if oid == 'ONEMESH_TOPO':
                    return '', {'topo': 'not-json'}
                raise ClientError(oid)

        client = TPLinkMRClientTest('', '')
        self.assertEqual(client.get_mesh_nodes(), [])
        self.assertFalse(client._onemesh)
        self.assertEqual(oids, ['ONEMESH', 'ONEMESH_RT', 'ONEMESH_TOPO'])
        self.assertEqual(client.get_mesh_nodes(), [])
        self.assertEqual(oids, ['ONEMESH', 'ONEMESH_RT', 'ONEMESH_TOPO'])


if __name__ == '__main__':
    main()
