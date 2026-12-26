from unittest import main, TestCase
from unittest.mock import patch, Mock
from json import loads, dumps
from macaddress import EUI48
from ipaddress import IPv4Address
from requests.exceptions import ConnectTimeout, ConnectionError, ReadTimeout
from tplinkrouterc6u import (
    TPLinkDecoClient,
    Connection,
    Firmware,
    MeshNode,
    MeshApClients,
    MeshClient,
    Status,
    Device,
    IPv4Status,
    LTEStatus,
    ClientException,
    ClientError,
)


class TestTPLinkDecoClient(TestCase):

    def test_get_status(self) -> None:
        response_network = '''
{"result": {
    "wan": {
        "ip_info": {
            "mac": "44:e1:52:8c:40:36",
            "dns2": "0.0.0.0",
            "dns1": "192.168.1.1",
            "mask": "255.255.255.0",
            "gateway": "192.168.1.1",
            "ip": "192.168.1.11"
            },
        "dial_type": "dynamic_ip", "info": {}, "enable_auto_dns": true},
    "lan": {
        "ip_info": {
            "mac": "44:e1:52:8c:40:37",
            "mask": "255.255.255.0",
            "ip": "192.168.68.1"
    }}}, "error_code": 0}
'''
        response_performance = '{"result": {"mem_usage": 0.43, "cpu_usage": 0.1}, "error_code": 0}'
        response_wireless = '''
{"result": {
    "band5_1": {"backhaul": {"channel": 44},
        "guest": {"password": "dGVzdDExMQ==", "ssid": "dGVzdF9HdWVzdA==", "vlan_id": 591,
                    "enable": false, "need_set_vlan": false},
        "host": {"password": "dGVzdDExMQ==", "ssid": "dGVzdA==", "channel": 44,
        "enable": true, "mode": "11ac", "channel_width": "HT80", "enable_hide_ssid": false}}, "is_eg": false,
    "band2_4": {"backhaul": {"channel": 10},
        "guest": {"password": "dGVzdDExMQ==", "ssid": "dGVzdF9HdWVzdA==", "vlan_id": 591,
                    "enable": true, "need_set_vlan": false},
        "host": {"password": "dGVzdDExMQ==", "ssid": "dGVzdA==", "channel": 10, "enable": true, "mode": "11ng",
                    "channel_width": "HT40", "enable_hide_ssid": false}}}, "error_code": 0}
'''
        response_clients = '''
{"result": {"client_list": [
        {"mac": "cf:51:c9:04:e1:02", "up_speed": 17, "down_speed": 3, "wire_type": "wireless", "access_host": "1",
                "connection_type": "band5", "space_id": "1", "ip": "192.168.68.101", "client_mesh": true,
                "online": true, "name": "d2lyZWxlc3Mx", "enable_priority": false, "remain_time": 0,
                "owner_id": "", "client_type": "other", "interface": "main"},
        {"mac": "5f:f8:08:28:af:54", "up_speed": 3, "down_speed": 1, "wire_type": "wired", "access_host": "1",
                "connection_type": "wired", "space_id": "1", "ip": "192.168.68.100", "online": true, "name": "d2lyZWQx",
                "enable_priority": false, "remain_time": 0, "owner_id": "", "client_type": "other",
                "interface": "main"},
        {"mac": "92:28:a8:b7:d5:e6", "up_speed": 3, "down_speed": 1, "wire_type": "wireless", "access_host": "1",
                "connection_type": "band5", "space_id": "1", "ip": "192.168.68.102", "client_mesh": true,
                "online": false, "name": "d2lyZWxlc3My", "enable_priority": false, "remain_time": 0, "owner_id": "",
                "client_type": "other", "interface": "main"},
        {"mac": "6b:35:fe:21:a7:73", "up_speed": 3, "down_speed": 1, "wire_type": "wireless", "access_host": "1",
                "connection_type": "band2_4", "space_id": "1", "ip": "192.168.68.103", "online": true,
                "name": "d2lyZWxlc3Mz", "enable_priority": false, "remain_time": 0, "owner_id": "",
                "client_type": "other", "interface": "main"},
        {"mac": "19:90:f7:61:66:b2", "up_speed": 3, "down_speed": 1, "wire_type": "wireless", "access_host": "1",
                "connection_type": "band5", "space_id": "1", "ip": "192.168.68.104", "client_mesh": true,
                "online": true, "name": "d2lyZWxlc3M0", "enable_priority": false, "remain_time": 0, "owner_id": "",
                "client_type": "other", "interface": "guest"},
        {"mac": "", "up_speed": 3, "down_speed": 1, "wire_type": "wireless", "access_host": "1",
                "connection_type": "band2_4", "space_id": "1", "ip": "UNKNOWN", "client_mesh": true,
                "online": true, "name": "d2lyZWxlc3M1", "enable_priority": false, "remain_time": 0, "owner_id": "",
                "client_type": "other", "interface": "guest"}
]}, "error_code": 0}
'''

        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/network?form=wan_ipv4':
                    return loads(response_network)['result']
                elif path == 'admin/network?form=performance':
                    return loads(response_performance)['result']
                elif path == 'admin/wireless?form=wlan':
                    return loads(response_wireless)['result']
                elif path == 'admin/client?form=client_list':
                    return loads(response_clients)['result']

        client = TPLinkRouterTest('', '')
        status = client.get_status()

        self.assertIsInstance(status, Status)
        self.assertEqual(status.wan_macaddr, '44-E1-52-8C-40-36')
        self.assertEqual(status.lan_macaddr, '44-E1-52-8C-40-37')
        self.assertIsInstance(status.lan_macaddress, EUI48)
        self.assertEqual(status.wan_ipv4_addr, '192.168.1.11')
        self.assertEqual(status.lan_ipv4_addr, '192.168.68.1')
        self.assertEqual(status.wan_ipv4_gateway, '192.168.1.1')
        self.assertEqual(status.wired_total, 1)
        self.assertEqual(status.wifi_clients_total, 2)
        self.assertEqual(status.guest_clients_total, 2)
        self.assertEqual(status.iot_clients_total, None)
        self.assertEqual(status.clients_total, 5)
        self.assertEqual(status.guest_2g_enable, True)
        self.assertEqual(status.guest_5g_enable, False)
        self.assertEqual(status.guest_6g_enable, None)
        self.assertEqual(status.iot_2g_enable, None)
        self.assertEqual(status.iot_5g_enable, None)
        self.assertEqual(status.iot_6g_enable, None)
        self.assertEqual(status.wifi_2g_enable, True)
        self.assertEqual(status.wifi_5g_enable, True)
        self.assertEqual(status.wifi_6g_enable, None)
        self.assertEqual(status.wan_ipv4_uptime, None)
        self.assertEqual(status.mem_usage, 0.43)
        self.assertEqual(status.cpu_usage, 0.1)
        self.assertEqual(len(status.devices), 5)
        self.assertIsInstance(status.devices[0], Device)
        self.assertEqual(status.devices[0].type, Connection.HOST_5G)
        self.assertEqual(status.devices[0].macaddr, 'CF-51-C9-04-E1-02')
        self.assertIsInstance(status.devices[0].macaddress, EUI48)
        self.assertEqual(status.devices[0].ipaddr, '192.168.68.101')
        self.assertIsInstance(status.devices[0].ipaddress, IPv4Address)
        self.assertEqual(status.devices[0].hostname, 'wireless1')
        self.assertEqual(status.devices[0].packets_sent, None)
        self.assertEqual(status.devices[0].packets_received, None)
        self.assertIsInstance(status.devices[1], Device)
        self.assertEqual(status.devices[1].type, Connection.WIRED)
        self.assertEqual(status.devices[1].macaddr, '5F-F8-08-28-AF-54')
        self.assertEqual(status.devices[1].ipaddr, '192.168.68.100')
        self.assertEqual(status.devices[1].hostname, 'wired1')
        self.assertEqual(status.devices[1].packets_sent, None)
        self.assertEqual(status.devices[1].packets_received, None)
        self.assertIsInstance(status.devices[2], Device)
        self.assertEqual(status.devices[2].type, Connection.HOST_2G)
        self.assertEqual(status.devices[2].macaddr, '6B-35-FE-21-A7-73')
        self.assertEqual(status.devices[2].ipaddr, '192.168.68.103')
        self.assertEqual(status.devices[2].hostname, 'wireless3')
        self.assertEqual(status.devices[2].packets_sent, None)
        self.assertEqual(status.devices[2].packets_received, None)
        self.assertIsInstance(status.devices[3], Device)
        self.assertEqual(status.devices[3].type, Connection.GUEST_5G)
        self.assertEqual(status.devices[3].macaddr, '19-90-F7-61-66-B2')
        self.assertEqual(status.devices[3].ipaddr, '192.168.68.104')
        self.assertEqual(status.devices[3].hostname, 'wireless4')
        self.assertEqual(status.devices[3].packets_sent, None)
        self.assertEqual(status.devices[3].packets_received, None)
        self.assertIsInstance(status.devices[4], Device)
        self.assertEqual(status.devices[4].type, Connection.GUEST_2G)
        self.assertEqual(status.devices[4].macaddr, '00-00-00-00-00-00')
        self.assertEqual(status.devices[4].ipaddr, '0.0.0.0')
        self.assertEqual(status.devices[4].hostname, 'wireless5')
        self.assertEqual(status.devices[4].packets_sent, None)
        self.assertEqual(status.devices[4].packets_received, None)
        self.assertIsNone(status.devices[0].ap_name)

    def test_get_status_optional_wlan_and_performance_failures(self) -> None:
        # X50-5G intermittently fails form=wlan with a Lua dispatcher fault or a
        # connection reset (HA #458); performance is the same soft-optional class.
        # Clients and LAN identity must still come back so HA does not flip all
        # entities to unavailable for that poll.
        response_network = {
            'wan': {'ip_info': {'mac': '44:e1:52:8c:40:36', 'ip': '192.168.1.11',
                                'gateway': '192.168.1.1'}, 'dial_type': 'dynamic_ip'},
            'lan': {'ip_info': {'mac': '44:e1:52:8c:40:37', 'ip': '192.168.68.1'}},
        }
        response_clients = {'client_list': [
            {'mac': 'cf:51:c9:04:e1:02', 'up_speed': 1, 'down_speed': 1, 'wire_type': 'wired',
             'connection_type': 'wired', 'ip': '192.168.68.100', 'online': True,
             'name': 'd2lyZWQx', 'interface': 'main'},
        ]}
        cases = (
            (ClientError(
                "TplinkRouter - TPLinkDecoClient - An unknown response - Expecting value; "
                "Request admin/wireless?form=wlan - Response ... Decrypted response - "
                "Failed to execute call dispatcher target for entry '/admin/wireless'. "
                "The called action terminated with an exception: ?:0: attempt to index a nil value"),
             ClientError('performance failed')),
            (ConnectionError('Connection aborted.',
                             ConnectionResetError(104, 'Connection reset by peer')),
             ConnectionError('Connection reset')),
        )

        for wlan_error, perf_error in cases:
            with self.subTest(wlan=type(wlan_error).__name__):
                logger = Mock()

                class TPLinkRouterTest(TPLinkDecoClient):
                    def request(self, path: str, data: str,
                                ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                        if path == 'admin/network?form=wan_ipv4':
                            return response_network
                        if path == 'admin/network?form=performance':
                            raise perf_error
                        if path == 'admin/wireless?form=wlan':
                            raise wlan_error
                        if path == 'admin/client?form=client_list':
                            return response_clients
                        raise AssertionError(path)

                client = TPLinkRouterTest('', '', logger=logger)
                status = client.get_status()

                self.assertEqual(status.lan_macaddr, '44-E1-52-8C-40-37')
                self.assertEqual(status.wired_total, 1)
                self.assertEqual(len(status.devices), 1)
                self.assertIsNone(status.wifi_2g_enable)
                self.assertIsNone(status.guest_5g_enable)
                self.assertIsNone(status.cpu_usage)
                self.assertIsNone(status.mem_usage)
                self.assertEqual(logger.warning.call_count, 2)

    def test_get_status_iot(self) -> None:
        response_network = '''
{"result": {
    "wan": {
        "ip_info": {
            "mac": "44:e1:52:8c:40:36", "dns2": "0.0.0.0", "dns1": "0.0.0.0", "mask": "", "gateway": "", "ip": ""
            },
        "dial_type": "dynamic_ip", "info": {}, "enable_auto_dns": true},
    "lan": {
        "ip_info": {
            "mac": "44:e1:52:8c:40:37",
            "mask": "255.255.255.0",
            "ip": "192.168.68.1"
    }}}, "error_code": 0}
'''
        response_performance = '{"result": {"mem_usage": 0.43, "cpu_usage": 0.1}, "error_code": 0}'
        response_wireless = '''
{"result": {
    "band5_1": {"backhaul": {"channel": 44},
        "guest": {"password": "dGVzdDExMQ==", "ssid": "dGVzdF9HdWVzdA==", "vlan_id": 591,
                    "enable": false, "need_set_vlan": false},
        "host": {"password": "dGVzdDExMQ==", "ssid": "dGVzdA==", "channel": 44,
        "enable": false, "mode": "11ac", "channel_width": "HT80", "enable_hide_ssid": false}}, "is_eg": false,
    "band6": {"backhaul": {"channel": 37},
        "guest": {"password": "dGVzdDExMQ==", "ssid": "dGVzdF9HdWVzdA==", "vlan_id": 591,
                    "enable": false, "need_set_vlan": false},
        "host": {"password": "dGVzdDExMQ==", "ssid": "dGVzdA==", "channel": 44,
        "enable": true, "mode": "11ac", "channel_width": "HT80", "enable_hide_ssid": false}}, "is_eg": false,
    "band2_4": {"backhaul": {"channel": 10},
        "guest": {"password": "dGVzdDExMQ==", "ssid": "dGVzdF9HdWVzdA==", "vlan_id": 591,
                    "enable": true, "need_set_vlan": false},
        "host": {"password": "dGVzdDExMQ==", "ssid": "dGVzdA==", "channel": 10, "enable": true, "mode": "11ng",
                    "channel_width": "HT40", "enable_hide_ssid": false}}}, "error_code": 0}
'''
        response_clients = '''{"result": {"client_list": [
        {"mac": "cf:51:c9:04:e1:02", "up_speed": 17, "down_speed": 3, "wire_type": "wireless", "access_host": "1",
                "connection_type": "band5", "space_id": "1", "ip": "", "client_mesh": true,
                "online": true, "name": "d2lyZWxlc3Mx", "enable_priority": false, "remain_time": 0,
                "owner_id": "", "client_type": "other", "interface": "main"},
        {"mac": "5f:f8:08:28:af:54", "up_speed": 3, "down_speed": 1, "wire_type": "wireless", "access_host": "1",
                "connection_type": "band2_4", "space_id": "1", "ip": "192.168.68.100", "online": true,
                "name": "d2lyZWQx", "enable_priority": false, "remain_time": 0, "owner_id": "",
                "client_type": "iot_device", "interface": "iot"},
        {"mac": "5f:f8:08:28:af:55", "up_speed": 3, "down_speed": 1, "wire_type": "wireless", "access_host": "1",
                "connection_type": "band5", "space_id": "1", "ip": "192.168.68.101", "online": true,
                "name": "d2lyZWQx", "enable_priority": false, "remain_time": 0, "owner_id": "",
                "client_type": "iot_device", "interface": "iot"},
        {"mac": "5f:f8:08:28:af:56", "up_speed": 3, "down_speed": 1, "wire_type": "wireless", "access_host": "1",
                "connection_type": "band6", "space_id": "1", "ip": "192.168.68.102", "online": true,
                "name": "d2lyZWQx", "enable_priority": false, "remain_time": 0, "owner_id": "",
                "client_type": "iot_device", "interface": "iot"},
        {"mac": "5f:f8:08:28:af:57", "up_speed": 3, "down_speed": 1, "wire_type": "wireless", "access_host": "1",
                "space_id": "1", "ip": "192.168.68.103", "online": true, "name": "d2lyZWQx",
                "enable_priority": false, "remain_time": 0, "owner_id": "", "client_type": "iot_device"}
]}, "error_code": 0}
'''

        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/network?form=wan_ipv4':
                    return loads(response_network)['result']
                elif path == 'admin/network?form=performance':
                    return loads(response_performance)['result']
                elif path == 'admin/wireless?form=wlan':
                    return loads(response_wireless)['result']
                elif path == 'admin/client?form=client_list':
                    return loads(response_clients)['result']

        client = TPLinkRouterTest('', '')
        status = client.get_status()

        self.assertEqual(status.wired_total, 0)
        self.assertEqual(status.wifi_clients_total, 1)
        self.assertEqual(status.guest_clients_total, 0)
        self.assertEqual(status.iot_clients_total, 3)
        self.assertEqual(status.clients_total, 4)
        self.assertEqual(status.guest_2g_enable, True)
        self.assertEqual(status.guest_5g_enable, False)
        self.assertEqual(status.guest_6g_enable, False)
        self.assertEqual(status.iot_2g_enable, None)
        self.assertEqual(status.iot_5g_enable, None)
        self.assertEqual(status.iot_6g_enable, None)
        self.assertEqual(status.wifi_2g_enable, True)
        self.assertEqual(status.wifi_5g_enable, False)
        self.assertEqual(status.wifi_6g_enable, True)

        self.assertEqual(len(status.devices), 5)
        self.assertIsInstance(status.devices[0], Device)
        self.assertEqual(status.devices[0].type, Connection.HOST_5G)
        self.assertEqual(status.devices[0].macaddr, 'CF-51-C9-04-E1-02')
        self.assertEqual(status.devices[0].down_speed, 3)
        self.assertEqual(status.devices[0].up_speed, 17)
        self.assertIsInstance(status.devices[0].macaddress, EUI48)
        self.assertIsInstance(status.devices[1], Device)
        self.assertEqual(status.devices[1].type, Connection.IOT_2G)
        self.assertEqual(status.devices[1].macaddr, '5F-F8-08-28-AF-54')
        self.assertIsInstance(status.devices[2], Device)
        self.assertEqual(status.devices[2].type, Connection.IOT_5G)
        self.assertEqual(status.devices[2].macaddr, '5F-F8-08-28-AF-55')
        self.assertIsInstance(status.devices[3], Device)
        self.assertEqual(status.devices[3].type, Connection.IOT_6G)
        self.assertEqual(status.devices[3].macaddr, '5F-F8-08-28-AF-56')
        self.assertIsInstance(status.devices[4], Device)
        self.assertEqual(status.devices[4].type, Connection.UNKNOWN)
        self.assertEqual(status.devices[4].macaddr, '5F-F8-08-28-AF-57')

    def test_get_status_no_internet(self) -> None:
        response_network = '''
{"result": {
    "wan": {
        "ip_info": {
            "mac": "44:e1:52:8c:40:36", "dns2": "0.0.0.0", "dns1": "0.0.0.0", "mask": "", "gateway": "", "ip": ""
            },
        "dial_type": "dynamic_ip", "info": {}, "enable_auto_dns": true},
    "lan": {
        "ip_info": {
            "mac": "44:e1:52:8c:40:37",
            "mask": "255.255.255.0",
            "ip": "192.168.68.1"
    }}}, "error_code": 0}
'''
        response_performance = '{"result": {"mem_usage": 0.43, "cpu_usage": 0.1}, "error_code": 0}'
        response_wireless = '''
{"result": {
    "band5_1": {"backhaul": {"channel": 44},
        "guest": {"password": "dGVzdDExMQ==", "ssid": "dGVzdF9HdWVzdA==", "vlan_id": 591,
                    "enable": false, "need_set_vlan": false},
        "host": {"password": "dGVzdDExMQ==", "ssid": "dGVzdA==", "channel": 44,
        "enable": true, "mode": "11ac", "channel_width": "HT80", "enable_hide_ssid": false}}, "is_eg": false,
    "band2_4": {"backhaul": {"channel": 10},
        "guest": {"password": "dGVzdDExMQ==", "ssid": "dGVzdF9HdWVzdA==", "vlan_id": 591,
                    "enable": true, "need_set_vlan": false},
        "host": {"password": "dGVzdDExMQ==", "ssid": "dGVzdA==", "channel": 10, "enable": true, "mode": "11ng",
                    "channel_width": "HT40", "enable_hide_ssid": false}}}, "error_code": 0}
'''
        response_clients = '{"result": {"client_list": []}, "error_code": 0}'

        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/network?form=wan_ipv4':
                    return loads(response_network)['result']
                elif path == 'admin/network?form=performance':
                    return loads(response_performance)['result']
                elif path == 'admin/wireless?form=wlan':
                    return loads(response_wireless)['result']
                elif path == 'admin/client?form=client_list':
                    return loads(response_clients)['result']

        client = TPLinkRouterTest('', '')
        status = client.get_status()

        self.assertIsInstance(status, Status)
        self.assertEqual(status.wan_macaddr, '44-E1-52-8C-40-36')
        self.assertEqual(status.lan_macaddr, '44-E1-52-8C-40-37')
        self.assertIsInstance(status.lan_macaddress, EUI48)
        self.assertEqual(status.wan_ipv4_addr, None)
        self.assertEqual(status.lan_ipv4_addr, '192.168.68.1')
        self.assertEqual(status.wan_ipv4_gateway, None)
        self.assertEqual(status.wired_total, 0)
        self.assertEqual(status.wifi_clients_total, 0)
        self.assertEqual(status.guest_clients_total, 0)
        self.assertEqual(status.clients_total, 0)
        self.assertEqual(len(status.devices), 0)

    def test_get_ipv4_status(self) -> None:
        response_network = '''
        {"result": {
            "wan": {
                "ip_info": {
                    "mac": "44:e1:52:8c:40:36",
                    "dns2": "0.0.0.0",
                    "dns1": "192.168.1.1",
                    "mask": "255.255.255.0",
                    "gateway": "192.168.1.1",
                    "ip": "192.168.1.11"
                    },
                "dial_type": "dynamic_ip", "info": {}, "enable_auto_dns": true},
            "lan": {
                "ip_info": {
                    "mac": "44:e1:52:8c:40:37",
                    "mask": "255.255.255.0",
                    "ip": "192.168.68.1"
            }}}, "error_code": 0}
        '''

        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/network?form=wan_ipv4':
                    return loads(response_network)['result']

        client = TPLinkRouterTest('', '')
        result = client.get_ipv4_status()

        self.assertIsInstance(result, IPv4Status)
        self.assertEqual(result.wan_macaddr, '44-E1-52-8C-40-36')
        self.assertEqual(result.wan_ipv4_ipaddr, '192.168.1.11')
        self.assertEqual(result.wan_ipv4_gateway, '192.168.1.1')
        self.assertEqual(result.wan_ipv4_conntype, 'dynamic_ip')
        self.assertEqual(result.wan_ipv4_netmask, '255.255.255.0')
        self.assertEqual(result.wan_ipv4_pridns, '192.168.1.1')
        self.assertEqual(result.wan_ipv4_snddns, '0.0.0.0')
        self.assertEqual(result.lan_macaddr, '44-E1-52-8C-40-37')
        self.assertEqual(result.lan_ipv4_ipaddr, '192.168.68.1')
        self.assertEqual(result.lan_ipv4_netmask, '255.255.255.0')
        self.assertEqual(result.lan_ipv4_dhcp_enable, False)
        self.assertEqual(result.remote, None)

    def test_get_ipv4_status_empty(self) -> None:
        response_network = '{"result": {}, "error_code": 0}'

        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/network?form=wan_ipv4':
                    return loads(response_network)['result']

        client = TPLinkRouterTest('', '')
        result = client.get_ipv4_status()

        self.assertIsInstance(result, IPv4Status)
        self.assertEqual(result.wan_macaddr, '00-00-00-00-00-00')
        self.assertEqual(result.wan_ipv4_ipaddr, None)
        self.assertEqual(result.wan_ipv4_gateway, None)
        self.assertEqual(result.wan_ipv4_conntype, '')
        self.assertEqual(result.wan_ipv4_netmask, None)
        self.assertEqual(result.wan_ipv4_pridns, '0.0.0.0')
        self.assertEqual(result.wan_ipv4_snddns, '0.0.0.0')
        self.assertEqual(result.lan_macaddr, '00-00-00-00-00-00')
        self.assertEqual(result.lan_ipv4_ipaddr, '0.0.0.0')
        self.assertEqual(result.lan_ipv4_netmask, '0.0.0.0')
        self.assertEqual(result.lan_ipv4_dhcp_enable, False)
        self.assertEqual(result.remote, None)

    def test_get_ipv4_status_no_internet(self) -> None:
        response_network = '''
{"result": {
    "wan": {
        "ip_info": {
            "mac": "44:e1:52:8c:40:36", "dns2": "0.0.0.0", "dns1": "0.0.0.0", "mask": "", "gateway": "", "ip": ""
            },
        "dial_type": "dynamic_ip", "info": {}, "enable_auto_dns": true},
    "lan": {
        "ip_info": {
            "mac": "44:e1:52:8c:40:37",
            "mask": "255.255.255.0",
            "ip": "192.168.68.1"
    }}}, "error_code": 0}
'''

        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/network?form=wan_ipv4':
                    return loads(response_network)['result']

        client = TPLinkRouterTest('', '')
        result = client.get_ipv4_status()

        self.assertIsInstance(result, IPv4Status)
        self.assertEqual(result.wan_macaddr, '44-E1-52-8C-40-36')
        self.assertEqual(result.wan_ipv4_ipaddr, None)
        self.assertEqual(result.wan_ipv4_gateway, None)
        self.assertEqual(result.wan_ipv4_conntype, 'dynamic_ip')
        self.assertEqual(result.wan_ipv4_netmask, None)
        self.assertEqual(result.wan_ipv4_pridns, '0.0.0.0')
        self.assertEqual(result.wan_ipv4_snddns, '0.0.0.0')
        self.assertEqual(result.lan_macaddr, '44-E1-52-8C-40-37')
        self.assertEqual(result.lan_ipv4_ipaddr, '192.168.68.1')
        self.assertEqual(result.lan_ipv4_netmask, '255.255.255.0')
        self.assertEqual(result.lan_ipv4_dhcp_enable, False)
        self.assertEqual(result.remote, None)

    def test_get_firmware(self) -> None:
        response_firmware = '''
{"result": {"device_list": [
        {"nand_flash": false, "hardware_ver": "2.0", "bssid_sta_2g": "",
        "software_ver": "1.6.1 Build 20231227 Rel. 80438", "role": "master", "bssid_sta_5g": "",
        "inet_status": "online", "nickname": "bedroom", "oversized_firmware": false, "bssid_5g": "6b:3a:9b:93:f4:15",
        "set_gateway_support": true, "inet_error_msg": "well", "group_status": "connected", "mac": "84:a0:d0:37:c7:44",
        "bssid_2g": "5c:c6:06:e7:87:d9", "support_plc": false, "oem_id": "fdfgdfgdgdfgdfg",
        "signal_level": {"band5": "0", "band2_4": "0"}, "product_level": 100, "device_ip": "192.168.68.1",
        "device_model": "M4R", "hw_id": "fgtrhxg43rgsdgbfdgbf", "device_type": "HOMEWIFISYSTEM"}]},
"error_code": 0}
    '''
        response_firmware = loads(response_firmware)

        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/device?form=device_list':
                    return response_firmware['result']

        client = TPLinkRouterTest('', '')
        result = client.get_firmware()

        self.assertIsInstance(result, Firmware)
        self.assertEqual(result.hardware_version, '2.0')
        self.assertEqual(result.model, 'M4R')
        self.assertEqual(result.firmware_version, '1.6.1 Build 20231227 Rel. 80438')

    def test_get_firmware_two_devices(self) -> None:
        response_firmware = '''
{"result": {"device_list": [{"nand_flash": false, "owner_transfer": true, "previous": "2d:a9:80:57:f9:05",
        "device_ip": "192.168.68.250", "bssid_2g": "ab:e4:7e:33:04:a6", "parent_device_id": "gdfgdfgdfgdfg",
        "software_ver": "1.5.49", "role": "slave", "bssid_sta_5g": "91:4d:4e:b4:8a:fd",
        "hardware_ver": "5", "device_id": "ssdfsfsdfsdfsdf", "product_level": 100, "inet_status": "online",
        "nickname": "kitchen", "bssid_5g": "8e:79:41:b5:66:df", "connection_type": ["band2_4", "band5"],
        "set_gateway_support": true, "inet_error_msg": "well", "group_status": "connected", "mac": "2b:19:b1:0a:90:d4",
        "bssid_sta_2g": "be:e1:db:01:4b:ab", "support_plc": false, "oem_id": "fdhfdghfhggfh",
        "signal_level": {"band2_4": "3", "band5": "2"}, "device_model": "model", "oversized_firmware": false,
        "speed_get_support": true, "hw_id": "ergsdfgsrgdfg", "device_type": "HOMEWIFISYSTEM"},
        {"nand_flash": false, "hardware_ver": "2.0", "bssid_sta_2g": "", "software_ver": "1.6.1 Build 20231227",
        "role": "master", "bssid_sta_5g": "", "previous": "", "inet_status": "online", "nickname": "bedroom",
        "oversized_firmware": false, "bssid_5g": "1e:ec:fd:7f:a0:e0", "set_gateway_support": true,
        "inet_error_msg": "well", "group_status": "connected", "mac": "3b:50:c9:c5:c1:a2",
        "bssid_2g": "d7:bb:67:b0:f6:a7", "support_plc": false, "oem_id": "hfghfhfhfhgfhfgh",
        "signal_level": {"band5": "0", "band2_4": "0"}, "product_level": 100, "device_ip": "192.168.68.1",
        "device_model": "M4R", "hw_id": "jhfjhtyjghjfghj", "device_type": "HOMEWIFISYSTEM"}]}, "error_code": 0}
        '''
        response_firmware = loads(response_firmware)

        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/device?form=device_list':
                    return response_firmware['result']

        client = TPLinkRouterTest('', '')
        result = client.get_firmware()

        self.assertIsInstance(result, Firmware)
        self.assertEqual(result.hardware_version, '2.0')
        self.assertEqual(result.model, 'M4R')
        self.assertEqual(result.firmware_version, '1.6.1 Build 20231227')

    def test_set_wifi(self) -> None:
        check_url = ''
        check_data = ''

        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                nonlocal check_url, check_data
                check_url = path
                check_data = data

        client = TPLinkRouterTest('', '')
        result = client.set_wifi(Connection.HOST_2G, False)
        self.assertIsNone(result)
        self.assertEqual(check_url, 'admin/wireless?form=wlan')
        self.assertEqual(check_data, '{"operation": "write", "params": {"band2_4": {"host": {"enable": false}}}}')
        client.set_wifi(Connection.HOST_2G, True)
        self.assertEqual(check_data, '{"operation": "write", "params": {"band2_4": {"host": {"enable": true}}}}')
        client.set_wifi(Connection.HOST_5G, True)
        self.assertEqual(check_data, '{"operation": "write", "params": {"band5_1": {"host": {"enable": true}}}}')
        client.set_wifi(Connection.GUEST_2G, True)
        self.assertEqual(check_data, '{"operation": "write", "params": {"band2_4": {"guest": {"enable": true}}}}')
        client.set_wifi(Connection.GUEST_5G, True)
        self.assertEqual(check_data, '{"operation": "write", "params": {"band5_1": {"guest": {"enable": true}}}}')
        client.set_wifi(Connection.HOST_6G, True)
        self.assertEqual(check_data, '{"operation": "write", "params": {"band6": {"host": {"enable": true}}}}')
        client.set_wifi(Connection.GUEST_6G, True)
        self.assertEqual(check_data, '{"operation": "write", "params": {"band6": {"guest": {"enable": true}}}}')

        for wifi in (Connection.IOT_2G, Connection.IOT_5G, Connection.IOT_6G,
                     Connection.HOST_MLO, Connection.HOST_MLO_2G, Connection.HOST_MLO_5G,
                     Connection.HOST_MLO_6G, Connection.WIRED, Connection.UNKNOWN):
            with self.subTest(wifi=wifi):
                check_data = ''
                with self.assertRaises(ClientException):
                    client.set_wifi(wifi, True)
                self.assertEqual(check_data, '')

    def test_reboot_fetches_device_list(self) -> None:
        response = loads('''
{"result": {"device_list": [
        {"role": "master", "mac": "84:a0:d0:37:c7:44", "device_model": "M4R",
         "hardware_ver": "2.0", "software_ver": "1.6.1"}]},
"error_code": 0}
        ''')
        check_url = ''
        check_data = ''
        calls = []

        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                nonlocal check_url, check_data
                calls.append(path)
                if path == 'admin/device?form=device_list':
                    return response['result']
                check_url = path
                check_data = data

        client = TPLinkRouterTest('', '')
        result = client.reboot()
        self.assertIsNone(result)
        self.assertEqual(calls, ['admin/device?form=device_list', 'admin/device?form=system'])
        self.assertEqual(check_url, 'admin/device?form=system')
        self.assertEqual(check_data,
                         '{"operation": "reboot", "params": {"mac_list": [{"mac": "84:a0:d0:37:c7:44"}]}}')

    def test_get_lte_status(self) -> None:
        response_internet = '''
{"result": {
    "mobile_cpe": {
        "sim_number": "",
        "signal_strength": 60,
        "rsrp": -91,
        "snr": 7.2,
        "rssi": -83,
        "sim_status": "ready",
        "dial_status": "connected",
        "profile_name": "T3JhbmdlIEludGVybmV0",
        "data_usage": 75714784,
        "rsrq": -9,
        "inet_status": "online",
        "downlink_rate": 5680,
        "limit_mode": "data_flow",
        "uplink_rate": 1080,
        "network_type": "lte_plus"
    }
}, "error_code": 0}
'''

        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/network?form=internet':
                    return loads(response_internet)['result']

        client = TPLinkRouterTest('', '')
        result = client.get_lte_status()

        self.assertIsInstance(result, LTEStatus)
        self.assertEqual(result.enable, 1)
        self.assertEqual(result.connect_status, 1)
        self.assertEqual(result.network_type, 7)
        self.assertEqual(result.network_type_info, '4G+ LTE')
        self.assertEqual(result.sim_status, 3)
        self.assertEqual(result.sim_status_info, 'SIM card prepared.')
        self.assertEqual(result.total_statistics, 75714784)
        self.assertEqual(result.cur_rx_speed, 5680)
        self.assertEqual(result.cur_tx_speed, 1080)
        self.assertEqual(result.sig_level, 2)
        self.assertEqual(result.rsrp, -91)
        self.assertEqual(result.rsrq, -9)
        self.assertEqual(result.snr, 72)
        self.assertEqual(result.isp_name, 'Orange Internet')
        self.assertIsNone(result.sms_unread_count)

    def test_get_lte_status_disconnected(self) -> None:
        response_internet = '''
{"result": {
    "mobile_cpe": {
        "sim_number": "",
        "signal_strength": 0,
        "rsrp": 0,
        "snr": 0,
        "rssi": 0,
        "sim_status": "absent",
        "dial_status": "disconnected",
        "profile_name": "",
        "data_usage": 0,
        "rsrq": 0,
        "inet_status": "offline",
        "downlink_rate": 0,
        "limit_mode": "data_flow",
        "uplink_rate": 0,
        "network_type": ""
    }
}, "error_code": 0}
'''

        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/network?form=internet':
                    return loads(response_internet)['result']

        client = TPLinkRouterTest('', '')
        result = client.get_lte_status()

        self.assertIsInstance(result, LTEStatus)
        self.assertEqual(result.enable, 0)
        self.assertEqual(result.connect_status, 0)
        self.assertEqual(result.network_type, 0)
        self.assertEqual(result.network_type_info, 'No Service')
        self.assertEqual(result.sim_status, 1)
        self.assertEqual(result.sim_status_info, 'No SIM card detected.')
        self.assertEqual(result.sig_level, 0)
        self.assertIsNone(result.isp_name)

    def test_get_lte_status_5g_nr(self) -> None:
        response_internet = '''
{"result": {
    "mobile_cpe": {
        "signal_strength": 80,
        "rsrp": -75,
        "snr": 15.5,
        "sim_status": "ready",
        "dial_status": "connected",
        "profile_name": "VGVzdA==",
        "data_usage": 1000000,
        "rsrq": -5,
        "downlink_rate": 50000,
        "uplink_rate": 10000,
        "network_type": "5g_nr"
    }
}, "error_code": 0}
'''

        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/network?form=internet':
                    return loads(response_internet)['result']

        client = TPLinkRouterTest('', '')
        result = client.get_lte_status()

        self.assertIsInstance(result, LTEStatus)
        self.assertEqual(result.network_type, 8)
        self.assertEqual(result.network_type_info, '5G NR')
        self.assertEqual(result.sig_level, 3)
        self.assertEqual(result.snr, 155)
        self.assertEqual(result.isp_name, 'Test')

    def test_get_status_cellular(self) -> None:
        response_network = '''
{"result": {
    "wan": {
        "mobile_cpe": {
            "mac": "44:e1:52:8c:40:36",
            "dns2": "8.8.4.4",
            "dns1": "8.8.8.8",
            "mask": "255.255.255.0",
            "gateway": "10.0.0.1",
            "ip": "10.184.250.250"
        },
        "dial_type": "lte", "info": {}, "enable_auto_dns": true},
    "lan": {
        "ip_info": {
            "mac": "44:e1:52:8c:40:37",
            "mask": "255.255.255.0",
            "ip": "192.168.68.1"
    }}}, "error_code": 0}
'''
        response_performance = '{"result": {"mem_usage": 0.43, "cpu_usage": 0.1}, "error_code": 0}'
        response_wireless = '''
{"result": {
    "band5_1": {"backhaul": {"channel": 44},
        "guest": {"enable": false},
        "host": {"enable": true}}, "is_eg": false,
    "band2_4": {"backhaul": {"channel": 10},
        "guest": {"enable": true},
        "host": {"enable": true}}}, "error_code": 0}
'''
        response_clients = '{"result": {"client_list": []}, "error_code": 0}'

        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/network?form=wan_ipv4':
                    return loads(response_network)['result']
                elif path == 'admin/network?form=performance':
                    return loads(response_performance)['result']
                elif path == 'admin/wireless?form=wlan':
                    return loads(response_wireless)['result']
                elif path == 'admin/client?form=client_list':
                    return loads(response_clients)['result']

        client = TPLinkRouterTest('', '')
        status = client.get_status()

        self.assertIsInstance(status, Status)
        self.assertEqual(status.wan_macaddr, '44-E1-52-8C-40-36')
        self.assertEqual(status.wan_ipv4_addr, '10.184.250.250')
        self.assertEqual(status.wan_ipv4_gateway, '10.0.0.1')
        self.assertEqual(status.conn_type, 'lte')
        self.assertEqual(status.lan_macaddr, '44-E1-52-8C-40-37')
        self.assertEqual(status.lan_ipv4_addr, '192.168.68.1')

    def test_get_ipv4_status_cellular(self) -> None:
        response_network = '''
{"result": {
    "wan": {
        "mobile_cpe": {
            "mac": "44:e1:52:8c:40:36",
            "dns2": "8.8.4.4",
            "dns1": "8.8.8.8",
            "mask": "255.255.255.0",
            "gateway": "10.0.0.1",
            "ip": "10.184.250.250"
        },
        "dial_type": "lte", "info": {}, "enable_auto_dns": true},
    "lan": {
        "ip_info": {
            "mac": "44:e1:52:8c:40:37",
            "mask": "255.255.255.0",
            "ip": "192.168.68.1"
    }}}, "error_code": 0}
'''

        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/network?form=wan_ipv4':
                    return loads(response_network)['result']

        client = TPLinkRouterTest('', '')
        result = client.get_ipv4_status()

        self.assertIsInstance(result, IPv4Status)
        self.assertEqual(result.wan_macaddr, '44-E1-52-8C-40-36')
        self.assertEqual(result.wan_ipv4_ipaddr, '10.184.250.250')
        self.assertEqual(result.wan_ipv4_gateway, '10.0.0.1')
        self.assertEqual(result.wan_ipv4_conntype, 'lte')
        self.assertEqual(result.wan_ipv4_netmask, '255.255.255.0')
        self.assertEqual(result.wan_ipv4_pridns, '8.8.8.8')
        self.assertEqual(result.wan_ipv4_snddns, '8.8.4.4')
        self.assertEqual(result.lan_macaddr, '44-E1-52-8C-40-37')
        self.assertEqual(result.lan_ipv4_ipaddr, '192.168.68.1')
        self.assertEqual(result.lan_ipv4_netmask, '255.255.255.0')

    def test_get_mesh_nodes(self) -> None:
        # Captured from a 3-unit Deco X50 mesh on firmware
        # 1.8.0 Build 25102213 Rel. 43970. Note the master carries no
        # signal_strength / rx_rate_list / tx_rate_list / previous: it has
        # no backhaul uplink of its own.
        response = loads('''
{"result": {"device_list": [
        {"role": "slave", "nickname": "Kids", "device_ip": "192.168.71.250",
        "mac": "F0-09-0D-FA-29-84", "device_model": "X50", "hardware_ver": "1.0",
        "software_ver": "1.8.0 Build 25102213 Rel. 43970", "inet_status": "online",
        "group_status": "connected", "previous": "F0-09-0D-FA-29-7C", "port_count": 3,
        "signal_strength": {"band5": -50, "band2_4": -37},
        "rx_rate_list": {"band5": 960, "band2_4": 412},
        "tx_rate_list": {"band5": 1297, "band2_4": 258},
        "device_type": "HOMEWIFISYSTEM"},
        {"role": "master", "nickname": "Living Room", "device_ip": "192.168.68.1",
        "mac": "F0-09-0D-FA-29-7C", "device_model": "X50", "hardware_ver": "1.0",
        "software_ver": "1.8.0 Build 25102213 Rel. 43970", "inet_status": "online",
        "group_status": "connected", "previous": "",
        "signal_level": {"band5": "0", "band2_4": "0"},
        "device_type": "HOMEWIFISYSTEM"}]},
"error_code": 0}
        ''')

        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/device?form=device_list':
                    return response['result']

        client = TPLinkRouterTest('', '')
        result = client.get_mesh_nodes()

        self.assertEqual(len(result), 2)
        for node in result:
            self.assertIsInstance(node, MeshNode)

        slave, master = result

        self.assertEqual(slave.name, 'Kids')
        self.assertEqual(slave.role, 'slave')
        self.assertFalse(slave.is_main_router)
        self.assertEqual(slave.macaddr, 'F0-09-0D-FA-29-84')
        self.assertIsInstance(slave.macaddress, EUI48)
        self.assertEqual(slave.ipaddr, '192.168.71.250')
        self.assertIsInstance(slave.ipaddress, IPv4Address)
        self.assertEqual(slave.model, 'X50')
        self.assertEqual(slave.hardware_version, '1.0')
        self.assertEqual(slave.firmware_version, '1.8.0 Build 25102213 Rel. 43970')
        self.assertEqual(slave.internet_status, 'online')
        self.assertEqual(slave.group_status, 'connected')
        self.assertEqual(slave.status, 'connected')
        self.assertEqual(slave.signal_2g, -37)
        self.assertEqual(slave.signal_5g, -50)
        self.assertEqual(slave.rx_rate_2g, 412)
        self.assertEqual(slave.rx_rate_5g, 960)
        self.assertEqual(slave.tx_rate_2g, 258)
        self.assertEqual(slave.tx_rate_5g, 1297)
        self.assertEqual(slave.parent_macaddr, 'F0-09-0D-FA-29-7C')
        self.assertEqual(slave.wired_ports, 3)

        self.assertEqual(master.name, 'Living Room')
        self.assertTrue(master.is_main_router)
        self.assertEqual(master.ipaddr, '192.168.68.1')
        self.assertEqual(master.status, 'connected')
        # No uplink of its own, so no backhaul metrics and no parent.
        self.assertIsNone(master.signal_2g)
        self.assertIsNone(master.signal_5g)
        self.assertIsNone(master.rx_rate_5g)
        self.assertIsNone(master.tx_rate_5g)
        self.assertIsNone(master.parent_macaddr)
        self.assertIsNone(master.parent_macaddress)
        self.assertIsNone(master.wired_ports)

    def test_get_mesh_nodes_fetches_fresh_device_list(self) -> None:
        """Consumers poll this; reusing the list get_firmware() cached would freeze every metric."""
        def device_list(signal_5g: int) -> dict:
            return {'device_list': [
                {'role': 'master', 'nickname': 'Living Room', 'mac': 'F0-09-0D-FA-29-7C', 'device_model': 'X50',
                 'hardware_ver': '1.0', 'software_ver': '1.8.0 Build 25102213 Rel. 43970', 'previous': ''},
                {'role': 'slave', 'nickname': 'Kids', 'mac': 'F0-09-0D-FA-29-84', 'device_model': 'X50',
                 'previous': 'F0-09-0D-FA-29-7C', 'signal_strength': {'band5': signal_5g}},
            ]}

        responses = iter([device_list(-47), device_list(-49)])
        calls = []

        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                calls.append(path)
                if path == 'admin/device?form=device_list':
                    return next(responses)

        client = TPLinkRouterTest('', '')
        client.get_firmware()
        kids = next(node for node in client.get_mesh_nodes() if node.name == 'Kids')

        self.assertEqual(calls, ['admin/device?form=device_list'] * 2)
        self.assertEqual(kids.signal_5g, -49)

    def test_get_mesh_nodes_refetches_on_every_call(self) -> None:
        """Two consecutive polls must each hit the API; no firmware call in between."""
        def device_list(signal_5g: int) -> dict:
            return {'device_list': [
                {'role': 'master', 'nickname': 'Living Room', 'mac': 'F0-09-0D-FA-29-7C', 'device_model': 'X50',
                 'hardware_ver': '1.0', 'software_ver': '1.8.0 Build 25102213 Rel. 43970', 'previous': ''},
                {'role': 'slave', 'nickname': 'Kids', 'mac': 'F0-09-0D-FA-29-84', 'device_model': 'X50',
                 'previous': 'F0-09-0D-FA-29-7C', 'signal_strength': {'band5': signal_5g}},
            ]}

        responses = iter([device_list(-47), device_list(-49)])
        calls = []

        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                calls.append(path)
                if path == 'admin/device?form=device_list':
                    return next(responses)

        client = TPLinkRouterTest('', '')
        first = next(node for node in client.get_mesh_nodes() if node.name == 'Kids')
        second = next(node for node in client.get_mesh_nodes() if node.name == 'Kids')

        self.assertEqual(calls, ['admin/device?form=device_list'] * 2)
        self.assertEqual(first.signal_5g, -47)
        self.assertEqual(second.signal_5g, -49)

    def test_get_status_keeps_default_client_list(self) -> None:
        """Per-node client_list stays on get_mesh_clients(); status must not pay N extra requests."""
        calls = []

        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                calls.append((path, loads(data) if data else None))
                if path == 'admin/network?form=wan_ipv4':
                    return {
                        'wan': {'ip_info': {'mac': '44:e1:52:8c:40:36', 'ip': '192.168.1.11',
                                            'gateway': '192.168.1.1'}, 'dial_type': 'dynamic_ip'},
                        'lan': {'ip_info': {'mac': '44:e1:52:8c:40:37', 'ip': '192.168.68.1'}},
                    }
                if path == 'admin/network?form=performance':
                    return {'mem_usage': 0.43, 'cpu_usage': 0.1}
                if path == 'admin/wireless?form=wlan':
                    return {'band2_4': {'host': {'enable': True}, 'guest': {'enable': False}},
                            'band5_1': {'host': {'enable': True}, 'guest': {'enable': False}}}
                if path == 'admin/client?form=client_list':
                    return {'client_list': [
                        {'mac': 'cf:51:c9:04:e1:02', 'ip': '192.168.68.101', 'name': 'd2lyZWxlc3Mx',
                         'online': True, 'wire_type': 'wireless', 'connection_type': 'band5',
                         'interface': 'main'},
                    ]}
                raise AssertionError(path)

        client = TPLinkRouterTest('', '')
        status = client.get_status()

        client_list_calls = [payload for path, payload in calls if path == 'admin/client?form=client_list']
        self.assertEqual(client_list_calls, [{'operation': 'read', 'params': {'device_mac': 'default'}}])
        self.assertNotIn('admin/device?form=device_list', [path for path, _ in calls])
        self.assertIsNone(status.devices[0].ap_name)

    def test_get_mesh_clients(self) -> None:
        device_list = {'device_list': [
            {'role': 'master', 'nickname': 'Living Room', 'mac': 'F0-09-0D-FA-29-7C'},
            {'role': 'slave', 'nickname': 'Kids', 'mac': 'F0-09-0D-FA-29-84'},
            {'role': 'slave', 'nickname': 'no-mac-skipped'},
        ]}
        clients_by_mac = {
            'F0-09-0D-FA-29-7C': {'client_list': [
                {'mac': 'cf:51:c9:04:e1:02', 'ip': '192.168.68.101', 'name': 'd2lyZWxlc3Mx',
                 'online': True, 'wire_type': 'wireless', 'connection_type': 'band5',
                 'interface': 'main', 'client_type': 'phone'},
                {'mac': '5f:f8:08:28:af:54', 'ip': '192.168.68.100', 'name': 'd2lyZWQx',
                 'online': True, 'wire_type': 'wired', 'connection_type': 'wired',
                 'interface': 'main'},
                {'mac': '92:28:a8:b7:d5:e6', 'ip': '192.168.68.102', 'name': 'd2lyZWxlc3My',
                 'online': False, 'wire_type': 'wireless', 'connection_type': 'band5',
                 'interface': 'main'},
                {'name': 'missing-mac-skipped', 'online': True},
            ]},
            'F0-09-0D-FA-29-84': {'client_list': [
                {'mac': '19:90:f7:61:66:b2', 'ip': '192.168.68.104', 'name': 'd2lyZWxlc3M0',
                 'online': True, 'wire_type': 'wireless', 'connection_type': 'band5',
                 'interface': 'guest'},
            ]},
        }
        requested_macs = []

        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/device?form=device_list':
                    return device_list
                if path == 'admin/client?form=client_list':
                    mac = loads(data)['params']['device_mac']
                    requested_macs.append(mac)
                    return clients_by_mac[mac]
                raise AssertionError(path)

        client = TPLinkRouterTest('', '')
        result = client.get_mesh_clients()

        self.assertEqual(requested_macs, ['F0-09-0D-FA-29-7C', 'F0-09-0D-FA-29-84'])
        self.assertEqual(len(result), 2)
        self.assertIsInstance(result[0], MeshApClients)
        self.assertEqual(result[0].name, 'Living Room')
        self.assertEqual(result[0].macaddr, 'F0-09-0D-FA-29-7C')
        self.assertEqual(len(result[0].clients), 2)
        self.assertIsInstance(result[0].clients[0], MeshClient)
        self.assertEqual(result[0].clients[0].macaddr, 'CF-51-C9-04-E1-02')
        self.assertEqual(result[0].clients[0].hostname, 'wireless1')
        self.assertEqual(result[0].clients[0].ipaddr, '192.168.68.101')
        self.assertEqual(result[0].clients[0].connection_type, 'band5')
        self.assertEqual(result[0].clients[0].guest, 'main')
        self.assertEqual(result[0].clients[0].device_type, 'phone')
        self.assertFalse(result[0].clients[0].is_wired)
        self.assertIsNone(result[0].clients[0].signal)
        self.assertEqual(result[0].clients[1].macaddr, '5F-F8-08-28-AF-54')
        self.assertTrue(result[0].clients[1].is_wired)
        self.assertEqual(result[1].name, 'Kids')
        self.assertEqual(len(result[1].clients), 1)
        self.assertEqual(result[1].clients[0].hostname, 'wireless4')
        self.assertEqual(result[1].clients[0].guest, 'guest')
        self.assertFalse(result[1].clients[0].is_wired)

    def test_get_mesh_clients_skips_failed_node(self) -> None:
        """A failing per-node client_list must not abort get_mesh_clients."""
        device_list = {'device_list': [
            {'role': 'master', 'nickname': 'Living Room', 'mac': 'F0-09-0D-FA-29-7C'},
            {'role': 'slave', 'nickname': 'Kids', 'mac': 'F0-09-0D-FA-29-84'},
        ]}

        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/device?form=device_list':
                    return device_list
                if path == 'admin/client?form=client_list':
                    mac = loads(data)['params']['device_mac']
                    if mac == 'F0-09-0D-FA-29-7C':
                        raise ClientError('client_list failed')
                    return {'client_list': [
                        {'mac': '19:90:f7:61:66:b2', 'ip': '192.168.68.104', 'name': 'd2lyZWxlc3M0',
                         'online': True, 'wire_type': 'wireless', 'connection_type': 'band5',
                         'interface': 'guest'},
                    ]}
                raise AssertionError(path)

        client = TPLinkRouterTest('', '')
        result = client.get_mesh_clients()

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].name, 'Kids')
        self.assertEqual(result[0].clients[0].macaddr, '19-90-F7-61-66-B2')

    def test_get_mesh_clients_device_list_error_propagates(self) -> None:
        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/device?form=device_list':
                    raise ClientError('device_list failed')
                raise AssertionError(path)

        client = TPLinkRouterTest('', '')
        with self.assertRaises(ClientError):
            client.get_mesh_clients()

    def test_get_mesh_clients_empty_device_list(self) -> None:
        class TPLinkRouterTest(TPLinkDecoClient):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/device?form=device_list':
                    return {'device_list': []}
                raise AssertionError(path)

        self.assertEqual(TPLinkRouterTest('', '').get_mesh_clients(), [])

    def test_reboot_mesh_node_absent(self) -> None:
        # EasyMesh-only write: method lives on TplinkBaseRouter, not AbstractRouter.
        # Deco mesh units reboot through reboot() + mac_list instead.
        client = TPLinkDecoClient('http://192.168.0.1', 'pwd')

        with self.assertRaises(AttributeError):
            client.reboot_mesh_node('5C-E9-31-27-C4-46')

    def test_default_timeout_is_60(self) -> None:
        client = TPLinkDecoClient('http://192.168.0.1', 'pwd')
        self.assertEqual(client.timeout, 60)

    @patch('tplinkrouterc6u.client.deco.sleep')
    def test_retry_request_retries_read_timeout(self, mock_sleep: Mock) -> None:
        client = TPLinkDecoClient('http://192.168.0.1', 'pwd')
        attempts = {'count': 0}

        def flaky():
            attempts['count'] += 1
            if attempts['count'] < 3:
                raise ReadTimeout('read timed out')
            return 'ok'

        self.assertEqual(client._retry_request(flaky), 'ok')
        self.assertEqual(attempts['count'], 3)
        self.assertEqual(mock_sleep.call_count, 2)
        mock_sleep.assert_any_call(2)
        mock_sleep.assert_any_call(4)

    @patch('tplinkrouterc6u.client.deco.sleep')
    def test_retry_request_retries_connect_timeout(self, mock_sleep: Mock) -> None:
        client = TPLinkDecoClient('http://192.168.0.1', 'pwd')
        attempts = {'count': 0}

        def flaky():
            attempts['count'] += 1
            if attempts['count'] < 2:
                raise ConnectTimeout('connect timed out')
            return 'ok'

        self.assertEqual(client._retry_request(flaky), 'ok')
        self.assertEqual(attempts['count'], 2)
        mock_sleep.assert_called_once_with(2)

    @patch('tplinkrouterc6u.client.deco.sleep')
    def test_authorize_timeout_hint_after_retries(self, mock_sleep: Mock) -> None:
        client = TPLinkDecoClient('http://192.168.0.1', 'pwd')
        with patch.object(client, '_authorize_fresh', side_effect=ReadTimeout('hung login')):
            with self.assertRaises(ClientException) as ctx:
                client.authorize()
        self.assertIn('authorize timed out after retries', str(ctx.exception))
        self.assertIn('reboot', str(ctx.exception).lower())
        self.assertEqual(mock_sleep.call_count, 2)

    @patch('tplinkrouterc6u.client.deco.sleep')
    def test_authorize_resets_session_each_attempt(self, mock_sleep: Mock) -> None:
        client = TPLinkDecoClient('http://192.168.0.1', 'pwd')
        client._logged = True
        client._stok = 'stale'
        client._sysauth = 'stale'
        client._pwdNN = 'stale'
        client._seq = 'stale'
        resets = []

        def authorize_fresh_tracking():
            client._reset_session()
            resets.append((client._logged, client._stok, client._pwdNN, client._seq))
            raise ReadTimeout('hung login')

        with patch.object(client, '_authorize_fresh', side_effect=authorize_fresh_tracking):
            with self.assertRaises(ClientException):
                client.authorize()

        self.assertEqual(len(resets), 3)
        for state in resets:
            self.assertEqual(state, (False, '', '', ''))

    def test_request_reauths_after_client_error(self) -> None:
        from tplinkrouterc6u.client.c6u import TplinkRequest

        calls = {'request': 0, 'authorize': 0}
        client = TPLinkDecoClient('http://192.168.0.1', 'pwd')
        client._logged = True
        client._stok = 'old'
        client._sysauth = 'old'

        def fake_super_request(self, path, data, ignore_response=False, ignore_errors=False):
            calls['request'] += 1
            if calls['request'] == 1:
                raise ClientError('session evicted')
            return {'ok': True}

        def fake_authorize():
            calls['authorize'] += 1
            client._logged = True
            client._stok = 'new'
            client._sysauth = 'new'

        with patch.object(TplinkRequest, 'request', fake_super_request):
            with patch.object(client, 'authorize', side_effect=fake_authorize):
                result = client._request_with_reauth(
                    'admin/network?form=performance', dumps({'operation': 'read'}))

        self.assertEqual(result, {'ok': True})
        self.assertEqual(calls['request'], 2)
        self.assertEqual(calls['authorize'], 1)


if __name__ == '__main__':
    main()
