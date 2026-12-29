from unittest import main, TestCase
from json import dumps, loads
from datetime import datetime
from macaddress import EUI48
from ipaddress import IPv4Address
from requests.exceptions import ConnectionError as RequestsConnectionError, Timeout
from tplinkrouterc6u import (
    TPLinkEXClient,
    TPLinkEXClientGCM,
    TPLinkEXClientGCMOAEP,
    Connection,
    Firmware,
    Status,
    DSLStatus,
    LTEStatus,
    Device,
    IPv4Reservation,
    IPv4DHCPLease,
    IPv4Status,
    ClientException,
    ClientError,
    VPNStatus,
    VPN,
    SMS,
    ServingCell,
)
from tplinkrouterc6u.common.encryption import EncryptionWrapperMRGCMOAEP
from tplinkrouterc6u.provider import TplinkRouterProvider


class TestTPLinkEXClient(TestCase):
    def test_firmware(self) -> None:
        response = ('{"data":{"hardwareVersion":"EX511 v2.0 00000000","modelName":"EX511",'
                    '"softwareVersion":"0.7.0 3.0.0 v607e.0 Build 240930 Rel.11206n","stack":"0,0,0,0,0,0"},'
                    '"operation":"go","oid":"DEV2_DEV_INFO","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            self._token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                return 200, response

        client = TPLinkEXClientTest('', '')
        result = client.get_firmware()

        self.assertIsInstance(result, Firmware)
        self.assertEqual(result.hardware_version, 'EX511 v2.0 00000000')
        self.assertEqual(result.model, 'EX511')
        self.assertEqual(result.firmware_version, '0.7.0 3.0.0 v607e.0 Build 240930 Rel.11206n')

    def test_get_status_with_5G(self) -> None:

        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.4.1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        DEV2_ADT_WAN = ('{"data":[{"enable":"1","MACAddr":"BF-75-44-4C-DC-9E","connIPv4Address":"192.168.30.55",'
                        '"connIPv4Gateway":"192.168.30.1","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                        '"oid":"DEV2_ADT_WAN","success":true}')
        DEV2_ADT_WIFI_COMMON = ('{"data":[{"primaryEnable":"1","guestEnable":"0","stack":"1,0,0,0,0,0"},'
                                '{"primaryEnable":"0","guestEnable":"1","stack":"2,0,0,0,0,0"}],"operation":"gl",'
                                '"oid":"DEV2_ADT_WIFI_COMMON","success":true}')
        DEV2_HOST_ENTRY = ('{"data":[{"active":"1","X_TP_LanConnType":"0","physAddress":"66-E2-02-BD-B5-1B",'
                           '"IPAddress":"192.168.30.10","hostName":"host1","stack":"1,0,0,0,0,0"},'
                           '{"active":"1","X_TP_LanConnType":"1","physAddress":"F4-A3-86-2D-41-B5",'
                           '"IPAddress":"192.168.30.11","hostName":"host2","stack":"2,0,0,0,0,0"}],"operation":"gl",'
                           '"oid":"DEV2_HOST_ENTRY","success":true}')
        DEV2_MEM_STATUS = ('{"data":{"total":"192780","free":"78400","stack":"0,0,0,0,0,0"},"operation":"go",'
                           '"oid":"DEV2_MEM_STATUS","success":true}')
        DEV2_PROC_STATUS = ('{"data":{"CPUUsage":"47","stack":"0,0,0,0,0,0"},"operation":"go",'
                            '"oid":"DEV2_PROC_STATUS","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            self._token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                elif 'DEV2_ADT_WAN' in data_str:
                    return 200, DEV2_ADT_WAN
                elif 'DEV2_ADT_WIFI_COMMON' in data_str:
                    return 200, DEV2_ADT_WIFI_COMMON
                elif 'DEV2_HOST_ENTRY' in data_str:
                    return 200, DEV2_HOST_ENTRY
                elif 'DEV2_MEM_STATUS' in data_str:
                    return 200, DEV2_MEM_STATUS
                elif 'DEV2_PROC_STATUS' in data_str:
                    return 200, DEV2_PROC_STATUS
                raise ClientException()

        client = TPLinkEXClientTest('', '')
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
        self.assertGreaterEqual(status.mem_usage, 0)
        self.assertLessEqual(status.mem_usage, 1)
        self.assertGreaterEqual(status.cpu_usage, 0)
        self.assertLessEqual(status.cpu_usage, 1)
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
        self.assertEqual(status.devices[1].type, Connection.HOST_2G)
        self.assertEqual(status.devices[1].macaddr, 'F4-A3-86-2D-41-B5')
        self.assertIsInstance(status.devices[1].macaddress, EUI48)
        self.assertEqual(status.devices[1].ipaddr, '192.168.30.11')
        self.assertIsInstance(status.devices[1].ipaddress, IPv4Address)
        self.assertEqual(status.devices[1].hostname, 'host2')
        self.assertEqual(status.devices[1].packets_sent, None)  # TODO
        self.assertEqual(status.devices[1].packets_received, None)  # TODO

    def test_get_status(self) -> None:

        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.4.1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        DEV2_ADT_WAN = ('{"data":[{"enable":"1","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                        '"oid":"DEV2_ADT_WAN","success":true}')
        DEV2_ADT_WIFI_COMMON = ('{"data":[{"primaryEnable":"1","guestEnable":"0","stack":"1,0,0,0,0,0"},'
                                '{"primaryEnable":"0","guestEnable":"1","stack":"2,0,0,0,0,0"}],"operation":"gl",'
                                '"oid":"DEV2_ADT_WIFI_COMMON","success":true}')
        DEV2_HOST_ENTRY = ('{"data":[{"active":"1","X_TP_LanConnType":"0","physAddress":"66-E2-02-BD-B5-1B",'
                           '"IPAddress":"192.168.30.10","hostName":"host1","stack":"1,0,0,0,0,0"},'
                           '{"active":"1","X_TP_LanConnType":"1","physAddress":"F4-A3-86-2D-41-B5",'
                           '"IPAddress":"192.168.30.11","hostName":"host2","stack":"2,0,0,0,0,0"}],"operation":"gl",'
                           '"oid":"DEV2_HOST_ENTRY","success":true}')
        DEV2_MEM_STATUS = ('{"data":{"total":"192780","free":"78400","stack":"0,0,0,0,0,0"},"operation":"go",'
                           '"oid":"DEV2_MEM_STATUS","success":true}')
        DEV2_PROC_STATUS = ('{"data":{"CPUUsage":"47","stack":"0,0,0,0,0,0"},"operation":"go",'
                            '"oid":"DEV2_PROC_STATUS","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            self._token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                elif 'DEV2_ADT_WAN' in data_str:
                    return 200, DEV2_ADT_WAN
                elif 'DEV2_ADT_WIFI_COMMON' in data_str:
                    return 200, DEV2_ADT_WIFI_COMMON
                elif 'DEV2_HOST_ENTRY' in data_str:
                    return 200, DEV2_HOST_ENTRY
                elif 'DEV2_MEM_STATUS' in data_str:
                    return 200, DEV2_MEM_STATUS
                elif 'DEV2_PROC_STATUS' in data_str:
                    return 200, DEV2_PROC_STATUS
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        status = client.get_status()

        self.assertIsInstance(status, Status)
        self.assertEqual(status.wan_macaddr, None)
        self.assertEqual(status.lan_macaddr, 'A0-28-84-DE-DD-5C')
        self.assertIsInstance(status.lan_macaddress, EUI48)
        self.assertEqual(status.wan_ipv4_addr, None)
        self.assertEqual(status.lan_ipv4_addr, '192.168.4.1')
        self.assertEqual(status.wan_ipv4_gateway, None)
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
        self.assertGreaterEqual(status.mem_usage, 0)
        self.assertLessEqual(status.mem_usage, 1)
        self.assertGreaterEqual(status.cpu_usage, 0)
        self.assertLessEqual(status.cpu_usage, 1)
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
        self.assertEqual(status.devices[1].type, Connection.HOST_2G)
        self.assertEqual(status.devices[1].macaddr, 'F4-A3-86-2D-41-B5')
        self.assertIsInstance(status.devices[1].macaddress, EUI48)
        self.assertEqual(status.devices[1].ipaddr, '192.168.30.11')
        self.assertIsInstance(status.devices[1].ipaddress, IPv4Address)
        self.assertEqual(status.devices[1].hostname, 'host2')
        self.assertEqual(status.devices[1].packets_sent, None)  # TODO
        self.assertEqual(status.devices[1].packets_received, None)  # TODO

    def test_get_status_easymesh_fallback_VX231v(self) -> None:
        # VX231v 231.0.25 as EasyMesh controller: DEV2_ADT_LAN and DEV2_HOST_ENTRY answer success without
        # data, the router and its clients are only listed in the EasyMesh tables
        DEV2_WIFI_APDEV = ('{"data":[{"X_TP_IPAddress":"192.168.1.1","MACAddress":"7C:F1:7E:55:3A:DD",'
                           '"X_TP_HostName":"VX231v_3ADD","stack":"1,0,0,0,0,0"}],'
                           '"operation":"gl","oid":"DEV2_WIFI_APDEV","success":true}')
        DEV2_ADT_WIFI_COMMON = ('{"data":[{"primaryEnable":"1","stack":"1,0,0,0,0,0"},'
                                '{"primaryEnable":"1","stack":"2,0,0,0,0,0"}],"operation":"gl",'
                                '"oid":"DEV2_ADT_WIFI_COMMON","success":true}')
        EMPTY = '{"success":true, "errorcode":0}'
        DEV2_WIFI_APDEV_ASSOCDEV = (
            '{"data":[{"X_TP_HostName":"plug","X_TP_IPAddress":"192.168.1.102","MACAddress":"28:37:2F:2E:F8:FC",'
            '"operatingStandard":"n","active":"1","stack":"1,1,1,2,0,0"},'
            '{"X_TP_HostName":"phone","X_TP_IPAddress":"192.168.1.100","MACAddress":"B6:3A:3A:1D:57:9C",'
            '"operatingStandard":"ax","active":"1","lastDataDownlinkRate":"866000",'
            '"lastDataUplinkRate":"433000","stack":"1,2,1,1,0,0"},'
            '{"X_TP_HostName":"Mac","MACAddress":"02:11:47:BE:EE:7E",'
            '"operatingStandard":"ax","active":"0","lastDataDownlinkRate":"999000","stack":"1,2,1,3,0,0"}],'
            '"operation":"gl","oid":"DEV2_WIFI_APDEV_ASSOCDEV","success":true}')
        DEV2_WIFI_APDEV_ETHASSOCDEV = (
            '{"data":[{"X_TP_HostName":"Unknown","IPAddress":"192.168.1.135","MACAddress":"00:1E:06:49:04:61",'
            '"active":"1","interfaceType":"Ethernet","associationTime":"2020-01-01T00:00:00Z",'
            '"stack":"1,1,0,0,0,0"}],'
            '"operation":"gl","oid":"DEV2_WIFI_APDEV_ETHASSOCDEV","success":true}')
        requested = []

        class TPLinkEXClientTest(TPLinkEXClient):
            self._token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                requested.append(data_str)
                if '"DEV2_WIFI_APDEV"' in data_str:
                    return 200, DEV2_WIFI_APDEV
                elif 'DEV2_ADT_WIFI_COMMON' in data_str:
                    return 200, DEV2_ADT_WIFI_COMMON
                elif 'DEV2_WIFI_APDEV_ASSOCDEV' in data_str:
                    return 200, DEV2_WIFI_APDEV_ASSOCDEV
                elif 'DEV2_WIFI_APDEV_ETHASSOCDEV' in data_str:
                    return 200, DEV2_WIFI_APDEV_ETHASSOCDEV
                return 200, EMPTY

        client = TPLinkEXClientTest('', '')
        status = client.get_status()

        self.assertEqual(status.lan_macaddr, '7C-F1-7E-55-3A-DD')
        self.assertEqual(status.lan_ipv4_addr, '192.168.1.1')
        self.assertEqual(len(status.devices), 3)
        self.assertEqual(status.devices[0].type, Connection.HOST_2G)
        self.assertEqual(status.devices[0].macaddr, '28-37-2F-2E-F8-FC')
        self.assertEqual(status.devices[0].ipaddr, '192.168.1.102')
        self.assertEqual(status.devices[0].hostname, 'plug')
        self.assertEqual(status.devices[1].type, Connection.HOST_5G)
        self.assertEqual(status.devices[1].macaddr, 'B6-3A-3A-1D-57-9C')
        self.assertEqual(status.devices[1].hostname, 'phone')
        self.assertEqual(status.devices[2].type, Connection.WIRED)
        self.assertEqual(status.devices[2].macaddr, '00-1E-06-49-04-61')
        self.assertEqual(status.devices[2].ipaddr, '192.168.1.135')
        self.assertEqual(status.wired_total, 1)
        self.assertEqual(status.wifi_clients_total, 2)
        self.assertEqual(status.clients_total, 3)
        self.assertTrue(client._easymesh_assoc_support)
        # Rates and wired online time come from the EasyMesh rows already read in this poll.
        self.assertIsNone(status.devices[0].tx_rate)
        self.assertEqual(status.devices[1].tx_rate, 866000)
        self.assertEqual(status.devices[1].rx_rate, 433000)
        self.assertGreater(status.devices[2].online_time, 100_000_000)
        self.assertEqual(sum(1 for r in requested if r and 'DEV2_WIFI_APDEV_ASSOCDEV' in r), 1)
        self.assertEqual(sum(1 for r in requested if r and 'DEV2_WIFI_APDEV_ETHASSOCDEV' in r), 1)
        self.assertEqual(sum(1 for r in requested if r and 'DEV2_ADT_WIFI_CLIENT' in r), 1)

    def test_get_status_host_entry_skips_easymesh(self) -> None:
        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.4.1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        DEV2_HOST_ENTRY = ('{"data":[{"active":"1","X_TP_LanConnType":"0","physAddress":"66-E2-02-BD-B5-1B",'
                           '"IPAddress":"192.168.30.10","hostName":"host1","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                           '"oid":"DEV2_HOST_ENTRY","success":true}')
        requested = []

        class TPLinkEXClientTest(TPLinkEXClient):
            self._token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                requested.append(data_str)
                if method == 'GET' or not data_str:
                    # page-ACL may GET status.htm when MEM/PROC are empty; that is unrelated to EasyMesh
                    return 200, ''
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                elif 'DEV2_HOST_ENTRY' in data_str:
                    return 200, DEV2_HOST_ENTRY
                return 200, '{"success":true, "errorcode":0}'

        client = TPLinkEXClientTest('', '')
        status = client.get_status()

        self.assertEqual(len(status.devices), 1)
        # The EasyMesh client-list path (both assoc tables in one request) and the controller
        # OID must stay unused when the host table is populated. The optional per-client
        # metrics probe may query single assoc objects; it never adds devices.
        self.assertFalse(any(r and 'DEV2_WIFI_APDEV_ASSOCDEV' in r and 'DEV2_WIFI_APDEV_ETHASSOCDEV' in r
                             for r in requested))
        self.assertFalse(any(r and '"DEV2_WIFI_APDEV"' in r for r in requested))

    @staticmethod
    def _hx510_client(host_entry: str, replies: dict, requested: list):
        class TPLinkEXClientTest(TPLinkEXClient):
            _token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                requested.append(data_str)
                if method == 'GET' or not data_str:
                    return 200, ''
                for oid, reply in replies.items():
                    if '"{}"'.format(oid) in data_str:
                        if isinstance(reply, Exception):
                            raise reply
                        return 200, reply
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.4.1",'
                                 '"stack":"1,0,0,0,0,0"}],"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
                if 'DEV2_HOST_ENTRY' in data_str:
                    return 200, host_entry
                return 200, '{"success":true, "errorcode":0}'

        return TPLinkEXClientTest('', '')

    HX510_HOST_ENTRY = (
        '{"data":[{"active":"1","X_TP_LanConnType":"1","physAddress":"AA-BB-CC-00-00-01",'
        '"IPAddress":"192.168.1.10","hostName":"phone","stack":"1,0,0,0,0,0"},'
        '{"active":"1","X_TP_LanConnType":"0","physAddress":"AA-BB-CC-00-00-02",'
        '"IPAddress":"192.168.1.11","hostName":"pc","stack":"1,0,0,0,0,0"}],'
        '"operation":"gl","oid":"DEV2_HOST_ENTRY","success":true}')
    HX510_WIFI_CLIENT = (
        '{"data":[{"MACAddress":"AA:BB:CC:00:00:01","signalStrength":"-53","packetsSent":"100",'
        '"packetsReceived":"200","stack":"1,0,0,0,0,0"}],"operation":"gl","oid":"DEV2_ADT_WIFI_CLIENT","success":true}')
    HX510_ASSOC = (
        '{"data":[{"MACAddress":"AA:BB:CC:00:00:01","lastDataDownlinkRate":"866000",'
        '"lastDataUplinkRate":"433000","active":"1","stack":"1,2,1,1,0,0"}],"operation":"gl",'
        '"oid":"DEV2_WIFI_APDEV_ASSOCDEV","success":true}')
    HX510_ETH = (
        '{"data":[{"MACAddress":"AA:BB:CC:00:00:02","downSpeed":"10","upSpeed":"20","bytesSent":"1000",'
        '"bytesReceived":"2000","packetsSent":"5","packetReceived":"6","associationTime":"2020-01-01T00:00:00+00:00",'
        '"active":"1","stack":"1,0,0,0,0,0"}],"operation":"gl","oid":"DEV2_WIFI_APDEV_ETHASSOCDEV","success":true}')

    def test_get_status_host_entry_fills_client_metrics(self) -> None:
        requested = []
        client = self._hx510_client(self.HX510_HOST_ENTRY, {
            'DEV2_ADT_WIFI_CLIENT': self.HX510_WIFI_CLIENT,
            'DEV2_WIFI_APDEV_ASSOCDEV': self.HX510_ASSOC,
            'DEV2_WIFI_APDEV_ETHASSOCDEV': self.HX510_ETH,
        }, requested)

        status = client.get_status()

        self.assertEqual(len(status.devices), 2)
        wifi = [d for d in status.devices if d.hostname == 'phone'][0]
        wired = [d for d in status.devices if d.hostname == 'pc'][0]
        self.assertEqual(wifi.signal, -53)
        self.assertEqual(wifi.packets_sent, 100)
        self.assertEqual(wifi.packets_received, 200)
        self.assertEqual(wifi.tx_rate, 866000)
        self.assertEqual(wifi.rx_rate, 433000)
        self.assertIsNone(wifi.online_time)
        self.assertGreater(wired.online_time, 100_000_000)
        # shared wired counters and speeds are not mapped onto a single client
        self.assertIsNone(wired.down_speed)
        self.assertIsNone(wired.up_speed)
        self.assertIsNone(wired.packets_sent)
        self.assertIsNone(wired.packets_received)
        self.assertIsNone(wired.traffic_usage)
        self.assertFalse(any(r and 'DEV2_WIFI_APDEV_ASSOCDEV' in r and 'DEV2_WIFI_APDEV_ETHASSOCDEV' in r
                             for r in requested))

    def test_get_status_client_metrics_empty_list_does_not_latch_off(self) -> None:
        empty = '{{"data":[],"operation":"gl","oid":"{}","success":true}}'
        replies = {
            'DEV2_ADT_WIFI_CLIENT': empty.format('DEV2_ADT_WIFI_CLIENT'),
            'DEV2_WIFI_APDEV_ASSOCDEV': empty.format('DEV2_WIFI_APDEV_ASSOCDEV'),
            'DEV2_WIFI_APDEV_ETHASSOCDEV': empty.format('DEV2_WIFI_APDEV_ETHASSOCDEV'),
        }
        requested = []
        client = self._hx510_client(self.HX510_HOST_ENTRY, replies, requested)

        client.get_status()
        self.assertTrue(client._client_wifi_stats_support)
        self.assertTrue(client._client_wifi_rates_support)
        self.assertTrue(client._client_eth_stats_support)

        replies.update({
            'DEV2_ADT_WIFI_CLIENT': self.HX510_WIFI_CLIENT,
            'DEV2_WIFI_APDEV_ASSOCDEV': self.HX510_ASSOC,
            'DEV2_WIFI_APDEV_ETHASSOCDEV': self.HX510_ETH,
        })
        status = client.get_status()

        wifi = [d for d in status.devices if d.hostname == 'phone'][0]
        self.assertEqual(wifi.signal, -53)
        self.assertEqual(wifi.tx_rate, 866000)

    def test_get_status_client_metrics_exception_latches_off(self) -> None:
        replies = {
            'DEV2_ADT_WIFI_CLIENT': Exception('boom'),
            'DEV2_WIFI_APDEV_ASSOCDEV': self.HX510_ASSOC,
            'DEV2_WIFI_APDEV_ETHASSOCDEV': self.HX510_ETH,
        }
        requested = []
        client = self._hx510_client(self.HX510_HOST_ENTRY, replies, requested)

        status = client.get_status()
        self.assertFalse(client._client_wifi_stats_support)
        self.assertEqual(len(status.devices), 2)
        phone = [d for d in status.devices if d.hostname == 'phone'][0]
        self.assertIsNone(phone.signal)
        # A missing Wi-Fi stats OID must not drop rates from the association tables.
        self.assertEqual(phone.tx_rate, 866000)

        requested.clear()
        client.get_status()
        self.assertFalse(any(r and 'DEV2_ADT_WIFI_CLIENT' in r for r in requested))

    def test_get_status_client_metrics_missing_data_latches_off(self) -> None:
        requested = []
        client = self._hx510_client(self.HX510_HOST_ENTRY, {}, requested)

        status = client.get_status()
        self.assertEqual(len(status.devices), 2)
        self.assertFalse(client._client_wifi_stats_support)
        self.assertFalse(client._client_wifi_rates_support)
        self.assertFalse(client._client_eth_stats_support)

        requested.clear()
        client.get_status()
        self.assertFalse(any(r and ('DEV2_ADT_WIFI_CLIENT' in r or 'DEV2_WIFI_APDEV' in r) for r in requested))

    def _hx510_page_gated_client(self, state: dict):
        """HX510 0.19.0: DEV2_ADT_WIFI_CLIENT answers only after main/wirelessStat.htm was opened."""
        host_entry, wifi, assoc, eth = (self.HX510_HOST_ENTRY, self.HX510_WIFI_CLIENT,
                                        self.HX510_ASSOC, self.HX510_ETH)

        class TPLinkEXClientTest(TPLinkEXClient):
            _token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if method == 'GET':
                    state.setdefault('pages', []).append(url)
                    if url.endswith('wirelessStat.htm'):
                        if state.get('page_timeout'):
                            raise Timeout('page timeout')
                        if state.get('page_status'):
                            return state['page_status'], ''
                        state['open'] = True
                    return 200, ''
                if not data_str:
                    raise ClientException()
                if '"DEV2_ADT_WIFI_CLIENT"' in data_str:
                    if state.get('direct') or (state.get('open') and not state.get('degraded')):
                        return 200, wifi
                    return 200, '{"success":true, "errorcode":0}'
                if '"DEV2_WIFI_APDEV_ASSOCDEV"' in data_str:
                    return 200, assoc
                if '"DEV2_WIFI_APDEV_ETHASSOCDEV"' in data_str:
                    return 200, eth
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.4.1",'
                                 '"stack":"1,0,0,0,0,0"}],"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
                if 'DEV2_HOST_ENTRY' in data_str:
                    return 200, host_entry
                return 200, '{"success":true, "errorcode":0}'

        return TPLinkEXClientTest('', '')

    def test_get_status_wifi_stats_need_wireless_stat_page(self) -> None:
        state = {}
        client = self._hx510_page_gated_client(state)

        status = client.get_status()

        wifi = [d for d in status.devices if d.hostname == 'phone'][0]
        self.assertEqual(wifi.signal, -53)
        self.assertEqual(wifi.packets_sent, 100)
        self.assertEqual(wifi.packets_received, 200)
        # rates still come from the association table
        self.assertEqual(wifi.tx_rate, 866000)
        self.assertTrue(client._client_wifi_stats_support)
        self.assertTrue(any(u.endswith('main/wirelessStat.htm') for u in state['pages']))
        self.assertTrue(state['pages'][-1].endswith('main/networkMap.htm'))

    def test_get_status_wifi_stats_skip_page_when_data_present(self) -> None:
        state = {'direct': True}
        client = self._hx510_page_gated_client(state)

        status = client.get_status()

        wifi = [d for d in status.devices if d.hostname == 'phone'][0]
        self.assertEqual(wifi.signal, -53)
        self.assertFalse(any(u.endswith('wirelessStat.htm') for u in state.get('pages', [])))

    def test_get_status_wifi_stats_page_retry_not_latched_after_it_worked(self) -> None:
        state = {}
        client = self._hx510_page_gated_client(state)
        client.get_status()

        state['open'] = False
        state['degraded'] = True
        status = client.get_status()
        phone = [d for d in status.devices if d.hostname == 'phone'][0]
        self.assertIsNone(phone.signal)
        self.assertTrue(client._client_wifi_stats_support)

        state['degraded'] = False
        status = client.get_status()
        phone = [d for d in status.devices if d.hostname == 'phone'][0]
        self.assertEqual(phone.signal, -53)

    def test_get_status_wifi_stats_page_never_helps_latches_off(self) -> None:
        state = {'degraded': True}
        client = self._hx510_page_gated_client(state)

        client.get_status()
        self.assertFalse(client._client_wifi_stats_support)
        state['pages'].clear()
        client.get_status()
        self.assertFalse(any(u.endswith('wirelessStat.htm') for u in state['pages']))

    def test_get_status_wifi_stats_page_http_5xx_does_not_latch_off(self) -> None:
        state = {'page_status': 503}
        client = self._hx510_page_gated_client(state)

        status = client.get_status()
        phone = [d for d in status.devices if d.hostname == 'phone'][0]
        self.assertIsNone(phone.signal)
        self.assertTrue(client._client_wifi_stats_support)
        self.assertEqual(phone.tx_rate, 866000)

        state['page_status'] = None
        status = client.get_status()
        phone = [d for d in status.devices if d.hostname == 'phone'][0]
        self.assertEqual(phone.signal, -53)

        state['open'] = False
        state['page_status'] = 503
        status = client.get_status()
        phone = [d for d in status.devices if d.hostname == 'phone'][0]
        self.assertIsNone(phone.signal)
        self.assertTrue(client._client_wifi_stats_support)

        state['page_status'] = None
        status = client.get_status()
        phone = [d for d in status.devices if d.hostname == 'phone'][0]
        self.assertEqual(phone.signal, -53)

    def test_get_status_wifi_stats_page_timeout_does_not_latch_off(self) -> None:
        state = {'page_timeout': True}
        client = self._hx510_page_gated_client(state)

        status = client.get_status()
        phone = [d for d in status.devices if d.hostname == 'phone'][0]
        self.assertIsNone(phone.signal)
        self.assertTrue(client._client_wifi_stats_support)

        state['page_timeout'] = False
        status = client.get_status()
        phone = [d for d in status.devices if d.hostname == 'phone'][0]
        self.assertEqual(phone.signal, -53)

        state['open'] = False
        state['page_timeout'] = True
        status = client.get_status()
        self.assertTrue(client._client_wifi_stats_support)
        state['page_timeout'] = False
        status = client.get_status()
        phone = [d for d in status.devices if d.hostname == 'phone'][0]
        self.assertEqual(phone.signal, -53)

    def test_seconds_since_accepts_zulu_and_rejects_garbage(self) -> None:
        self.assertGreater(TPLinkEXClient._seconds_since('2020-01-01T00:00:00Z'), 100_000_000)
        self.assertIsNone(TPLinkEXClient._seconds_since('not-a-date'))
        self.assertIsNone(TPLinkEXClient._seconds_since(None))

    def test_get_status_client_metrics_keeps_parsed_values(self) -> None:
        # A later row must not clear a value already parsed. Inactive rows are ignored.
        # Of two active rate rows, the higher rate is kept. MAC text forms all match.
        wifi = (
            '{"data":[{"MACAddress":"AABBCC000001","signalStrength":"-53","packetsSent":"100",'
            '"packetsReceived":"200"},'
            '{"MACAddress":"AA:BB:CC:00:00:01","active":"0","signalStrength":"-1",'
            '"packetsSent":"1","packetsReceived":"1"}],'
            '"operation":"gl","oid":"DEV2_ADT_WIFI_CLIENT","success":true}')
        assoc = (
            '{"data":[{"MACAddress":"aabb.cc00.0001","lastDataDownlinkRate":"866000",'
            '"lastDataUplinkRate":"433000","active":"1"},'
            '{"MACAddress":"AA-BB-CC-00-00-01","active":"1"},'
            '{"MACAddress":"AA:BB:CC:00:00:01","active":"0","lastDataDownlinkRate":"999000",'
            '"lastDataUplinkRate":"999000"},'
            '{"MACAddress":"aa:bb:cc:00:00:01","lastDataDownlinkRate":"100000",'
            '"lastDataUplinkRate":"50000","active":"1"}],'
            '"operation":"gl","oid":"DEV2_WIFI_APDEV_ASSOCDEV","success":true}')
        eth = (
            '{"data":[{"MACAddress":"AA:BB:CC:00:00:02","associationTime":"2020-01-01T00:00:00Z",'
            '"active":"1"},'
            '{"MACAddress":"AA-BB-CC-00-00-02","associationTime":"not-a-date","active":"1"},'
            '{"MACAddress":"AA:BB:CC:00:00:02","associationTime":"2099-01-01T00:00:00Z","active":"0"}],'
            '"operation":"gl","oid":"DEV2_WIFI_APDEV_ETHASSOCDEV","success":true}')
        client = self._hx510_client(self.HX510_HOST_ENTRY, {
            'DEV2_ADT_WIFI_CLIENT': wifi,
            'DEV2_WIFI_APDEV_ASSOCDEV': assoc,
            'DEV2_WIFI_APDEV_ETHASSOCDEV': eth,
        }, [])

        status = client.get_status()
        phone = [d for d in status.devices if d.hostname == 'phone'][0]
        pc = [d for d in status.devices if d.hostname == 'pc'][0]
        self.assertEqual(phone.signal, -53)
        self.assertEqual(phone.packets_sent, 100)
        self.assertEqual(phone.packets_received, 200)
        self.assertEqual(phone.tx_rate, 866000)
        self.assertEqual(phone.rx_rate, 433000)
        self.assertIsNone(phone.online_time)
        self.assertGreater(pc.online_time, 100_000_000)
        self.assertIsNone(pc.signal)
        self.assertIsNone(pc.packets_sent)

    def test_get_status_client_metrics_timeout_does_not_latch_off(self) -> None:
        replies = {
            'DEV2_ADT_WIFI_CLIENT': Timeout('timed out'),
            'DEV2_WIFI_APDEV_ASSOCDEV': self.HX510_ASSOC,
            'DEV2_WIFI_APDEV_ETHASSOCDEV': self.HX510_ETH,
        }
        requested = []
        client = self._hx510_client(self.HX510_HOST_ENTRY, replies, requested)

        status = client.get_status()
        phone = [d for d in status.devices if d.hostname == 'phone'][0]
        self.assertTrue(client._client_wifi_stats_support)
        self.assertIsNone(phone.signal)
        self.assertEqual(phone.tx_rate, 866000)

        replies['DEV2_ADT_WIFI_CLIENT'] = self.HX510_WIFI_CLIENT
        requested.clear()
        status = client.get_status()
        phone = [d for d in status.devices if d.hostname == 'phone'][0]
        self.assertEqual(phone.signal, -53)
        self.assertTrue(any(r and 'DEV2_ADT_WIFI_CLIENT' in r for r in requested))

    def test_get_status_client_metrics_client_error_does_not_latch_off(self) -> None:
        replies = {
            'DEV2_ADT_WIFI_CLIENT': self.HX510_WIFI_CLIENT,
            'DEV2_WIFI_APDEV_ASSOCDEV': ClientError('http 500'),
            'DEV2_WIFI_APDEV_ETHASSOCDEV': self.HX510_ETH,
        }
        requested = []
        client = self._hx510_client(self.HX510_HOST_ENTRY, replies, requested)

        status = client.get_status()
        phone = [d for d in status.devices if d.hostname == 'phone'][0]
        self.assertTrue(client._client_wifi_rates_support)
        self.assertEqual(phone.signal, -53)
        self.assertIsNone(phone.tx_rate)

        replies['DEV2_WIFI_APDEV_ASSOCDEV'] = self.HX510_ASSOC
        requested.clear()
        status = client.get_status()
        phone = [d for d in status.devices if d.hostname == 'phone'][0]
        self.assertEqual(phone.tx_rate, 866000)
        self.assertTrue(any(r and 'DEV2_WIFI_APDEV_ASSOCDEV' in r for r in requested))

    def test_get_status_easymesh_lan_ok_empty_host(self) -> None:
        # Intermittent VX231v case: DEV2_ADT_LAN still populated while DEV2_HOST_ENTRY is empty
        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.4.1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        DEV2_HOST_ENTRY = '{"data":[],"operation":"gl","oid":"DEV2_HOST_ENTRY","success":true}'
        DEV2_ADT_WIFI_COMMON = ('{"data":[{"primaryEnable":"1","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                                '"oid":"DEV2_ADT_WIFI_COMMON","success":true}')
        DEV2_WIFI_APDEV_ASSOCDEV = (
            '{"data":[{"X_TP_HostName":"phone","X_TP_IPAddress":"192.168.1.100","MACAddress":"B6:3A:3A:1D:57:9C",'
            '"active":"1","stack":"1,2,1,1,0,0"}],"operation":"gl","oid":"DEV2_WIFI_APDEV_ASSOCDEV","success":true}')
        DEV2_WIFI_APDEV_ETHASSOCDEV = '{"data":[],"operation":"gl","oid":"DEV2_WIFI_APDEV_ETHASSOCDEV","success":true}'
        requested = []

        class TPLinkEXClientTest(TPLinkEXClient):
            _token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                requested.append(data_str)
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                if 'DEV2_HOST_ENTRY' in data_str:
                    return 200, DEV2_HOST_ENTRY
                if 'DEV2_ADT_WIFI_COMMON' in data_str:
                    return 200, DEV2_ADT_WIFI_COMMON
                if 'DEV2_WIFI_APDEV_ASSOCDEV' in data_str:
                    return 200, DEV2_WIFI_APDEV_ASSOCDEV
                if 'DEV2_WIFI_APDEV_ETHASSOCDEV' in data_str:
                    return 200, DEV2_WIFI_APDEV_ETHASSOCDEV
                if '"DEV2_WIFI_APDEV"' in data_str:
                    raise AssertionError('controller OID must not be queried when LAN is present')
                return 200, '{"success":true, "errorcode":0}'

        client = TPLinkEXClientTest('', '')
        status = client.get_status()

        self.assertEqual(status.lan_macaddr, 'A0-28-84-DE-DD-5C')
        self.assertEqual(status.lan_ipv4_addr, '192.168.4.1')
        self.assertEqual(len(status.devices), 1)
        self.assertEqual(status.devices[0].type, Connection.HOST_5G)
        self.assertEqual(status.devices[0].macaddr, 'B6-3A-3A-1D-57-9C')
        self.assertEqual(status.wifi_clients_total, 1)
        self.assertTrue(client._easymesh_assoc_support)
        self.assertFalse(any('"oid":"DEV2_WIFI_APDEV"' in (r or '') for r in requested))

    def test_get_status_easymesh_assoc_latches_off(self) -> None:
        # EX920-style: empty HOST_ENTRY every poll; missing EasyMesh OIDs must be probed once then skipped
        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.4.1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        EMPTY = '{"success":true, "errorcode":0}'
        mesh_hits = []

        class TPLinkEXClientTest(TPLinkEXClient):
            _token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                if 'DEV2_WIFI_APDEV_ASSOCDEV' in data_str or 'DEV2_WIFI_APDEV_ETHASSOCDEV' in data_str:
                    mesh_hits.append(data_str)
                    return 200, EMPTY
                return 200, EMPTY

        client = TPLinkEXClientTest('', '')
        self.assertIsNone(client._easymesh_assoc_support)
        first = client.get_status()
        self.assertEqual(first.clients_total, 0)
        self.assertFalse(client._easymesh_assoc_support)
        self.assertEqual(len(mesh_hits), 2)

        mesh_hits.clear()
        second = client.get_status()
        self.assertEqual(second.clients_total, 0)
        self.assertEqual(len(mesh_hits), 0)

    def test_get_status_easymesh_assoc_latches_off_on_error(self) -> None:
        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.4.1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        EMPTY = '{"success":true, "errorcode":0}'
        mesh_hits = []

        class TPLinkEXClientTest(TPLinkEXClient):
            _token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                if 'DEV2_WIFI_APDEV_ASSOCDEV' in data_str or 'DEV2_WIFI_APDEV_ETHASSOCDEV' in data_str:
                    mesh_hits.append(data_str)
                    raise ClientException('unsupported oid')
                return 200, EMPTY

        client = TPLinkEXClientTest('', '')
        client.get_status()
        self.assertFalse(client._easymesh_assoc_support)
        self.assertEqual(len(mesh_hits), 1)  # req_act stops on first failing act

        mesh_hits.clear()
        client.get_status()
        self.assertEqual(len(mesh_hits), 0)

    def test_get_status_easymesh_assoc_survives_drop_after_it_worked(self) -> None:
        """A dropped association request after fallback already worked must not hide clients (#293)."""
        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.4.1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        HOST_EMPTY = '{"data":[],"operation":"gl","oid":"DEV2_HOST_ENTRY","success":true}'
        ASSOC = (
            '{"data":[{"X_TP_HostName":"phone","X_TP_IPAddress":"192.168.1.100","MACAddress":"B6:3A:3A:1D:57:9C",'
            '"active":"1","stack":"1,2,1,1,0,0"}],"operation":"gl","oid":"DEV2_WIFI_APDEV_ASSOCDEV","success":true}')
        ETH = '{"data":[],"operation":"gl","oid":"DEV2_WIFI_APDEV_ETHASSOCDEV","success":true}'
        EMPTY = '{"success":true, "errorcode":0}'
        mesh_hits = []

        class TPLinkEXClientTest(TPLinkEXClient):
            _token = True
            drop = False

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if method == 'GET' or not data_str:
                    return 200, ''
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                if 'DEV2_HOST_ENTRY' in data_str:
                    return 200, HOST_EMPTY
                if 'DEV2_WIFI_APDEV_ASSOCDEV' in data_str or 'DEV2_WIFI_APDEV_ETHASSOCDEV' in data_str:
                    mesh_hits.append(data_str)
                    if self.drop:
                        raise ClientException('RemoteDisconnected')
                    if 'DEV2_WIFI_APDEV_ASSOCDEV' in data_str:
                        return 200, ASSOC
                    return 200, ETH
                return 200, EMPTY

        client = TPLinkEXClientTest('', '')
        self.assertEqual(client.get_status().clients_total, 1)
        self.assertTrue(client._easymesh_assoc_support)

        client.drop = True
        self.assertEqual(client.get_status().clients_total, 0)
        self.assertTrue(client._easymesh_assoc_support)

        client.drop = False
        mesh_hits.clear()
        self.assertEqual(client.get_status().clients_total, 1)
        self.assertTrue(any('DEV2_WIFI_APDEV_ASSOCDEV' in (hit or '') for hit in mesh_hits))

    def test_get_status_easymesh_assoc_retries_transient_first_probe(self) -> None:
        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.4.1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        HOST_EMPTY = '{"data":[],"operation":"gl","oid":"DEV2_HOST_ENTRY","success":true}'
        ASSOC = (
            '{"data":[{"X_TP_HostName":"phone","X_TP_IPAddress":"192.168.1.100","MACAddress":"B6:3A:3A:1D:57:9C",'
            '"active":"1","stack":"1,2,1,1,0,0"}],"operation":"gl","oid":"DEV2_WIFI_APDEV_ASSOCDEV","success":true}')
        ETH = '{"data":[],"operation":"gl","oid":"DEV2_WIFI_APDEV_ETHASSOCDEV","success":true}'
        EMPTY = '{"success":true, "errorcode":0}'

        class TPLinkEXClientTest(TPLinkEXClient):
            _token = True
            fail_once = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if method == 'GET' or not data_str:
                    return 200, ''
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                if 'DEV2_HOST_ENTRY' in data_str:
                    return 200, HOST_EMPTY
                if 'DEV2_WIFI_APDEV_ASSOCDEV' in data_str:
                    if self.fail_once:
                        self.fail_once = False
                        raise RequestsConnectionError('RemoteDisconnected')
                    return 200, ASSOC
                if 'DEV2_WIFI_APDEV_ETHASSOCDEV' in data_str:
                    return 200, ETH
                return 200, EMPTY

        client = TPLinkEXClientTest('', '')
        self.assertEqual(client.get_status().clients_total, 0)
        self.assertIsNone(client._easymesh_assoc_support)
        self.assertEqual(client.get_status().clients_total, 1)
        self.assertTrue(client._easymesh_assoc_support)

    def test_get_status_NE200(self) -> None:
        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.4.1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        DEV2_ADT_WAN = ('{"data":[{"enable":"1","MACAddr":"","connIPv4Address":"","connIPv4Gateway":""'
                        ',"stack":"1,0,0,0,0,0"}],"operation":"gl","oid":"DEV2_ADT_WAN","success":true}')
        DEV2_ADT_WIFI_COMMON = ('{"data":[],"operation":"gl",'
                                '"oid":"DEV2_ADT_WIFI_COMMON","success":true}')
        DEV2_HOST_ENTRY = ('{"data":[{"active":"1","X_TP_LanConnType":"1","physAddress":"66-E2-02-BD-B5-1B",'
                           '"IPAddress":"192.168.30.10","hostName":"host1","stack":"1,0,0,0,0,0"},'
                           '{"active":"1","X_TP_LanConnType":"1","physAddress":"F4-A3-86-2D-41-B5",'
                           '"IPAddress":"192.168.30.11","hostName":"host2","stack":"2,0,0,0,0,0"}],"operation":"gl",'
                           '"oid":"DEV2_HOST_ENTRY","success":true}')
        DEV2_MEM_STATUS = ('{"data":{"total":"192780","free":"78400","stack":"0,0,0,0,0,0"},"operation":"go",'
                           '"oid":"DEV2_MEM_STATUS","success":true}')
        DEV2_PROC_STATUS = ('{"data":{"CPUUsage":"69","stack":"0,0,0,0,0,0"},"operation":"go",'
                            '"oid":"DEV2_PROC_STATUS","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            self._token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                elif 'DEV2_ADT_WAN' in data_str:
                    return 200, DEV2_ADT_WAN
                elif 'DEV2_ADT_WIFI_COMMON' in data_str:
                    return 200, DEV2_ADT_WIFI_COMMON
                elif 'DEV2_HOST_ENTRY' in data_str:
                    return 200, DEV2_HOST_ENTRY
                elif 'DEV2_MEM_STATUS' in data_str:
                    return 200, DEV2_MEM_STATUS
                elif 'DEV2_PROC_STATUS' in data_str:
                    return 200, DEV2_PROC_STATUS
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        status = client.get_status()

        self.assertIsInstance(status, Status)
        self.assertEqual(status.wan_macaddr, None)
        self.assertEqual(status.lan_macaddr, 'A0-28-84-DE-DD-5C')
        self.assertIsInstance(status.lan_macaddress, EUI48)
        self.assertEqual(status.wan_ipv4_addr, None)
        self.assertEqual(status.lan_ipv4_addr, '192.168.4.1')
        self.assertEqual(status.wan_ipv4_gateway, None)
        self.assertEqual(status.wired_total, 0)
        self.assertEqual(status.wifi_clients_total, 2)
        self.assertEqual(status.guest_clients_total, 0)
        self.assertEqual(status.clients_total, 2)
        self.assertEqual(status.guest_2g_enable, None)
        self.assertEqual(status.guest_5g_enable, None)
        self.assertEqual(status.iot_2g_enable, None)
        self.assertEqual(status.iot_5g_enable, None)
        self.assertEqual(status.wifi_2g_enable, None)
        self.assertEqual(status.wifi_5g_enable, None)
        self.assertEqual(status.wan_ipv4_uptime, None)
        self.assertGreaterEqual(status.mem_usage, 0)
        self.assertLessEqual(status.mem_usage, 1)
        self.assertGreaterEqual(status.cpu_usage, 0)
        self.assertLessEqual(status.cpu_usage, 1)
        self.assertEqual(len(status.devices), 2)
        self.assertIsInstance(status.devices[0], Device)
        self.assertEqual(status.devices[0].type, Connection.HOST_2G)
        self.assertEqual(status.devices[0].macaddr, '66-E2-02-BD-B5-1B')
        self.assertIsInstance(status.devices[0].macaddress, EUI48)
        self.assertEqual(status.devices[0].ipaddr, '192.168.30.10')
        self.assertIsInstance(status.devices[0].ipaddress, IPv4Address)
        self.assertEqual(status.devices[0].hostname, 'host1')
        self.assertEqual(status.devices[0].packets_sent, None)
        self.assertEqual(status.devices[0].packets_received, None)
        self.assertIsInstance(status.devices[1], Device)
        self.assertEqual(status.devices[1].type, Connection.HOST_2G)
        self.assertEqual(status.devices[1].macaddr, 'F4-A3-86-2D-41-B5')
        self.assertIsInstance(status.devices[1].macaddress, EUI48)
        self.assertEqual(status.devices[1].ipaddr, '192.168.30.11')
        self.assertIsInstance(status.devices[1].ipaddress, IPv4Address)
        self.assertEqual(status.devices[1].hostname, 'host2')
        self.assertEqual(status.devices[1].packets_sent, None)  # TODO
        self.assertEqual(status.devices[1].packets_received, None)  # TODO

    def test_get_status_M8550(self) -> None:
        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.4.1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        DEV2_ADT_WAN = ('{"data":[{"enable":"1","MACAddr":"","connIPv4Address":"","connIPv4Gateway":""'
                        ',"stack":"1,0,0,0,0,0"}],"operation":"gl","oid":"DEV2_ADT_WAN","success":true}')
        DEV2_ADT_WIFI_COMMON = ('{"data": [{"band": "2.4GHz","standard": "bgnax","bandwidth": "Auto",'
                                '"currentBandwidth": "20MHz","autoChannel": "1","channel": "1","transmitPower": "100",'
                                '"beaconInterval": "100","RTSThreshold": "2346","DTIMPeriod": "1",'
                                '"fragmentThreshold": "2346","regulatoryDomain": "DE ","guardInterval": "400nsec",'
                                '"primaryEnable": "1","primaryBSSID": "b8:7a:96:53:db:e2","primaryStatus": "Enabled",'
                                '"primarySSID": "JustAnotherWiFi","primarySSIDAdvertise": "1",'
                                '"primaryModeEnabled": "WPA2-Personal","primaryWPAWPA2EncryptionMode": "AES",'
                                '"primaryPSK": "","primaryGroupKeyUpdateInterval": "0","primaryRadiusServerIP": "",'
                                '"primaryRadiusServerPort": "1812","primaryRadiusServerSecret": "",'
                                '"primaryIsolationEnable": "0","primaryWMMEnable": "1","primaryTWTEnable": "0",'
                                '"PSCEnable": "0","WPSEnable": "0","WPSDevicePassword": "","WPSAPPinLock": "0",'
                                '"WPSPeerPassword": "0","WPSState": "Idle","WPSStartWPS": "0","WPSSetupLock": "1",'
                                '"ACLEnable": "0","ACLRule": "","X_TP_LteCoex": "0","DMSaveOnly": "0",'
                                '"stack": "1,0,0,0,0,0"}, {"band": "5GHz","standard": "anacax","bandwidth": "Auto",'
                                '"currentBandwidth": "80MHz","autoChannel": "1","channel": "44","transmitPower": "100",'
                                '"beaconInterval": "100","RTSThreshold": "2346","DTIMPeriod": "1",'
                                '"fragmentThreshold": "2346","regulatoryDomain": "DE ","guardInterval": "400nsec",'
                                '"primaryEnable": "1","primaryBSSID": "b8:7a:96:53:db:e2","primaryStatus": "Enabled",'
                                '"primarySSID": "JustAnotherWiFi","primarySSIDAdvertise": "1",'
                                '"primaryModeEnabled": "WPA2-Personal","primaryWPAWPA2EncryptionMode": "AES",'
                                '"primaryPSK": "","primaryGroupKeyUpdateInterval": "0","primaryRadiusServerIP": "",'
                                '"primaryRadiusServerPort": "1812","primaryRadiusServerSecret": "",'
                                '"primaryIsolationEnable": "0","primaryWMMEnable": "1","primaryTWTEnable": "0",'
                                '"PSCEnable": "0","WPSEnable": "0","WPSDevicePassword": "","WPSAPPinLock": "0",'
                                '"WPSPeerPassword": "0","WPSState": "Idle","WPSStartWPS": "0","WPSSetupLock": "1",'
                                '"ACLEnable": "0","ACLRule": "","X_TP_LteCoex": "0","DMSaveOnly": "0",'
                                '"stack": "2,0,0,0,0,0"}, {"band": "6GHz","standard": "ax","bandwidth": "Auto",'
                                '"currentBandwidth": "","autoChannel": "1","channel": "37","transmitPower": "100",'
                                '"beaconInterval": "100","RTSThreshold": "2346","DTIMPeriod": "1",'
                                '"fragmentThreshold": "2346","regulatoryDomain": "DE ","guardInterval": "400nsec",'
                                '"primaryEnable": "0","primaryBSSID": "b8:7a:96:53:db:e2","primaryStatus": "Disabled",'
                                '"primarySSID": "JustAnotherWiFi","primarySSIDAdvertise": "1",'
                                '"primaryModeEnabled": "WPA3-Personal","primaryWPAWPA2EncryptionMode": "AES",'
                                '"primaryPSK": "","primaryGroupKeyUpdateInterval": "0","primaryRadiusServerIP": "",'
                                '"primaryRadiusServerPort": "1812","primaryRadiusServerSecret": "",'
                                '"primaryIsolationEnable": "0","primaryWMMEnable": "1","primaryTWTEnable": "0",'
                                '"PSCEnable": "1","WPSEnable": "0","WPSDevicePassword": "0","WPSAPPinLock": "0",'
                                '"WPSPeerPassword": "0","WPSState": "","WPSStartWPS": "0","WPSSetupLock": "0",'
                                '"ACLEnable": "0","ACLRule": "","X_TP_LteCoex": "0","DMSaveOnly": "0",'
                                '"stack": "3,0,0,0,0,0"}],"operation": "gl","oid": "DEV2_ADT_WIFI_COMMON",'
                                '"success": true}')
        DEV2_HOST_ENTRY = ('{"data":[{"active":"1","X_TP_LanConnType":"1","physAddress":"66-E2-02-BD-B5-1B",'
                           '"IPAddress":"192.168.30.10","hostName":"host1","stack":"1,0,0,0,0,0"},'
                           '{"active":"1","X_TP_LanConnType":"1","physAddress":"F4-A3-86-2D-41-B5",'
                           '"IPAddress":"192.168.30.11","hostName":"host2","stack":"2,0,0,0,0,0"}],"operation":"gl",'
                           '"oid":"DEV2_HOST_ENTRY","success":true}')
        DEV2_MEM_STATUS = ('{"data":{"total":"192780","free":"78400","stack":"0,0,0,0,0,0"},"operation":"go",'
                           '"oid":"DEV2_MEM_STATUS","success":true}')
        DEV2_PROC_STATUS = ('{"data":{"CPUUsage":"69","stack":"0,0,0,0,0,0"},"operation":"go",'
                            '"oid":"DEV2_PROC_STATUS","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            self._token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                elif 'DEV2_ADT_WAN' in data_str:
                    return 200, DEV2_ADT_WAN
                elif 'DEV2_ADT_WIFI_COMMON' in data_str:
                    return 200, DEV2_ADT_WIFI_COMMON
                elif 'DEV2_HOST_ENTRY' in data_str:
                    return 200, DEV2_HOST_ENTRY
                elif 'DEV2_MEM_STATUS' in data_str:
                    return 200, DEV2_MEM_STATUS
                elif 'DEV2_PROC_STATUS' in data_str:
                    return 200, DEV2_PROC_STATUS
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        status = client.get_status()

        self.assertIsInstance(status, Status)
        self.assertEqual(status.wan_macaddr, None)
        self.assertEqual(status.lan_macaddr, 'A0-28-84-DE-DD-5C')
        self.assertIsInstance(status.lan_macaddress, EUI48)
        self.assertEqual(status.wan_ipv4_addr, None)
        self.assertEqual(status.lan_ipv4_addr, '192.168.4.1')
        self.assertEqual(status.wan_ipv4_gateway, None)
        self.assertEqual(status.wired_total, 0)
        self.assertEqual(status.wifi_clients_total, 2)
        self.assertEqual(status.guest_clients_total, 0)
        self.assertEqual(status.clients_total, 2)
        self.assertEqual(status.guest_2g_enable, None)
        self.assertEqual(status.guest_5g_enable, None)
        self.assertEqual(status.iot_2g_enable, None)
        self.assertEqual(status.iot_5g_enable, None)
        self.assertEqual(status.wifi_2g_enable, True)
        self.assertEqual(status.wifi_5g_enable, True)
        self.assertEqual(status.wan_ipv4_uptime, None)
        self.assertGreaterEqual(status.mem_usage, 0)
        self.assertLessEqual(status.mem_usage, 1)
        self.assertGreaterEqual(status.cpu_usage, 0)
        self.assertLessEqual(status.cpu_usage, 1)
        self.assertEqual(len(status.devices), 2)
        self.assertIsInstance(status.devices[0], Device)
        self.assertEqual(status.devices[0].type, Connection.HOST_2G)
        self.assertEqual(status.devices[0].macaddr, '66-E2-02-BD-B5-1B')
        self.assertIsInstance(status.devices[0].macaddress, EUI48)
        self.assertEqual(status.devices[0].ipaddr, '192.168.30.10')
        self.assertIsInstance(status.devices[0].ipaddress, IPv4Address)
        self.assertEqual(status.devices[0].hostname, 'host1')
        self.assertEqual(status.devices[0].packets_sent, None)
        self.assertEqual(status.devices[0].packets_received, None)
        self.assertIsInstance(status.devices[1], Device)
        self.assertEqual(status.devices[1].type, Connection.HOST_2G)
        self.assertEqual(status.devices[1].macaddr, 'F4-A3-86-2D-41-B5')
        self.assertIsInstance(status.devices[1].macaddress, EUI48)
        self.assertEqual(status.devices[1].ipaddr, '192.168.30.11')
        self.assertIsInstance(status.devices[1].ipaddress, IPv4Address)
        self.assertEqual(status.devices[1].hostname, 'host2')
        self.assertEqual(status.devices[1].packets_sent, None)  # TODO
        self.assertEqual(status.devices[1].packets_received, None)  # TODO

    def test_get_ipv4_reservations(self) -> None:

        response = ('{"data":[{"enable":"1","chaddr":"bf:75:44:4c:dc:9e","yiaddr":"192.168.8.21",'
                    '"stack":"1,1,0,0,0,0"}],"operation":"gl","oid":"DEV2_DHCPV4_POOL_STATICADDR","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            self._token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                return 200, response

        client = TPLinkEXClientTest('', '')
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
        response = '{"data":[],"operation":"gl","oid":"DEV2_DHCPV4_POOL_STATICADDR","success":true}'

        class TPLinkEXClientTest(TPLinkEXClient):
            self._token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                return 200, response

        client = TPLinkEXClientTest('', '')
        result = client.get_ipv4_reservations()

        self.assertEqual(len(result), 0)

    def test_get_ipv4_dhcp_leases_no_leases(self) -> None:

        response = '{"data":[],"operation":"gl","oid":"DEV2_HOST_ENTRY","success":true}'

        class TPLinkEXClientTest(TPLinkEXClient):
            self._token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                return 200, response

        client = TPLinkEXClientTest('', '')
        result = client.get_ipv4_dhcp_leases()

        self.assertEqual(len(result), 0)

    def test_get_ipv4_dhcp_leases(self) -> None:

        response = ('{"data":[{"alias":"","physAddress":"bf:75:44:4c:dc:9e","IPAddress":"192.168.32.175",'
                    '"addressSource":"Static","leaseTimeRemaining":"85841","X_TP_IPv6Address":"",'
                    '"X_TP_IPv6LinkLocal":"","layer1Interface":"",'
                    '"X_TP_Layer2Interface":"Device.WiFi.AccessPoint.1.","vendorClassID":"","clientID":"",'
                    '"hostName":"name1","interfaceType":"Wi-Fi","X_TP_LanConnType":"1","X_TP_LanConnDev":"br0",'
                    '"active":"1","IPv4AddressNumberOfEntries":"0","X_TP_Vendor":"","X_TP_ClientType":"Other",'
                    '"X_TP_DevphyAddress":"","IPv6AddressNumberOfEntries":"0","X_TP_NetworkReadyTime":"0",'
                    '"stack":"1,0,0,0,0,0"}],"operation":"gl","oid":"DEV2_HOST_ENTRY","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            self._token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                return 200, response

        client = TPLinkEXClientTest('', '')
        result = client.get_ipv4_dhcp_leases()

        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], IPv4DHCPLease)
        self.assertEqual(result[0].macaddr, 'BF-75-44-4C-DC-9E')
        self.assertEqual(result[0].ipaddr, '192.168.32.175')
        self.assertEqual(result[0].hostname, 'name1')
        self.assertEqual(result[0].lease_time, '23:50:41')

    def test_get_ipv4_dhcp_leases_permanent(self) -> None:

        response = ('{"data":[{"alias":"","physAddress":"bf:75:44:4c:dc:9e","IPAddress":"192.168.32.175",'
                    '"addressSource":"Static","leaseTimeRemaining":"0","X_TP_IPv6Address":"",'
                    '"X_TP_IPv6LinkLocal":"","layer1Interface":"","X_TP_Layer2Interface":"Device.WiFi.AccessPoint.1.",'
                    '"vendorClassID":"","clientID":"","hostName":"name1","interfaceType":"Wi-Fi",'
                    '"X_TP_LanConnType":"1","X_TP_LanConnDev":"br0","active":"1","IPv4AddressNumberOfEntries":"0",'
                    '"X_TP_Vendor":"","X_TP_ClientType":"Other","X_TP_DevphyAddress":"",'
                    '"IPv6AddressNumberOfEntries":"0","X_TP_NetworkReadyTime":"0","stack":"1,0,0,0,0,0"},'
                    '{"alias":"","physAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.32.176",'
                    '"addressSource":"Static","leaseTimeRemaining":"86372","X_TP_IPv6Address":"",'
                    '"X_TP_IPv6LinkLocal":"","layer1Interface":"","X_TP_Layer2Interface":"Device.WiFi.AccessPoint.1.",'
                    '"vendorClassID":"","clientID":"","hostName":"name2","interfaceType":"Wi-Fi",'
                    '"X_TP_LanConnType":"1","X_TP_LanConnDev":"br0","active":"1","IPv4AddressNumberOfEntries":"0",'
                    '"X_TP_Vendor":"","X_TP_ClientType":"Other","X_TP_DevphyAddress":"",'
                    '"IPv6AddressNumberOfEntries":"0","X_TP_NetworkReadyTime":"0","stack":"1,0,0,0,0,0"}],'
                    '"operation":"gl","oid":"DEV2_HOST_ENTRY","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            self._token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                return 200, response

        client = TPLinkEXClientTest('', '')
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

        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"bf:75:44:4c:dc:9e","IPAddress":"192.168.5.1",'
                        '"IPSubnetMask":"255.255.255.0","DHCPv4Enable":"1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        DEV2_ADT_WAN = ('{"data":[{"enable":"1","MACAddr":"a0:28:84:de:dd:5c","connIPv4Address":"10.10.11.5",'
                        '"connIPv4Gateway":"11.11.11.11","name":"ipoe_0_0_d","connIPv4SubnetMask":"1.1.1.1",'
                        '"connIPv4DnsServer":"8.8.8.8,8.8.4.4","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                        '"oid":"DEV2_ADT_WAN","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            self._token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                elif 'DEV2_ADT_WAN' in data_str:
                    return 200, DEV2_ADT_WAN
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        result = client.get_ipv4_status()

        self.assertIsInstance(result, IPv4Status)
        self.assertEqual(result.wan_macaddr, 'A0-28-84-DE-DD-5C')
        self.assertEqual(result.wan_ipv4_ipaddr, '10.10.11.5')
        self.assertEqual(result.wan_ipv4_gateway, '11.11.11.11')
        self.assertEqual(result.wan_ipv4_conntype, 'ipoe_0_0_d')
        self.assertEqual(result.wan_ipv4_netmask, '1.1.1.1')
        self.assertEqual(result.wan_ipv4_pridns, '8.8.8.8')
        self.assertEqual(result.wan_ipv4_snddns, '8.8.4.4')
        self.assertEqual(result.lan_macaddr, 'BF-75-44-4C-DC-9E')
        self.assertEqual(result.lan_ipv4_ipaddr, '192.168.5.1')
        self.assertEqual(result.lan_ipv4_netmask, '255.255.255.0')
        self.assertEqual(result.lan_ipv4_dhcp_enable, True)
        self.assertEqual(result.remote, None)

    def test_get_ipv4_status_empty(self) -> None:

        DEV2_ADT_LAN = ('{"data":[],"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        DEV2_ADT_WAN = ('{"data":[],"operation":"gl","oid":"DEV2_ADT_WAN","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            self._token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                elif 'DEV2_ADT_WAN' in data_str:
                    return 200, DEV2_ADT_WAN
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        result = client.get_ipv4_status()

        self.assertIsInstance(result, IPv4Status)
        self.assertEqual(result.wan_ipv4_ipaddr, None)
        self.assertEqual(result.wan_ipv4_gateway, None)
        self.assertEqual(result.wan_ipv4_netmask, None)
        self.assertEqual(result.wan_ipv4_conntype, '')
        self.assertEqual(result.lan_macaddr, '00-00-00-00-00-00')
        self.assertEqual(result.lan_ipv4_ipaddr, '0.0.0.0')
        self.assertEqual(result.lan_ipv4_netmask, '0.0.0.0')
        self.assertEqual(result.lan_ipv4_dhcp_enable, False)
        self.assertEqual(result.remote, None)

    def test_get_ipv4_status_easymesh_lan_fallback(self) -> None:
        DEV2_ADT_LAN = '{"success":true, "errorcode":0}'
        DEV2_ADT_WAN = ('{"data":[{"enable":"1","MACAddr":"a0:28:84:de:dd:5c","connIPv4Address":"10.10.11.5",'
                        '"connIPv4Gateway":"11.11.11.11","name":"ipoe_0_0_d","connIPv4SubnetMask":"1.1.1.1",'
                        '"connIPv4DnsServer":"8.8.8.8,8.8.4.4","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                        '"oid":"DEV2_ADT_WAN","success":true}')
        DEV2_WIFI_APDEV = ('{"data":[{"X_TP_IPAddress":"192.168.1.1","MACAddress":"7C:F1:7E:55:3A:DD",'
                           '"stack":"1,0,0,0,0,0"}],"operation":"gl","oid":"DEV2_WIFI_APDEV","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            _token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                if 'DEV2_ADT_WAN' in data_str:
                    return 200, DEV2_ADT_WAN
                if '"DEV2_WIFI_APDEV"' in data_str:
                    return 200, DEV2_WIFI_APDEV
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        result = client.get_ipv4_status()

        self.assertEqual(result.lan_macaddr, '7C-F1-7E-55-3A-DD')
        self.assertEqual(result.lan_ipv4_ipaddr, '192.168.1.1')
        self.assertEqual(result.wan_ipv4_ipaddr, '10.10.11.5')

    def test_get_ipv4_dhcp_leases_easymesh_fallback(self) -> None:
        EMPTY_HOST = '{"data":[],"operation":"gl","oid":"DEV2_HOST_ENTRY","success":true}'
        ASSOC = (
            '{"data":[{"X_TP_HostName":"phone","X_TP_IPAddress":"192.168.1.100","MACAddress":"B6:3A:3A:1D:57:9C",'
            '"active":"1","stack":"1,2,1,1,0,0"}],"operation":"gl","oid":"DEV2_WIFI_APDEV_ASSOCDEV","success":true}')
        ETH = '{"data":[],"operation":"gl","oid":"DEV2_WIFI_APDEV_ETHASSOCDEV","success":true}'

        class TPLinkEXClientTest(TPLinkEXClient):
            _token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_HOST_ENTRY' in data_str:
                    return 200, EMPTY_HOST
                if 'DEV2_WIFI_APDEV_ASSOCDEV' in data_str:
                    return 200, ASSOC
                if 'DEV2_WIFI_APDEV_ETHASSOCDEV' in data_str:
                    return 200, ETH
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        result = client.get_ipv4_dhcp_leases()

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].macaddr, 'B6-3A-3A-1D-57-9C')
        self.assertEqual(result[0].ipaddr, '192.168.1.100')
        self.assertEqual(result[0].hostname, 'phone')
        self.assertEqual(result[0].lease_time, 'Permanent')

    def test_get_ipv4_status_one_wlan(self) -> None:

        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"bf:75:44:4c:dc:9e","IPAddress":"192.168.5.1",'
                        '"IPSubnetMask":"255.255.255.0","DHCPv4Enable":"1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        DEV2_ADT_WAN = ('{"data":[{"enable":"1","MACAddr":"ba:7a:a4:4a:dc:7e","connIPv4Address":"0.0.0.0",'
                        '"connIPv4Gateway":"0.0.0.0","name":"ipoe_0_0_d","connIPv4SubnetMask":"0.0.0.0",'
                        '"connIPv4DnsServer":"0.0.0.0,0.0.0.0","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                        '"oid":"DEV2_ADT_WAN","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            self._token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                elif 'DEV2_ADT_WAN' in data_str:
                    return 200, DEV2_ADT_WAN
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        result = client.get_ipv4_status()

        self.assertIsInstance(result, IPv4Status)
        self.assertEqual(result.wan_macaddr, 'BA-7A-A4-4A-DC-7E')
        self.assertEqual(result.wan_ipv4_ipaddr, '0.0.0.0')
        self.assertEqual(result.wan_ipv4_gateway, '0.0.0.0')
        self.assertEqual(result.wan_ipv4_conntype, 'ipoe_0_0_d')
        self.assertEqual(result.wan_ipv4_netmask, '0.0.0.0')
        self.assertEqual(result.wan_ipv4_pridns, '0.0.0.0')
        self.assertEqual(result.wan_ipv4_snddns, '0.0.0.0')
        self.assertEqual(result.lan_macaddr, 'BF-75-44-4C-DC-9E')
        self.assertEqual(result.lan_ipv4_ipaddr, '192.168.5.1')
        self.assertEqual(result.lan_ipv4_netmask, '255.255.255.0')
        self.assertEqual(result.lan_ipv4_dhcp_enable, True)
        self.assertEqual(result.remote, None)

    # XGB834v (TIM Hub Ultra): USB, IPTV and Internet WAN connections, the IPTV one listed last
    MULTI_WAN = ('{"data":[{"enable":"1","MACAddr":"","connIPv4Address":"0.0.0.0","connIPv4Gateway":"0.0.0.0",'
                 '"name":"usb_ppp3g","connIPv4SubnetMask":"0.0.0.0","connIPv4DnsServer":"",'
                 '"serviceType":"Unknown","connStatusV4":"Disconnected","X_TP_Uptime":"0","stack":"1,0,0,0,0,0"},'
                 '{"enable":"0","MACAddr":"02-00-00-00-00-03","connIPv4Address":"0.0.0.0",'
                 '"connIPv4Gateway":"0.0.0.0","name":"pppoe_835_0","connIPv4SubnetMask":"0.0.0.0",'
                 '"connIPv4DnsServer":"","serviceType":"Internet,TR069","connStatusV4":"Disconnected",'
                 '"X_TP_Uptime":"0","stack":"3,0,0,0,0,0"},'
                 '{"enable":"1","MACAddr":"02-00-00-00-00-05","connIPv4Address":"203.0.113.155",'
                 '"connIPv4Gateway":"192.168.100.1","name":"pppoe_gpon_835_2","connIPv4SubnetMask":"255.255.255.255",'
                 '"connIPv4DnsServer":"198.51.100.1,198.51.100.2","serviceType":"Internet,TR069",'
                 '"connStatusV4":"Connected","X_TP_Uptime":"2228311","stack":"5,0,0,0,0,0"},'
                 '{"enable":"1","MACAddr":"02-00-00-00-00-06","connIPv4Address":"10.10.10.2",'
                 '"connIPv4Gateway":"10.10.10.1","name":"ipoe_gpon_836_3_s","connIPv4SubnetMask":"255.255.255.0",'
                 '"connIPv4DnsServer":"","serviceType":"IPTV","connStatusV4":"Connected","X_TP_Uptime":"2228315",'
                 '"stack":"6,0,0,0,0,0"}],"operation":"gl","oid":"DEV2_ADT_WAN","success":true}')

    # Same layout without serviceType / connStatusV4 / X_TP_Uptime (legacy last-enabled wins = IPTV)
    MULTI_WAN_NO_DETAIL = (
        '{"data":[{"enable":"1","MACAddr":"","connIPv4Address":"0.0.0.0","connIPv4Gateway":"0.0.0.0",'
        '"name":"usb_ppp3g","connIPv4SubnetMask":"0.0.0.0","connIPv4DnsServer":"","stack":"1,0,0,0,0,0"},'
        '{"enable":"1","MACAddr":"02-00-00-00-00-05","connIPv4Address":"203.0.113.155",'
        '"connIPv4Gateway":"192.168.100.1","name":"pppoe_gpon_835_2","connIPv4SubnetMask":"255.255.255.255",'
        '"connIPv4DnsServer":"198.51.100.1,198.51.100.2","stack":"5,0,0,0,0,0"},'
        '{"enable":"1","MACAddr":"02-00-00-00-00-06","connIPv4Address":"10.10.10.2",'
        '"connIPv4Gateway":"10.10.10.1","name":"ipoe_gpon_836_3_s","connIPv4SubnetMask":"255.255.255.0",'
        '"connIPv4DnsServer":"","stack":"6,0,0,0,0,0"}],"operation":"gl","oid":"DEV2_ADT_WAN","success":true}')

    # Internet present but Disconnected; IPTV Connected — prefer Internet over IPTV
    MULTI_WAN_INTERNET_DOWN = (
        '{"data":[{"enable":"1","MACAddr":"02-00-00-00-00-05","connIPv4Address":"203.0.113.155",'
        '"connIPv4Gateway":"192.168.100.1","name":"pppoe_gpon_835_2","connIPv4SubnetMask":"255.255.255.255",'
        '"connIPv4DnsServer":"198.51.100.1","serviceType":"Internet,TR069","connStatusV4":"Disconnected",'
        '"X_TP_Uptime":"0","stack":"5,0,0,0,0,0"},'
        '{"enable":"1","MACAddr":"02-00-00-00-00-06","connIPv4Address":"10.10.10.2",'
        '"connIPv4Gateway":"10.10.10.1","name":"ipoe_gpon_836_3_s","connIPv4SubnetMask":"255.255.255.0",'
        '"connIPv4DnsServer":"","serviceType":"IPTV","connStatusV4":"Connected","X_TP_Uptime":"99",'
        '"stack":"6,0,0,0,0,0"}],"operation":"gl","oid":"DEV2_ADT_WAN","success":true}')

    def _ex_status_client(self, wan_payload: str, fail_detail: bool = False):
        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.1.1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        DEV2_ADT_WIFI_COMMON = ('{"data":[{"primaryEnable":"1","guestEnable":"0","stack":"1,0,0,0,0,0"}],'
                                '"operation":"gl","oid":"DEV2_ADT_WIFI_COMMON","success":true}')
        DEV2_HOST_ENTRY = '{"data":[],"operation":"gl","oid":"DEV2_HOST_ENTRY","success":true}'
        DEV2_MEM_STATUS = ('{"data":{"total":"192780","free":"78400","stack":"0,0,0,0,0,0"},"operation":"go",'
                           '"oid":"DEV2_MEM_STATUS","success":true}')
        DEV2_PROC_STATUS = ('{"data":{"CPUUsage":"47","stack":"0,0,0,0,0,0"},"operation":"go",'
                            '"oid":"DEV2_PROC_STATUS","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            _token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                self.paths.append(data_str or '')
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                if 'DEV2_ADT_WAN' in data_str:
                    if fail_detail and 'serviceType' in data_str:
                        raise ClientException('unsupported attr')
                    return 200, wan_payload
                if 'DEV2_ADT_WIFI_COMMON' in data_str:
                    return 200, DEV2_ADT_WIFI_COMMON
                if 'DEV2_HOST_ENTRY' in data_str:
                    return 200, DEV2_HOST_ENTRY
                if 'DEV2_MEM_STATUS' in data_str:
                    return 200, DEV2_MEM_STATUS
                if 'DEV2_PROC_STATUS' in data_str:
                    return 200, DEV2_PROC_STATUS
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        client.paths = []
        return client

    def test_get_status_multi_wan(self) -> None:
        client = self._ex_status_client(self.MULTI_WAN)
        status = client.get_status()

        self.assertIsInstance(status, Status)
        self.assertEqual(status.wan_macaddr, '02-00-00-00-00-05')
        self.assertEqual(status.wan_ipv4_addr, '203.0.113.155')
        self.assertEqual(status.wan_ipv4_gateway, '192.168.100.1')
        self.assertEqual(status.wan_ipv4_uptime, 2228311)
        self.assertEqual(status.internet_status, 'connected')
        self.assertTrue(client._wan_detail_support)
        self.assertTrue(client._ipv6_support)
        # Detail and IPv6 attrs are probed separately so a missing IPv6 attr cannot latch WAN selection off.
        self.assertEqual(sum(1 for path in client.paths if 'DEV2_ADT_WAN' in path), 3)

    def test_get_ipv4_status_multi_wan(self) -> None:
        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"bf:75:44:4c:dc:9e","IPAddress":"192.168.1.1",'
                        '"IPSubnetMask":"255.255.255.0","DHCPv4Enable":"1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        DEV2_ADT_WAN = self.MULTI_WAN

        class TPLinkEXClientTest(TPLinkEXClient):
            _token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                elif 'DEV2_ADT_WAN' in data_str:
                    return 200, DEV2_ADT_WAN
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        result = client.get_ipv4_status()

        self.assertIsInstance(result, IPv4Status)
        self.assertEqual(result.wan_macaddr, '02-00-00-00-00-05')
        self.assertEqual(result.wan_ipv4_ipaddr, '203.0.113.155')
        self.assertEqual(result.wan_ipv4_gateway, '192.168.100.1')
        self.assertEqual(result.wan_ipv4_conntype, 'pppoe_gpon_835_2')
        self.assertEqual(result.wan_ipv4_netmask, '255.255.255.255')
        self.assertEqual(result.wan_ipv4_pridns, '198.51.100.1')
        self.assertEqual(result.wan_ipv4_snddns, '198.51.100.2')

    def test_get_status_multi_wan_without_detail_fields(self) -> None:
        # No serviceType: keep legacy last-enabled behaviour (IPTV)
        client = self._ex_status_client(self.MULTI_WAN_NO_DETAIL)
        client._wan_detail_support = False
        client._ipv6_support = False
        status = client.get_status()
        self.assertEqual(status.wan_ipv4_addr, '10.10.10.2')
        self.assertIsNone(status.wan_ipv4_uptime)
        self.assertEqual(sum(1 for path in client.paths if 'DEV2_ADT_WAN' in path), 1)

    def test_get_status_multi_wan_internet_down_prefers_internet(self) -> None:
        client = self._ex_status_client(self.MULTI_WAN_INTERNET_DOWN)
        status = client.get_status()
        self.assertEqual(status.wan_ipv4_addr, '203.0.113.155')
        self.assertEqual(status.wan_ipv4_uptime, 0)
        self.assertEqual(status.internet_status, 'disconnected')

    def test_get_status_wan_detail_probe_latches_off(self) -> None:
        client = self._ex_status_client(self.MULTI_WAN_NO_DETAIL, fail_detail=True)
        status = client.get_status()
        self.assertFalse(client._wan_detail_support)
        # IPv6 probe also asks serviceType in this fixture path and fails the same way
        self.assertFalse(client._ipv6_support)
        # Fallback to basic batch (no serviceType) → last enabled = IPTV
        self.assertEqual(status.wan_ipv4_addr, '10.10.10.2')
        client.paths = []
        client.get_status()
        self.assertEqual(sum(1 for path in client.paths if 'DEV2_ADT_WAN' in path), 1)

    # EX520v (#295): Internet PPPoE with IPv6 alongside USB / VOIP rows
    EX520_WAN = (
        '{"data":['
        '{"enable":"1","MACAddr":"","connIPv4Address":"0.0.0.0","connIPv4Gateway":"0.0.0.0",'
        '"name":"usb_ppp3g","serviceType":"Unknown","connStatusV4":"Disconnected",'
        '"connStatusV6":"Disconnected","connType":"PPP3G","connIPv6Enabled":"0",'
        '"connIPv6Address":"::","X_TP_Uptime":"0","stack":"1,0,0,0,0,0"},'
        '{"enable":"1","MACAddr":"02-00-00-00-00-05","connIPv4Address":"203.0.113.50",'
        '"connIPv4Gateway":"203.0.113.1","name":"pppoe_20_0","serviceType":"Internet",'
        '"connStatusV4":"Connected","connStatusV6":"Connected","connType":"PPPoE",'
        '"connIPv6Enabled":"1","connIPv6Address":"2001:db8::50","connIPv6Gateway":"fe80::1",'
        '"connIPv6AddressType":"Auto","connIPv6DnsServer":"2001:db8::1,2001:db8::2",'
        '"connIPv6PrefixLength":"64","X_TP_Uptime":"100","stack":"3,0,0,0,0,0"},'
        '{"enable":"1","MACAddr":"02-00-00-00-00-06","connIPv4Address":"10.10.10.2",'
        '"connIPv4Gateway":"10.10.10.1","name":"ipoe_voip","serviceType":"VOIP,TR069",'
        '"connStatusV4":"Connected","connStatusV6":"Disconnected","connType":"DHCP",'
        '"connIPv6Enabled":"0","connIPv6Address":"::","X_TP_Uptime":"99","stack":"4,0,0,0,0,0"}'
        '],"operation":"gl","oid":"DEV2_ADT_WAN","success":true}'
    )

    def test_get_status_ex520_ipv6_and_internet_status(self) -> None:
        client = self._ex_status_client(self.EX520_WAN)
        status = client.get_status()

        self.assertEqual(status.wan_ipv4_addr, '203.0.113.50')
        self.assertEqual(status.wan_ipv4_gateway, '203.0.113.1')
        self.assertEqual(status.wan_ipv4_uptime, 100)
        self.assertEqual(status.internet_status, 'connected')
        self.assertEqual(status.conn_type, 'PPPoE')
        self.assertTrue(status.wan_ipv6_enabled)
        self.assertEqual(status.wan_ipv6_addr, '2001:db8::50')
        self.assertTrue(client._wan_detail_support)
        self.assertTrue(client._ipv6_support)

    def test_get_ipv6_status_ex520(self) -> None:
        class TPLinkEXClientTest(TPLinkEXClient):
            _token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_ADT_WAN' in data_str:
                    return 200, TestTPLinkEXClient.EX520_WAN
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        result = client.get_ipv6_status()

        self.assertTrue(result.wan_ipv6_enabled)
        self.assertEqual(result.wan_ipv6_conn_status, 'Connected')
        self.assertEqual(result.wan_ipv6_conntype, 'PPPoE')
        self.assertEqual(result.wan_ipv6_addr_type, 'Auto')
        self.assertEqual(result.wan_ipv6_addr, '2001:db8::50')
        self.assertEqual(result.wan_ipv6_gateway, 'fe80::1')
        self.assertEqual(str(result.wan_ipv6_pridns), '2001:db8::1')
        self.assertEqual(str(result.wan_ipv6_snddns), '2001:db8::2')
        self.assertEqual(result.ipv6_site_prefix_length, '64')
        self.assertIsNone(result.ipv6_site_prefix)
        self.assertTrue(client._ipv6_support)
        self.assertTrue(client._wan_detail_support)

    def test_get_status_ipv6_probe_failure_keeps_wan_detail(self) -> None:
        """Rejecting IPv6 attrs must not latch off multi-WAN detail selection."""
        client = self._ex_status_client(self.MULTI_WAN)

        def request(url, method='POST', data_str=None, encrypt=False):
            client.paths.append(data_str or '')
            if 'DEV2_ADT_LAN' in data_str:
                return 200, ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.1.1",'
                             '"stack":"1,0,0,0,0,0"}],"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
            if 'DEV2_ADT_WAN' in data_str:
                if 'connIPv6Address' in data_str or 'connIPv6Enabled' in data_str:
                    raise ClientException('unsupported ipv6 attr')
                return 200, self.MULTI_WAN
            if 'DEV2_ADT_WIFI_COMMON' in data_str:
                return 200, ('{"data":[{"primaryEnable":"1","guestEnable":"0","stack":"1,0,0,0,0,0"}],'
                             '"operation":"gl","oid":"DEV2_ADT_WIFI_COMMON","success":true}')
            if 'DEV2_HOST_ENTRY' in data_str:
                return 200, '{"data":[],"operation":"gl","oid":"DEV2_HOST_ENTRY","success":true}'
            if 'DEV2_MEM_STATUS' in data_str:
                return 200, ('{"data":{"total":"192780","free":"78400","stack":"0,0,0,0,0,0"},'
                             '"operation":"go","oid":"DEV2_MEM_STATUS","success":true}')
            if 'DEV2_PROC_STATUS' in data_str:
                return 200, ('{"data":{"CPUUsage":"47","stack":"0,0,0,0,0,0"},"operation":"go",'
                             '"oid":"DEV2_PROC_STATUS","success":true}')
            raise ClientException()

        client._request = request  # type: ignore[method-assign]
        status = client.get_status()

        self.assertTrue(client._wan_detail_support)
        self.assertFalse(client._ipv6_support)
        self.assertEqual(status.wan_ipv4_addr, '203.0.113.155')
        self.assertEqual(status.wan_ipv4_uptime, 2228311)
        self.assertEqual(status.internet_status, 'connected')
        self.assertIsNone(status.wan_ipv6_enabled)
        self.assertIsNone(status.wan_ipv6_addr)
        self.assertIsNone(status.conn_type)

        client.paths = []
        client.get_status()
        # Second poll: batch + detail only (IPv6 latched off)
        self.assertEqual(sum(1 for path in client.paths if 'DEV2_ADT_WAN' in path), 2)

    def test_mesh_methods_remain_unimplemented(self) -> None:
        client = TPLinkEXClient('', '')
        with self.assertRaises(NotImplementedError):
            client.get_mesh_nodes()
        with self.assertRaises(NotImplementedError):
            client.get_mesh_clients()

    def test_set_wifi(self) -> None:
        response = '{"success":true, "errorcode":0}'

        check_url = ''
        check_data = ''

        class TPLinkEXClientTest(TPLinkEXClient):
            self._token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                nonlocal check_url, check_data
                check_url = url
                check_data = data_str
                return 200, response

        client = TPLinkEXClientTest('', '')
        client.set_wifi(Connection.HOST_2G, True)

        self.assertIn('http:///cgi_gdpr?9?_=', check_url)
        self.assertEqual(check_data, '{"data":{"stack":"1,0,0,0,0,0","pstack":"0,0,0,0,0,0",'
                                     '"primaryEnable":"1"},"operation":"so","oid":"DEV2_ADT_WIFI_COMMON"}')

        client.set_wifi(Connection.GUEST_6G, False)
        self.assertEqual(check_data, '{"data":{"stack":"3,0,0,0,0,0","pstack":"0,0,0,0,0,0",'
                                     '"guestEnable":"0"},"operation":"so","oid":"DEV2_ADT_WIFI_COMMON"}')

        client.set_wifi(Connection.IOT_2G, True)
        self.assertEqual(check_data, '{"data":{"stack":"1,0,0,0,0,0","pstack":"0,0,0,0,0,0",'
                                     '"ioTssidEnable":"1"},"operation":"so","oid":"DEV2_ADT_WIFI_COMMON"}')

        client.set_wifi(Connection.HOST_MLO_5G, True)
        self.assertEqual(check_data, '{"data":{"stack":"2,0,0,0,0,0","pstack":"0,0,0,0,0,0",'
                                     '"mloEnable":"1"},"operation":"so","oid":"DEV2_ADT_WIFI_COMMON"}')

        with self.assertRaises(ClientException):
            client.set_wifi(Connection.HOST_MLO, True)

    def test_get_status_iot_6g_mlo(self) -> None:
        """HB810-style WIFI_COMMON + host types 5/8/9/10/7 (unknown) from #226."""
        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.4.1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        DEV2_ADT_WAN = ('{"data":[{"enable":"1","MACAddr":"BF-75-44-4C-DC-9E","connIPv4Address":"192.168.30.55",'
                        '"connIPv4Gateway":"192.168.30.1","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                        '"oid":"DEV2_ADT_WAN","success":true}')
        DEV2_ADT_WIFI_COMMON = (
            '{"data":['
            '{"primaryEnable":"1","guestEnable":"0","ioTssidEnable":"1","mloEnable":"1","stack":"1,0,0,0,0,0"},'
            '{"primaryEnable":"1","guestEnable":"0","ioTssidEnable":"0","mloEnable":"1","stack":"2,0,0,0,0,0"},'
            '{"primaryEnable":"1","guestEnable":"1","ioTssidEnable":"1","mloEnable":"0","stack":"3,0,0,0,0,0"}'
            '],"operation":"gl","oid":"DEV2_ADT_WIFI_COMMON","success":true}'
        )
        DEV2_HOST_ENTRY = (
            '{"data":['
            '{"active":"1","X_TP_LanConnType":"5","physAddress":"11-11-11-11-11-11",'
            '"IPAddress":"192.168.30.20","hostName":"host6g","stack":"1,0,0,0,0,0"},'
            '{"active":"1","X_TP_LanConnType":"8","physAddress":"22-22-22-22-22-22",'
            '"IPAddress":"192.168.30.21","hostName":"iot2g","stack":"2,0,0,0,0,0"},'
            '{"active":"1","X_TP_LanConnType":"9","physAddress":"33-33-33-33-33-33",'
            '"IPAddress":"192.168.30.22","hostName":"iot5g","stack":"3,0,0,0,0,0"},'
            '{"active":"1","X_TP_LanConnType":"10","physAddress":"44-44-44-44-44-44",'
            '"IPAddress":"192.168.30.23","hostName":"mlo","stack":"4,0,0,0,0,0"},'
            '{"active":"1","X_TP_LanConnType":"7","physAddress":"55-55-55-55-55-55",'
            '"IPAddress":"192.168.30.24","hostName":"unknown","stack":"5,0,0,0,0,0"}'
            '],"operation":"gl","oid":"DEV2_HOST_ENTRY","success":true}'
        )
        DEV2_MEM_STATUS = ('{"data":{"total":"192780","free":"78400","stack":"0,0,0,0,0,0"},"operation":"go",'
                           '"oid":"DEV2_MEM_STATUS","success":true}')
        DEV2_PROC_STATUS = ('{"data":{"CPUUsage":"47","stack":"0,0,0,0,0,0"},"operation":"go",'
                            '"oid":"DEV2_PROC_STATUS","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            self._token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                elif 'DEV2_ADT_WAN' in data_str:
                    return 200, DEV2_ADT_WAN
                elif 'DEV2_ADT_WIFI_COMMON' in data_str:
                    return 200, DEV2_ADT_WIFI_COMMON
                elif 'DEV2_HOST_ENTRY' in data_str:
                    return 200, DEV2_HOST_ENTRY
                elif 'DEV2_MEM_STATUS' in data_str:
                    return 200, DEV2_MEM_STATUS
                elif 'DEV2_PROC_STATUS' in data_str:
                    return 200, DEV2_PROC_STATUS
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        status = client.get_status()

        self.assertTrue(status.wifi_2g_enable)
        self.assertTrue(status.wifi_5g_enable)
        self.assertTrue(status.wifi_6g_enable)
        self.assertFalse(status.guest_2g_enable)
        self.assertFalse(status.guest_5g_enable)
        self.assertTrue(status.guest_6g_enable)
        self.assertTrue(status.iot_2g_enable)
        self.assertFalse(status.iot_5g_enable)
        self.assertTrue(status.iot_6g_enable)
        self.assertTrue(status.wifi_mlo_2g_enable)
        self.assertTrue(status.wifi_mlo_5g_enable)
        self.assertFalse(status.wifi_mlo_6g_enable)

        self.assertEqual(status.wifi_clients_total, 3)  # HOST_6G + HOST_MLO + UNKNOWN
        self.assertEqual(status.iot_clients_total, 2)
        self.assertEqual(status.guest_clients_total, 0)
        self.assertEqual(status.wired_total, 0)
        self.assertEqual(status.clients_total, 5)

        by_mac = {d.macaddr: d for d in status.devices}
        self.assertEqual(by_mac['11-11-11-11-11-11'].type, Connection.HOST_6G)
        self.assertEqual(by_mac['22-22-22-22-22-22'].type, Connection.IOT_2G)
        self.assertEqual(by_mac['33-33-33-33-33-33'].type, Connection.IOT_5G)
        self.assertEqual(by_mac['44-44-44-44-44-44'].type, Connection.HOST_MLO)
        self.assertEqual(by_mac['55-55-55-55-55-55'].type, Connection.UNKNOWN)
        self.assertEqual(len(status.devices), 5)

    def test_get_vpn_status(self) -> None:
        DEV2_OPENVPN = ('{"data":{"enable":"1","stack":"0,0,0,0,0,0"},'
                        '"operation":"go","oid":"DEV2_OPENVPN","success":true}')
        DEV2_PPTPVPN = ('{"data":{"enable":"0","stack":"0,0,0,0,0,0"},'
                        '"operation":"go","oid":"DEV2_PPTPVPN","success":true}')
        DEV2_OVPN_CLIENT = ('{"data":[{"connAct":"1","stack":"1,0,0,0,0,0"}, {"connAct":"1","stack":"2,0,0,0,0,0"},'
                            '{"connAct":"0","stack":"3,0,0,0,0,0"}, {"connAct":"0","stack":"4,0,0,0,0,0"},'
                            '{"connAct":"0","stack":"5,0,0,0,0,0"}, {"connAct":"0","stack":"6,0,0,0,0,0"},'
                            '{"connAct":"0","stack":"7,0,0,0,0,0"}, {"connAct":"0","stack":"8,0,0,0,0,0"},'
                            '{"connAct":"0","stack":"9,0,0,0,0,0"}, {"connAct":"0","stack":"10,0,0,0,0,0"}],'
                            '"operation":"gl","oid":"DEV2_OVPN_CLIENT","success":true}')
        DEV2_PVPN_CLIENT = ('{"data":[{"connAct":"0","stack":"1,0,0,0,0,0"}, {"connAct":"0","stack":"2,0,0,0,0,0"},'
                            '{"connAct":"1","stack":"3,0,0,0,0,0"}, {"connAct":"0","stack":"4,0,0,0,0,0"},'
                            '{"connAct":"0","stack":"5,0,0,0,0,0"}, {"connAct":"0","stack":"6,0,0,0,0,0"},'
                            '{"connAct":"0","stack":"7,0,0,0,0,0"}, {"connAct":"0","stack":"8,0,0,0,0,0"},'
                            '{"connAct":"0","stack":"9,0,0,0,0,0"}, {"connAct":"0","stack":"10,0,0,0,0,0"}],'
                            '"operation":"gl","oid":"DEV2_PVPN_CLIENT","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_OPENVPN' in data_str:
                    return 200, DEV2_OPENVPN
                elif 'DEV2_PPTPVPN' in data_str:
                    return 200, DEV2_PPTPVPN
                elif 'DEV2_OVPN_CLIENT' in data_str:
                    return 200, DEV2_OVPN_CLIENT
                elif 'DEV2_PVPN_CLIENT' in data_str:
                    return 200, DEV2_PVPN_CLIENT
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        status = client.get_vpn_status()

        self.assertIsInstance(status, VPNStatus)
        self.assertEqual(status.openvpn_enable, True)
        self.assertEqual(status.pptpvpn_enable, False)
        self.assertEqual(status.openvpn_clients_total, 2)
        self.assertEqual(status.pptpvpn_clients_total, 1)

    def test_set_vpn(self) -> None:
        response = '{"success":true, "errorcode":0}'

        check_url = ''
        check_data = ''

        class TPLinkEXClientTest(TPLinkEXClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False):
                nonlocal check_url, check_data
                check_url = url
                check_data = data_str
                return 200, response

        client = TPLinkEXClientTest('', '')
        client.set_vpn(VPN.OPEN_VPN, True)

        self.assertIn('http:///cgi_gdpr?9?_=', check_url)
        self.assertEqual(check_data, '{"data":{"stack":"0,0,0,0,0,0","pstack":"0,0,0,0,0,0",'
                                     '"enable":"1"},"operation":"so","oid":"DEV2_OPENVPN"}')

    def test_get_lte_status(self) -> None:

        DEV2_LTE_LINK_CFG = ('{"data":{"enable":"1","wispConnStat":"0","networkType":"3","endcStatus":"-1",'
                             '"connectedBand":"B3","availableBand":"B3","roamingStatus":"0","connectStatus":"4",'
                             '"simStatus":"3","simCardNumber":"0","simCardType":"0","simCardState":"1",'
                             '"simCardImsi":"0","simCardGid1":"010XXXFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",'
                             '"dataSwitch":"1","roamSwitch":"0","prefNet":"3","timeFactroyFlag":"0",'
                             '"wlanFactoryFlag":"0","smsScEnable":"0","smsScAddress":"491712121212",'
                             '"signalStrength":"0","ipv4":"10.171.53.12","dns1v4":"62.109.121.17",'
                             '"dns2v4":"62.109.121.18","ipv4_mtu":"1500","ipv6":"2a02:3036:282:7376",'
                             '"ipv6PrefixLen":"64","dns1v6":"2a02:3018:0","dns2v6":"2a02:3018:0:40ff::bbbb",'
                             '"ipv6_mtu":"1500","ifName":"rmnet_data0","gatewayV4":"10.171.53.2",'
                             '"gatewayV6":"fe80::4d7c:fa07","netmask":"255.255.255.248","__indexPrimaryServingCell":"",'
                             '"stack":"1,0,0,0,0,0"},"operation":"go","oid":"DEV2_LTE_LINK_CFG","success":true}')
        DEV2_XTP_LTE_INTF_CFG = ('{"data":{"enable":"1","freeDurationEnabled":"0","freeDurationWhenRoaming":"0",'
                                 '"freeDurationStart":"00:00","freeDurationEnd":"00:00","cfgModified":"0",'
                                 '"dailyFlow":"294896362.0000","currentDate":"1770073200","ledLimitReached":"1",'
                                 '"allowDialOnce":"0","enableDataLimit":"0","autoDisconnect":"1","dataLimit":"0",'
                                 '"limitType":"0","limitation":"0","warningPercent":"90","warnSimNumber":"",'
                                 '"needSmsTip":"0","enablePaymentDay":"1","nextDue":"1772233200","paymentDay":"28",'
                                 '"adjustStatistics":"-1","curStatistics":"0","curConnTime":"1545647",'
                                 '"totalStatistics":"38819729967.0000","totalConnTime":"84667","rxFlow":"0",'
                                 '"txFlow":"0","curRxSpeed":"31921","curTxSpeed":"28242","plmnLock":"0",'
                                 '"enablePushNotification":"0","stack":"1,0,0,0,0,0"},"operation":"go",'
                                 '"oid":"DEV2_XTP_LTE_INTF_CFG","success":true}')
        DEV2_LTE_NET_STATUS = ('{"data":{"ussdSessionStatus":"0","ussdStatus":"0","smsUnreadCount":"0",'
                               '"smsSendCause":"0","smsSendResult":"3","rfSwitch":"1","sigLevel":"0","connStat":"4",'
                               '"roamStat":"0","regStat":"1","netType":"3","srvStat":"2","rfInfoChannel":"0",'
                               '"rfInfoBand":"0","rfInfoIf":"0","rfInfoRat":"0","rfInfoRssi":"0","rfInfoRsrp":"0",'
                               '"rfInfoRsrq":"0","rfInfoSnr":"0","rfInfoEcio":"0","region":"","callStatus":"0",'
                               '"stack":"1,0,0,0,0,0"},"operation":"go","oid":"DEV2_LTE_NET_STATUS","success":true}')
        DEV2_LTE_PROF_STAT = ('{"data":{"activeProfType":"0","activeProfIndex":"0","spn":"","ispWhich":"0",'
                              '"ispCount":"3","ispMnc":"3","ispMcc":"262","ispName":"O2 2025","usrWhich":"0",'
                              '"usrCount":"1","usrMnc":"3","usrMcc":"262","stack":"1,0,0,0,0,0"},"operation":"go",'
                              '"oid":"DEV2_LTE_PROF_STAT","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            self._token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_LTE_LINK_CFG' in data_str:
                    return 200, DEV2_LTE_LINK_CFG
                elif 'DEV2_XTP_LTE_INTF_CFG' in data_str:
                    return 200, DEV2_XTP_LTE_INTF_CFG
                elif 'DEV2_LTE_NET_STATUS' in data_str:
                    return 200, DEV2_LTE_NET_STATUS
                elif 'DEV2_LTE_PROF_STAT' in data_str:
                    return 200, DEV2_LTE_PROF_STAT
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        status = client.get_lte_status()

        self.assertIsInstance(status, LTEStatus)

        self.assertIsInstance(status, LTEStatus)
        self.assertEqual(status.enable, 1)
        self.assertEqual(status.connect_status, 4)
        self.assertEqual(status.network_type, 3)
        self.assertEqual(status.sim_status, 3)
        self.assertEqual(status.sig_level, 0)
        self.assertEqual(status.total_statistics, 38819729967)
        self.assertEqual(status.cur_rx_speed, 31921)
        self.assertEqual(status.cur_tx_speed, 28242)
        self.assertEqual(status.sms_unread_count, 0)
        self.assertEqual(status.rsrp, 0)
        self.assertEqual(status.rsrq, 0)
        self.assertEqual(status.snr, 0)
        self.assertEqual(status.isp_name, 'O2 2025')

    def test_get_lte_status_with_serving_cell_info(self) -> None:

        DEV2_LTE_LINK_CFG = ('{"data":{"enable":"1","wispConnStat":"0","networkType":"8","endcStatus":"-1",'
                             '"connectedBand":"B3","availableBand":"B3","roamingStatus":"0","connectStatus":"4",'
                             '"simStatus":"3","simCardNumber":"0","simCardType":"0","simCardState":"1",'
                             '"simCardImsi":"0","simCardGid1":"010XXXFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",'
                             '"dataSwitch":"1","roamSwitch":"0","prefNet":"3","timeFactroyFlag":"0",'
                             '"wlanFactoryFlag":"0","smsScEnable":"0","smsScAddress":"491712121212",'
                             '"signalStrength":"0","ipv4":"10.171.53.12","dns1v4":"62.109.121.17",'
                             '"dns2v4":"62.109.121.18","ipv4_mtu":"1500","ipv6":"2a02:3036:282:7376",'
                             '"ipv6PrefixLen":"64","dns1v6":"2a02:3018:0","dns2v6":"2a02:3018:0:40ff::bbbb",'
                             '"ipv6_mtu":"1500","ifName":"rmnet_data0","gatewayV4":"10.171.53.2",'
                             '"gatewayV6":"fe80::4d7c:fa07","netmask":"255.255.255.248","__indexPrimaryServingCell":"",'
                             '"stack":"1,0,0,0,0,0"},"operation":"go","oid":"DEV2_LTE_LINK_CFG","success":true}')
        DEV2_XTP_LTE_INTF_CFG = ('{"data":{"enable":"1","freeDurationEnabled":"0","freeDurationWhenRoaming":"0",'
                                 '"freeDurationStart":"00:00","freeDurationEnd":"00:00","cfgModified":"0",'
                                 '"dailyFlow":"294896362.0000","currentDate":"1770073200","ledLimitReached":"1",'
                                 '"allowDialOnce":"0","enableDataLimit":"0","autoDisconnect":"1","dataLimit":"0",'
                                 '"limitType":"0","limitation":"0","warningPercent":"90","warnSimNumber":"",'
                                 '"needSmsTip":"0","enablePaymentDay":"1","nextDue":"1772233200","paymentDay":"28",'
                                 '"adjustStatistics":"-1","curStatistics":"0","curConnTime":"1545647",'
                                 '"totalStatistics":"38819729967.0000","totalConnTime":"84667","rxFlow":"0",'
                                 '"txFlow":"0","curRxSpeed":"31921","curTxSpeed":"28242","plmnLock":"0",'
                                 '"enablePushNotification":"0","stack":"1,0,0,0,0,0"},"operation":"go",'
                                 '"oid":"DEV2_XTP_LTE_INTF_CFG","success":true}')
        DEV2_LTE_NET_STATUS = ('{"data":{"ussdSessionStatus":"0","ussdStatus":"0","smsUnreadCount":"0",'
                               '"smsSendCause":"0","smsSendResult":"3","rfSwitch":"1","sigLevel":"0","connStat":"4",'
                               '"roamStat":"0","regStat":"1","netType":"3","srvStat":"2","rfInfoChannel":"0",'
                               '"rfInfoBand":"0","rfInfoIf":"0","rfInfoRat":"0","rfInfoRssi":"0","rfInfoRsrp":"0",'
                               '"rfInfoRsrq":"0","rfInfoSnr":"0","rfInfoEcio":"0","region":"","callStatus":"0",'
                               '"stack":"1,0,0,0,0,0"},"operation":"go","oid":"DEV2_LTE_NET_STATUS","success":true}')
        DEV2_LTE_PROF_STAT = ('{"data":{"activeProfType":"0","activeProfIndex":"0","spn":"","ispWhich":"0",'
                              '"ispCount":"3","ispMnc":"3","ispMcc":"262","ispName":"O2 2025","usrWhich":"0",'
                              '"usrCount":"1","usrMnc":"3","usrMcc":"262","stack":"1,0,0,0,0,0"},"operation":"go",'
                              '"oid":"DEV2_LTE_PROF_STAT","success":true}')
        DEV2_LTE_SERVING_CELL_INFO = ('{"data":[{"networkType": "-1", "cellConnectionStatus": "0", "band": "0",'
                                      '"cid": "", "PCI": "", "TAC": "", "upBandWidth": "0", "downBandWidth": "0",'
                                      '"upFreq": "0", "downFreq": "0", "signalStrength": "0", "SSRSRP": "0",'
                                      '"SSRSRQ": "0", "SSSINR": "0", "txPowerPUCCH": "0", "upMCS": "0",'
                                      '"downMCS": "0", "ARFCN": "0", "RSRP": "0", "RSRQ": "0", "SNR": "0",'
                                      '"PSC": "", "LAC": "", "RSSI": "0", "CQI": "0", "RI": "0", "PMI": "0",'
                                      '"tbSize": "0", "numRbs": "0", "downlinkModType": "", "uplinkModType": "",'
                                      '"nodeBId": "", "CGI": "", "stack": "1,1,0,0,0,0"}, {"networkType": "-1",'
                                      '"cellConnectionStatus": "0", "band": "0", "cid": "", "PCI": "", "TAC": "",'
                                      '"upBandWidth": "0", "downBandWidth": "0", "upFreq": "0", "downFreq": "0",'
                                      '"signalStrength": "0", "SSRSRP": "0", "SSRSRQ": "0", "SSSINR": "0",'
                                      '"txPowerPUCCH": "0", "upMCS": "0", "downMCS": "0", "ARFCN": "0", "RSRP": "0",'
                                      '"RSRQ": "0", "SNR": "0", "PSC": "", "LAC": "", "RSSI": "0", "CQI": "0",'
                                      '"RI": "0", "PMI": "0", "tbSize": "0", "numRbs": "0", "downlinkModType": "",'
                                      '"uplinkModType": "", "nodeBId": "", "CGI": "", "stack": "1,2,0,0,0,0"},'
                                      '{"networkType": "8", "cellConnectionStatus": "1", "band": "41",'
                                      '"cid": "5322932396", "PCI": "541", "TAC": "32022", "upBandWidth": "70000",'
                                      '"downBandWidth": "70000", "upFreq": "4053", "downFreq": "5135",'
                                      '"signalStrength": "4", "SSRSRP": "-85", "SSRSRQ": "-11", "SSSINR": "270",'
                                      '"txPowerPUCCH": "150", "upMCS": "19", "downMCS": "6", "ARFCN": "867326",'
                                      '"RSRP": "0", "RSRQ": "0", "SNR": "0", "PSC": "", "LAC": "", "RSSI": "0",'
                                      '"CQI": "11", "RI": "4", "PMI": "0", "tbSize": "0", "numRbs": "1",'
                                      '"downlinkModType": "16QAM", "uplinkModType": "64QAM", "nodeBId": "043D91",'
                                      '"CGI": "DA00043D91032F26", "stack": "1,3,0,0,0,0"}, {"networkType": "0",'
                                      '"cellConnectionStatus": "0", "band": "0", "cid": "", "PCI": "", "TAC": "",'
                                      '"upBandWidth": "0", "downBandWidth": "0", "upFreq": "0", "downFreq": "0",'
                                      '"signalStrength": "0", "SSRSRP": "0", "SSRSRQ": "0", "SSSINR": "0",'
                                      '"txPowerPUCCH": "0", "upMCS": "0", "downMCS": "0", "ARFCN": "0", "RSRP": "0",'
                                      '"RSRQ": "0", "SNR": "0", "PSC": "", "LAC": "", "RSSI": "0", "CQI": "0",'
                                      '"RI": "0", "PMI": "0", "tbSize": "0", "numRbs": "0", "downlinkModType": "",'
                                      '"uplinkModType": "", "nodeBId": "", "CGI": "", "stack": "1,4,0,0,0,0"}],'
                                      '"operation":"go", "oid":"DEV2_LTE_PROF_STAT","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            self._token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_LTE_LINK_CFG' in data_str:
                    return 200, DEV2_LTE_LINK_CFG
                elif 'DEV2_XTP_LTE_INTF_CFG' in data_str:
                    return 200, DEV2_XTP_LTE_INTF_CFG
                elif 'DEV2_LTE_NET_STATUS' in data_str:
                    return 200, DEV2_LTE_NET_STATUS
                elif 'DEV2_LTE_PROF_STAT' in data_str:
                    return 200, DEV2_LTE_PROF_STAT
                elif 'DEV2_LTE_SERVING_CELL_INFO' in data_str:
                    return 200, DEV2_LTE_SERVING_CELL_INFO
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        status = client.get_lte_status()

        self.assertIsInstance(status, LTEStatus)

        self.assertIsInstance(status, LTEStatus)
        self.assertEqual(status.enable, 1)
        self.assertEqual(status.connect_status, 4)
        self.assertEqual(status.network_type, 8)
        self.assertEqual(status.sim_status, 3)
        self.assertEqual(status.sig_level, 4)
        self.assertEqual(status.total_statistics, 38819729967)
        self.assertEqual(status.cur_rx_speed, 31921)
        self.assertEqual(status.cur_tx_speed, 28242)
        self.assertEqual(status.sms_unread_count, 0)
        self.assertEqual(status.rsrp, -85)
        self.assertEqual(status.rsrq, -11)
        self.assertEqual(status.snr, 270)
        self.assertEqual(status.isp_name, 'O2 2025')

    def test_get_lte_serving_cells(self) -> None:
        DEV2_LTE_SERVING_CELL_INFO = (
            '{"data":[{"networkType": "3", "cellConnectionStatus": "1", "band": "3", "ARFCN": "1300",'
            '"downBandWidth": "20000", "downFreq": "1815", "downlinkModType": "QPSK", "uplinkModType": "16QAM",'
            '"CQI": "9", "RI": "1", "numRbs": "8", "RSRP": "-70", "RSRQ": "-6"},'
            '{"networkType": "8", "cellConnectionStatus": "1", "band": "7", "ARFCN": "536170",'
            '"downBandWidth": "15000", "downFreq": "2680", "downlinkModType": "256QAM", "uplinkModType": "64QAM",'
            '"CQI": "15", "RI": "2", "numRbs": "24", "RSRP": "-69", "RSRQ": "-11"},'
            '{"networkType": "3", "cellConnectionStatus": "0", "band": "1", "ARFCN": "100",'
            '"downBandWidth": "0", "downFreq": "0", "downlinkModType": "", "uplinkModType": "",'
            '"CQI": "0", "RI": "0", "numRbs": "0", "RSRP": "0", "RSRQ": "0"}],'
            '"operation":"go", "oid":"DEV2_LTE_SERVING_CELL_INFO","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_LTE_SERVING_CELL_INFO' in data_str:
                    return 200, DEV2_LTE_SERVING_CELL_INFO
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        cells = client.get_lte_serving_cells()

        self.assertIsInstance(cells, list)
        self.assertEqual(len(cells), 2)
        self.assertIsInstance(cells[0], ServingCell)
        self.assertEqual(cells[0].network_type, 3)
        self.assertEqual(cells[0].band, 3)
        self.assertEqual(cells[0].arfcn, 1300)
        self.assertEqual(cells[0].downlink_bandwidth, 20)
        self.assertEqual(cells[0].downlink_frequency, 1815)
        self.assertEqual(cells[0].rsrp, -70)
        self.assertEqual(cells[0].rsrq, -6)
        self.assertEqual(cells[1].network_type, 8)
        self.assertEqual(cells[1].band, 7)
        self.assertEqual(cells[1].downlink_bandwidth, 15)
        self.assertEqual(cells[1].downlink_modulation, '256QAM')
        # This fixture has no PCI/cid keys, so identity stays unset.
        self.assertIsNone(cells[0].pci)
        self.assertIsNone(cells[0].cell_id)
        self.assertIsNone(cells[1].pci)
        self.assertIsNone(cells[1].cell_id)
        self.assertFalse(client._lte_serving_cell_identity)

    def test_get_lte_serving_cells_identity(self) -> None:
        # Archer NX200 sample: connected NR row reports decimal PCI and NCI.
        DEV2_LTE_SERVING_CELL_INFO = (
            '{"data":[{"networkType": "3", "cellConnectionStatus": "1", "band": "3", "ARFCN": "1300",'
            '"downBandWidth": "20000", "downFreq": "1815", "downlinkModType": "QPSK", "uplinkModType": "16QAM",'
            '"CQI": "9", "RI": "1", "numRbs": "8", "RSRP": "-70", "RSRQ": "-6", "PCI": "211", "cid": "1715004"},'
            '{"networkType": "8", "cellConnectionStatus": "1", "band": "41", "ARFCN": "867326",'
            '"downBandWidth": "70000", "downFreq": "5135", "downlinkModType": "16QAM", "uplinkModType": "64QAM",'
            '"CQI": "11", "RI": "4", "numRbs": "1", "RSRP": "0", "RSRQ": "0", "PCI": "541", "cid": "5322932396"},'
            '{"networkType": "3", "cellConnectionStatus": "0", "band": "1", "ARFCN": "100",'
            '"downBandWidth": "0", "downFreq": "0", "downlinkModType": "", "uplinkModType": "",'
            '"CQI": "0", "RI": "0", "numRbs": "0", "RSRP": "0", "RSRQ": "0", "PCI": "", "cid": ""}],'
            '"operation":"gl", "oid":"DEV2_LTE_SERVING_CELL_INFO","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_LTE_SERVING_CELL_INFO' in data_str:
                    self.last_serving_cell_request = data_str
                    return 200, DEV2_LTE_SERVING_CELL_INFO
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        cells = client.get_lte_serving_cells()

        self.assertIn('"PCI":""', client.last_serving_cell_request)
        self.assertIn('"cid":""', client.last_serving_cell_request)
        self.assertTrue(client._lte_serving_cell_identity)
        self.assertEqual(len(cells), 2)
        self.assertEqual((cells[0].pci, cells[0].cell_id), (211, 1715004))
        self.assertEqual((cells[1].pci, cells[1].cell_id), (541, 5322932396))

    def test_get_lte_serving_cells_empty_identity(self) -> None:
        DEV2_LTE_SERVING_CELL_INFO = (
            '{"data":[{"networkType": "8", "cellConnectionStatus": "1", "band": "41", "ARFCN": "867326",'
            '"downBandWidth": "70000", "downFreq": "5135", "downlinkModType": "16QAM", "uplinkModType": "64QAM",'
            '"CQI": "11", "RI": "4", "numRbs": "1", "RSRP": "0", "RSRQ": "0", "PCI": "", "cid": "268435455"}],'
            '"operation":"gl", "oid":"DEV2_LTE_SERVING_CELL_INFO","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_LTE_SERVING_CELL_INFO' in data_str:
                    return 200, DEV2_LTE_SERVING_CELL_INFO
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        cells = client.get_lte_serving_cells()

        self.assertEqual(len(cells), 1)
        self.assertIsNone(cells[0].pci)
        # The LTE unset ECI must not hide the same number when it is an NR NCI.
        self.assertEqual(cells[0].cell_id, 268435455)

    def test_get_lte_serving_cells_lte_unset_cell_id(self) -> None:
        DEV2_LTE_SERVING_CELL_INFO = (
            '{"data":[{"networkType": "3", "cellConnectionStatus": "1", "band": "3", "ARFCN": "1300",'
            '"downBandWidth": "20000", "downFreq": "1815", "downlinkModType": "QPSK", "uplinkModType": "16QAM",'
            '"CQI": "9", "RI": "1", "numRbs": "8", "RSRP": "-70", "RSRQ": "-6", "PCI": "0", "cid": "268435455"}],'
            '"operation":"gl", "oid":"DEV2_LTE_SERVING_CELL_INFO","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_LTE_SERVING_CELL_INFO' in data_str:
                    return 200, DEV2_LTE_SERVING_CELL_INFO
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        cell = client.get_lte_serving_cells()[0]

        self.assertEqual(cell.pci, 0)
        self.assertIsNone(cell.cell_id)

    def test_get_lte_serving_cells_identity_fallback(self) -> None:
        RADIO = (
            '{"data":[{"networkType": "3", "cellConnectionStatus": "1", "band": "3", "ARFCN": "1300",'
            '"downBandWidth": "20000", "downFreq": "1815", "downlinkModType": "QPSK", "uplinkModType": "16QAM",'
            '"CQI": "9", "RI": "1", "numRbs": "8", "RSRP": "-70", "RSRQ": "-6"}],'
            '"operation":"gl", "oid":"DEV2_LTE_SERVING_CELL_INFO","success":true}')
        requests = []

        class TPLinkEXClientTest(TPLinkEXClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_LTE_SERVING_CELL_INFO' in data_str:
                    requests.append(data_str)
                    if '"PCI":""' in data_str:
                        raise ClientError('unknown attribute')
                    return 200, RADIO
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        cells = client.get_lte_serving_cells()

        self.assertEqual(len(requests), 2)
        self.assertFalse(client._lte_serving_cell_identity)
        self.assertEqual(cells[0].band, 3)
        self.assertIsNone(cells[0].pci)
        self.assertIsNone(cells[0].cell_id)

        cells = client.get_lte_serving_cells()
        self.assertEqual(len(requests), 3)
        self.assertNotIn('"PCI":""', requests[-1])
        self.assertEqual(cells[0].arfcn, 1300)

    def test_get_lte_serving_cells_identity_timeout(self) -> None:
        class TPLinkEXClientTest(TPLinkEXClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_LTE_SERVING_CELL_INFO' in data_str:
                    raise Timeout('timed out')
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        with self.assertRaises(Timeout):
            client.get_lte_serving_cells()
        self.assertIsNone(client._lte_serving_cell_identity)

    def test_get_lte_serving_cells_identity_error_after_support(self) -> None:
        DEV2_LTE_SERVING_CELL_INFO = (
            '{"data":[{"networkType": "8", "cellConnectionStatus": "1", "band": "41", "ARFCN": "867326",'
            '"downBandWidth": "70000", "downFreq": "5135", "downlinkModType": "16QAM", "uplinkModType": "64QAM",'
            '"CQI": "11", "RI": "4", "numRbs": "1", "RSRP": "0", "RSRQ": "0", "PCI": "541", "cid": "5322932396"}],'
            '"operation":"gl", "oid":"DEV2_LTE_SERVING_CELL_INFO","success":true}')
        fail = {'armed': False}

        class TPLinkEXClientTest(TPLinkEXClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_LTE_SERVING_CELL_INFO' in data_str:
                    if fail['armed']:
                        raise ClientError('temporary failure')
                    return 200, DEV2_LTE_SERVING_CELL_INFO
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        self.assertEqual(client.get_lte_serving_cells()[0].pci, 541)
        fail['armed'] = True
        with self.assertRaises(ClientError):
            client.get_lte_serving_cells()
        self.assertTrue(client._lte_serving_cell_identity)

    def test_get_lte_serving_cells_empty(self) -> None:
        DEV2_LTE_SERVING_CELL_INFO = (
            '{"data":[{"networkType": "3", "cellConnectionStatus": "0", "band": "3", "ARFCN": "1300",'
            '"downBandWidth": "0", "downFreq": "0", "downlinkModType": "", "uplinkModType": "",'
            '"CQI": "0", "RI": "0", "numRbs": "0", "RSRP": "0", "RSRQ": "0"}],'
            '"operation":"go", "oid":"DEV2_LTE_SERVING_CELL_INFO","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_LTE_SERVING_CELL_INFO' in data_str:
                    return 200, DEV2_LTE_SERVING_CELL_INFO
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        cells = client.get_lte_serving_cells()

        self.assertIsInstance(cells, list)
        self.assertEqual(len(cells), 0)

    def test_send_sms(self) -> None:
        check_url = ''
        check_data = ''

        class TPLinkEXClientTest(TPLinkEXClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False):
                nonlocal check_url, check_data
                check_url = url
                check_data = data_str
                return 200, '{}'

        client = TPLinkEXClientTest('', '')
        client.send_sms('534324724234', 'test sms')

        self.assertIn('http:///cgi_gdpr?9?_', check_url)
        self.assertEqual(check_data, ('{"data":{"stack":"0,0,0,0,0,0","pstack":"0,0,0,0,0,0","index":"1", '
                                      '"to":"534324724234", "textContent":"test sms"},"operation":"so",'
                                      '"oid":"DEV2_LTE_SMS_SENDNEWMSG"}'))

    def test_send_sms_multiline(self) -> None:
        check_data = ''

        class TPLinkEXClientTest(TPLinkEXClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False):
                nonlocal check_data
                check_data = data_str
                return 200, '{}'

        client = TPLinkEXClientTest('', '')
        client.send_sms('534324724234', 'Line one\nLine two')

        self.assertEqual(check_data, ('{"data":{"stack":"0,0,0,0,0,0","pstack":"0,0,0,0,0,0","index":"1", '
                                      '"to":"534324724234", "textContent":"Line one\\nLine two"},"operation":"so",'
                                      '"oid":"DEV2_LTE_SMS_SENDNEWMSG"}'))

    def test_get_sms(self) -> None:
        DEV2_LTE_SMS_RECVMSGBOX = ('{"data":{"totalNumber":"2","unreadNumber":"0","pageNumber":"0",'
                                   '"amountPerPage":"0","stack":"0,0,0,0,0,0"},"operation":"go",'
                                   '"oid":"DEV2_LTE_SMS_RECVMSGBOX","success":true}')
        DEV2_LTE_SMS_RECVMSGENTRY = ('{"data":[{"index":"2","from":"sender2","content":"text first",'
                                     '"receivedTime":"2024-11-15 22:23:59","unread":"0",'
                                     '"stack":"2,0,0,0,0,0"},{"index":"1","from":"sender1",'
                                     '"content":"text second","receivedTime":"2024-11-15 22:28:09",'
                                     '"unread":"1","stack":"1,0,0,0,0,0"}],'
                                     '"operation":"gl","oid":"DEV2_LTE_SMS_RECVMSGENTRY","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_LTE_SMS_RECVMSGBOX' in data_str and '"operation":"go"' in data_str:
                    return 200, DEV2_LTE_SMS_RECVMSGBOX
                elif 'DEV2_LTE_SMS_RECVMSGBOX' in data_str:
                    return 200, '{}'
                elif 'DEV2_LTE_SMS_RECVMSGENTRY' in data_str:
                    return 200, DEV2_LTE_SMS_RECVMSGENTRY
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        messages = client.get_sms()

        self.assertEqual(len(messages), 2)
        self.assertIsInstance(messages[0], SMS)
        self.assertEqual(messages[0].id, 2)
        self.assertEqual(messages[0].sender, 'sender2')
        self.assertEqual(messages[0].content, 'text first')
        self.assertEqual(messages[0].received_at, datetime.fromisoformat('2024-11-15 22:23:59'))
        self.assertEqual(messages[0].unread, False)
        self.assertIsInstance(messages[1], SMS)
        self.assertEqual(messages[1].id, 1)
        self.assertEqual(messages[1].sender, 'sender1')
        self.assertEqual(messages[1].content, 'text second')
        self.assertEqual(messages[1].received_at, datetime.fromisoformat('2024-11-15 22:28:09'))
        self.assertEqual(messages[1].unread, True)

    def test_get_sms_total_only_after_page_selected(self) -> None:
        # Archer NX500 v1.0 reports totalNumber 0 until a page has been selected
        entries = [{'index': str(i), 'from': f'sender{i}', 'content': f'text {i}',
                    'receivedTime': '2024-11-15 22:23:59', 'unread': '0', 'stack': f'{i},0,0,0,0,0'}
                   for i in range(1, 11)]

        class TPLinkEXClientTest(TPLinkEXClient):
            page = 0

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                request = loads(data_str)
                if request['oid'] == 'DEV2_LTE_SMS_RECVMSGBOX':
                    if request['operation'] == 'so':
                        self.page = int(request['data']['pageNumber'])
                        return 200, ''
                    total = str(len(entries)) if self.page else '0'
                    return 200, dumps({'data': {'totalNumber': total, 'pageNumber': str(self.page)}})
                if request['oid'] == 'DEV2_LTE_SMS_RECVMSGENTRY':
                    return 200, dumps({'data': entries[(self.page - 1) * 8:self.page * 8]})
                raise ClientException()

        client = TPLinkEXClientTest('', '')

        self.assertEqual([message.id for message in client.get_sms()], list(range(1, 11)))

    def test_get_sms_empty_after_page_selected(self) -> None:
        # SET may answer with an empty body; an empty inbox still reports totalNumber 0 after GO
        class TPLinkEXClientTest(TPLinkEXClient):
            page = 0

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                request = loads(data_str)
                if request['oid'] == 'DEV2_LTE_SMS_RECVMSGBOX':
                    if request['operation'] == 'so':
                        self.page = int(request['data']['pageNumber'])
                        return 200, ''
                    return 200, dumps({'data': {'totalNumber': '0', 'pageNumber': str(self.page)}})
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        self.assertEqual(client.get_sms(), [])
        self.assertEqual(client.page, 1)

    def test_get_sms_missing_box_slot(self) -> None:
        class TPLinkEXClientTest(TPLinkEXClient):
            def req_act(self, acts):
                return '', [None]

        self.assertEqual(TPLinkEXClientTest('', '').get_sms(), [])

    def test_get_sms_empty(self) -> None:
        DEV2_LTE_SMS_RECVMSGBOX = ('{"data":{"totalNumber":"0","unreadNumber":"0","pageNumber":"0",'
                                   '"amountPerPage":"0","stack":"0,0,0,0,0,0"},"operation":"go",'
                                   '"oid":"DEV2_LTE_SMS_RECVMSGBOX","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_LTE_SMS_RECVMSGBOX' in data_str:
                    return 200, DEV2_LTE_SMS_RECVMSGBOX
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        messages = client.get_sms()

        self.assertEqual(messages, [])

    def test_set_sms_read(self) -> None:
        DEV2_LTE_SMS_RECVMSGBOX = ('{"data":{"totalNumber":"2","unreadNumber":"0","pageNumber":"0",'
                                   '"amountPerPage":"0","stack":"0,0,0,0,0,0"},"operation":"go",'
                                   '"oid":"DEV2_LTE_SMS_RECVMSGBOX","success":true}')
        DEV2_LTE_SMS_RECVMSGENTRY = ('{"data":[{"index":"2","from":"sender2","content":"text first",'
                                     '"receivedTime":"2024-11-15 22:23:59","unread":"0",'
                                     '"stack":"2,0,0,0,0,0"},{"index":"1","from":"sender1",'
                                     '"content":"text second","receivedTime":"2024-11-15 22:28:09",'
                                     '"unread":"1","stack":"1,0,0,0,0,0"}],'
                                     '"operation":"gl","oid":"DEV2_LTE_SMS_RECVMSGENTRY","success":true}')

        check_url = ''
        check_data = ''

        class TPLinkEXClientTest(TPLinkEXClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False):
                nonlocal check_url, check_data
                if 'DEV2_LTE_SMS_RECVMSGBOX' in data_str and '"operation":"go"' in data_str:
                    return 200, DEV2_LTE_SMS_RECVMSGBOX
                elif 'DEV2_LTE_SMS_RECVMSGBOX' in data_str:
                    return 200, '{}'
                elif 'DEV2_LTE_SMS_RECVMSGENTRY' in data_str and '"operation":"gl"' in data_str:
                    return 200, DEV2_LTE_SMS_RECVMSGENTRY
                elif 'DEV2_LTE_SMS_RECVMSGENTRY' in data_str and '"operation":"so"' in data_str:
                    check_url = url
                    check_data = data_str
                    return 200, '{}'
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        client.set_sms_read(SMS(2, '', '', datetime.now(), True))

        self.assertIn('http:///cgi_gdpr?9?_', check_url)
        self.assertEqual(check_data, ('{"data":{"stack":"2,0,0,0,0,0","pstack":"0,0,0,0,0,0","unread":"0"},'
                                      '"operation":"so","oid":"DEV2_LTE_SMS_RECVMSGENTRY"}'))

    def test_delete_sms(self) -> None:
        DEV2_LTE_SMS_RECVMSGBOX = ('{"data":{"totalNumber":"2","unreadNumber":"0","pageNumber":"0",'
                                   '"amountPerPage":"0","stack":"0,0,0,0,0,0"},"operation":"go",'
                                   '"oid":"DEV2_LTE_SMS_RECVMSGBOX","success":true}')
        DEV2_LTE_SMS_RECVMSGENTRY = ('{"data":[{"index":"2","from":"sender2","content":"text first",'
                                     '"receivedTime":"2024-11-15 22:23:59","unread":"0",'
                                     '"stack":"2,0,0,0,0,0"},{"index":"1","from":"sender1",'
                                     '"content":"text second","receivedTime":"2024-11-15 22:28:09",'
                                     '"unread":"1","stack":"1,0,0,0,0,0"}],'
                                     '"operation":"gl","oid":"DEV2_LTE_SMS_RECVMSGENTRY","success":true}')

        check_url = ''
        check_data = ''

        class TPLinkEXClientTest(TPLinkEXClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False):
                nonlocal check_url, check_data
                if 'DEV2_LTE_SMS_RECVMSGBOX' in data_str and '"operation":"go"' in data_str:
                    return 200, DEV2_LTE_SMS_RECVMSGBOX
                elif 'DEV2_LTE_SMS_RECVMSGBOX' in data_str:
                    return 200, '{}'
                elif 'DEV2_LTE_SMS_RECVMSGENTRY' in data_str and '"operation":"gl"' in data_str:
                    return 200, DEV2_LTE_SMS_RECVMSGENTRY
                elif 'DEV2_LTE_SMS_RECVMSGENTRY' in data_str and '"operation":"do"' in data_str:
                    check_url = url
                    check_data = data_str
                    return 200, '{}'
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        client.delete_sms(SMS(2, '', '', datetime.now(), True))

        self.assertIn('http:///cgi_gdpr?9?_', check_url)
        self.assertEqual(check_data, ('{"data":{"stack":"2,0,0,0,0,0","pstack":"0,0,0,0,0,0"},'
                                      '"operation":"do","oid":"DEV2_LTE_SMS_RECVMSGENTRY"}'))

    def test_get_status_without_mem_proc(self) -> None:
        """EX920 leaves DEV2_MEM_STATUS / DEV2_PROC_STATUS empty; req_act
        keeps None slots. get_status must not IndexError (HA #393).
        """
        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.4.1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        DEV2_ADT_WAN = ('{"data":[{"enable":"1","MACAddr":"BF-75-44-4C-DC-9E","connIPv4Address":"192.168.30.55",'
                        '"connIPv4Gateway":"192.168.30.1","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                        '"oid":"DEV2_ADT_WAN","success":true}')
        DEV2_ADT_WIFI_COMMON = ('{"data":[{"primaryEnable":"1","guestEnable":"0","stack":"1,0,0,0,0,0"}],'
                                '"operation":"gl","oid":"DEV2_ADT_WIFI_COMMON","success":true}')
        DEV2_HOST_ENTRY = ('{"data":[{"active":"1","X_TP_LanConnType":"0","physAddress":"66-E2-02-BD-B5-1B",'
                           '"IPAddress":"192.168.30.10","hostName":"host1","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                           '"oid":"DEV2_HOST_ENTRY","success":true}')
        EMPTY_OID = '{"success":true,"errorcode":0}'

        class TPLinkEXClientTest(TPLinkEXClient):
            self._token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if method == 'GET' or not data_str:
                    return 200, ''
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                elif 'DEV2_ADT_WAN' in data_str:
                    return 200, DEV2_ADT_WAN
                elif 'DEV2_ADT_WIFI_COMMON' in data_str:
                    return 200, DEV2_ADT_WIFI_COMMON
                elif 'DEV2_HOST_ENTRY' in data_str:
                    return 200, DEV2_HOST_ENTRY
                elif 'DEV2_MEM_STATUS' in data_str or 'DEV2_PROC_STATUS' in data_str:
                    return 200, EMPTY_OID
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        status = client.get_status()

        self.assertEqual(status.lan_macaddr, 'A0-28-84-DE-DD-5C')
        self.assertEqual(status.wired_total, 1)
        self.assertEqual(status.clients_total, 1)
        self.assertIsNone(status.mem_usage)
        self.assertIsNone(status.cpu_usage)
        self.assertFalse(client._ui_page_retry_status)
        self.assertFalse(client._ui_page_access_quirk)

    def test_get_status_ex920_only_lan_wan(self) -> None:
        """EX920: WIFI / HOST / MEM / PROC return success with no data key (HA #393)."""
        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.4.1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        DEV2_ADT_WAN = ('{"data":[{"enable":"1","MACAddr":"BF-75-44-4C-DC-9E","connIPv4Address":"192.168.30.55",'
                        '"connIPv4Gateway":"192.168.30.1","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                        '"oid":"DEV2_ADT_WAN","success":true}')
        EMPTY_OID = '{"success":true,"errorcode":0}'

        class TPLinkEXClientTest(TPLinkEXClient):
            self._token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if method == 'GET' or not data_str:
                    return 200, ''
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                elif 'DEV2_ADT_WAN' in data_str:
                    return 200, DEV2_ADT_WAN
                elif any(oid in data_str for oid in (
                        'DEV2_ADT_WIFI_COMMON', 'DEV2_HOST_ENTRY',
                        'DEV2_MEM_STATUS', 'DEV2_PROC_STATUS')):
                    return 200, EMPTY_OID
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        status = client.get_status()

        self.assertEqual(status.lan_macaddr, 'A0-28-84-DE-DD-5C')
        self.assertEqual(status.lan_ipv4_addr, '192.168.4.1')
        self.assertEqual(status.wan_ipv4_addr, '192.168.30.55')
        self.assertIsNone(status.wifi_2g_enable)
        self.assertEqual(status.clients_total, 0)
        self.assertIsNone(status.mem_usage)
        self.assertIsNone(status.cpu_usage)
        self.assertFalse(client._ui_page_retry_status)
        self.assertFalse(client._ui_page_retry_map)
        self.assertFalse(client._ui_page_access_quirk)

    def test_get_ipv4_reservations_empty_oid(self) -> None:
        class TPLinkEXClientTest(TPLinkEXClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if method == 'GET' or not data_str:
                    return 200, ''
                if 'DEV2_DHCPV4_POOL_STATICADDR' in data_str:
                    return 200, '{"success":true,"errorcode":0}'
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        self.assertEqual(client.get_ipv4_reservations(), [])
        self.assertFalse(client._ui_page_retry_dhcp)

    def test_get_status_page_access_recovers_mem_and_hosts(self) -> None:
        """XGB834v-style page ACL (#257): MEM/PROC only after status.htm,
        Wi-Fi/hosts only after networkMap.htm.
        """
        EMPTY_OID = '{"success":true,"errorcode":0}'
        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.1.1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        DEV2_ADT_WAN = ('{"data":[{"enable":"1","MACAddr":"BF-75-44-4C-DC-9E","connIPv4Address":"203.0.113.10",'
                        '"connIPv4Gateway":"203.0.113.1","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                        '"oid":"DEV2_ADT_WAN","success":true}')
        DEV2_ADT_WIFI_COMMON = ('{"data":[{"primaryEnable":"1","guestEnable":"0","stack":"1,0,0,0,0,0"}],'
                                '"operation":"gl","oid":"DEV2_ADT_WIFI_COMMON","success":true}')
        DEV2_HOST_ENTRY = ('{"data":[{"active":"1","X_TP_LanConnType":"1","physAddress":"66-E2-02-BD-B5-1B",'
                           '"IPAddress":"192.168.1.20","hostName":"phone","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                           '"oid":"DEV2_HOST_ENTRY","success":true}')
        DEV2_MEM_STATUS = ('{"data":{"total":"100","free":"40","stack":"0,0,0,0,0,0"},"operation":"go",'
                           '"oid":"DEV2_MEM_STATUS","success":true}')
        DEV2_PROC_STATUS = ('{"data":{"CPUUsage":"25","stack":"0,0,0,0,0,0"},"operation":"go",'
                            '"oid":"DEV2_PROC_STATUS","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            _token = True
            page = 'networkMap'

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if method == 'GET':
                    if url.endswith('status.htm'):
                        self.page = 'status'
                    elif url.endswith('networkMap.htm'):
                        self.page = 'networkMap'
                    self.pages.append(url)
                    return 200, ''
                if not data_str:
                    raise ClientException()
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                if 'DEV2_ADT_WAN' in data_str:
                    return 200, DEV2_ADT_WAN
                if 'DEV2_ADT_WIFI_COMMON' in data_str:
                    return 200, DEV2_ADT_WIFI_COMMON if self.page == 'networkMap' else EMPTY_OID
                if 'DEV2_HOST_ENTRY' in data_str:
                    return 200, DEV2_HOST_ENTRY if self.page == 'networkMap' else EMPTY_OID
                if 'DEV2_MEM_STATUS' in data_str:
                    return 200, DEV2_MEM_STATUS if self.page == 'status' else EMPTY_OID
                if 'DEV2_PROC_STATUS' in data_str:
                    return 200, DEV2_PROC_STATUS if self.page == 'status' else EMPTY_OID
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        client.pages = []
        status = client.get_status()

        self.assertTrue(client._ui_page_access_quirk)
        self.assertTrue(any(u.endswith('status.htm') for u in client.pages))
        self.assertTrue(any(u.endswith('networkMap.htm') for u in client.pages))
        self.assertEqual(client.pages[-1].split('/')[-1], 'networkMap.htm')
        self.assertAlmostEqual(status.mem_usage, 0.6)
        self.assertEqual(status.cpu_usage, 0.25)
        self.assertTrue(status.wifi_2g_enable)
        self.assertEqual(status.wifi_clients_total, 1)
        self.assertEqual(status.clients_total, 1)

    def test_get_ipv4_reservations_page_access_retry(self) -> None:
        EMPTY_OID = '{"success":true,"errorcode":0}'
        RES = ('{"data":[{"enable":"1","chaddr":"bf:75:44:4c:dc:9e","yiaddr":"192.168.1.50",'
               '"stack":"1,1,0,0,0,0"}],"operation":"gl","oid":"DEV2_DHCPV4_POOL_STATICADDR","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            _token = True
            allow_dhcp = False

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if method == 'GET':
                    if url.endswith('dhcp.htm'):
                        self.allow_dhcp = True
                    self.pages.append(url)
                    return 200, ''
                if not data_str:
                    raise ClientException()
                if 'DEV2_DHCPV4_POOL_STATICADDR' in data_str:
                    return 200, RES if self.allow_dhcp else EMPTY_OID
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        client.pages = []
        result = client.get_ipv4_reservations()

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].ipaddr, '192.168.1.50')
        self.assertTrue(client._ui_page_access_quirk)
        self.assertTrue(any(u.endswith('dhcp.htm') for u in client.pages))

    def test_get_ipv4_dhcp_leases_page_access_retry(self) -> None:
        EMPTY_OID = '{"success":true,"errorcode":0}'
        HOST = ('{"data":[{"IPAddress":"192.168.1.20","physAddress":"66-e2-02-bd-b5-1b","hostName":"phone",'
                '"leaseTimeRemaining":"3600","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                '"oid":"DEV2_HOST_ENTRY","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            _token = True
            allow_hosts = False

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if method == 'GET':
                    if url.endswith('networkMap.htm'):
                        self.allow_hosts = True
                    self.pages.append(url)
                    return 200, ''
                if not data_str:
                    raise ClientException()
                if 'DEV2_HOST_ENTRY' in data_str:
                    return 200, HOST if self.allow_hosts else EMPTY_OID
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        client.pages = []
        result = client.get_ipv4_dhcp_leases()

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].hostname, 'phone')
        self.assertTrue(client._ui_page_access_quirk)
        self.assertTrue(any(u.endswith('networkMap.htm') for u in client.pages))

    def test_get_status_map_retry_not_latched_after_it_worked(self) -> None:
        """Once hosts have come back, one empty poll must not disable the map retry (#293)."""
        EMPTY_OID = '{"success":true,"errorcode":0}'
        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.1.1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        DEV2_ADT_WAN = ('{"data":[{"enable":"1","MACAddr":"BF-75-44-4C-DC-9E","connIPv4Address":"203.0.113.10",'
                        '"connIPv4Gateway":"203.0.113.1","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                        '"oid":"DEV2_ADT_WAN","success":true}')
        DEV2_ADT_WIFI_COMMON = ('{"data":[{"primaryEnable":"1","guestEnable":"0","stack":"1,0,0,0,0,0"}],'
                                '"operation":"gl","oid":"DEV2_ADT_WIFI_COMMON","success":true}')
        DEV2_HOST_ENTRY = ('{"data":[{"active":"1","X_TP_LanConnType":"1","physAddress":"66-E2-02-BD-B5-1B",'
                           '"IPAddress":"192.168.1.20","hostName":"phone","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                           '"oid":"DEV2_HOST_ENTRY","success":true}')
        DEV2_MEM_STATUS = ('{"data":{"total":"100","free":"40","stack":"0,0,0,0,0,0"},"operation":"go",'
                           '"oid":"DEV2_MEM_STATUS","success":true}')
        DEV2_PROC_STATUS = ('{"data":{"CPUUsage":"25","stack":"0,0,0,0,0,0"},"operation":"go",'
                            '"oid":"DEV2_PROC_STATUS","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            _token = True
            page = 'status'
            degraded = False
            needs_map_page = False

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if method == 'GET':
                    if url.endswith('networkMap.htm'):
                        self.page = 'networkMap'
                    return 200, ''
                if not data_str:
                    raise ClientException()
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                if 'DEV2_ADT_WAN' in data_str:
                    return 200, DEV2_ADT_WAN
                hosts_ok = not self.degraded and (self.page == 'networkMap' or not self.needs_map_page)
                if 'DEV2_ADT_WIFI_COMMON' in data_str:
                    return 200, DEV2_ADT_WIFI_COMMON if hosts_ok else EMPTY_OID
                if 'DEV2_HOST_ENTRY' in data_str:
                    return 200, DEV2_HOST_ENTRY if hosts_ok else EMPTY_OID
                if 'DEV2_MEM_STATUS' in data_str:
                    return 200, DEV2_MEM_STATUS
                if 'DEV2_PROC_STATUS' in data_str:
                    return 200, DEV2_PROC_STATUS
                raise ClientException()

        for needs_map_page in (True, False):
            with self.subTest(needs_map_page=needs_map_page):
                client = TPLinkEXClientTest('', '')
                client.needs_map_page = needs_map_page

                self.assertEqual(client.get_status().clients_total, 1)

                client.page = 'status'
                client.degraded = True
                self.assertEqual(client.get_status().clients_total, 0)
                self.assertTrue(client._ui_page_retry_map)

                client.page = 'status'
                client.degraded = False
                self.assertEqual(client.get_status().clients_total, 1)

    def test_get_ipv4_reservations_page_retry_not_latched_after_it_worked(self) -> None:
        EMPTY_OID = '{"success":true,"errorcode":0}'
        RES = ('{"data":[{"enable":"1","chaddr":"bf:75:44:4c:dc:9e","yiaddr":"192.168.1.50",'
               '"stack":"1,1,0,0,0,0"}],"operation":"gl","oid":"DEV2_DHCPV4_POOL_STATICADDR","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            _token = True
            allow_dhcp = False
            degraded = False

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if method == 'GET':
                    if url.endswith('dhcp.htm'):
                        self.allow_dhcp = True
                    return 200, ''
                if 'DEV2_DHCPV4_POOL_STATICADDR' in data_str:
                    if self.degraded or not self.allow_dhcp:
                        return 200, EMPTY_OID
                    return 200, RES
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        self.assertEqual(len(client.get_ipv4_reservations()), 1)
        client.allow_dhcp = False
        client.degraded = True
        self.assertEqual(client.get_ipv4_reservations(), [])
        self.assertTrue(client._ui_page_retry_dhcp)
        client.degraded = False
        self.assertEqual(len(client.get_ipv4_reservations()), 1)

    def test_get_status_page_retry_survives_transient_error(self) -> None:
        """A timeout on status.htm / networkMap.htm must not permanently disable retries (#257)."""
        EMPTY_OID = '{"success":true,"errorcode":0}'
        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.1.1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        DEV2_ADT_WAN = ('{"data":[{"enable":"1","MACAddr":"BF-75-44-4C-DC-9E","connIPv4Address":"203.0.113.10",'
                        '"connIPv4Gateway":"203.0.113.1","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                        '"oid":"DEV2_ADT_WAN","success":true}')
        DEV2_ADT_WIFI_COMMON = ('{"data":[{"primaryEnable":"1","guestEnable":"0","stack":"1,0,0,0,0,0"}],'
                                '"operation":"gl","oid":"DEV2_ADT_WIFI_COMMON","success":true}')
        DEV2_HOST_ENTRY = ('{"data":[{"active":"1","X_TP_LanConnType":"1","physAddress":"66-E2-02-BD-B5-1B",'
                           '"IPAddress":"192.168.1.20","hostName":"phone","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                           '"oid":"DEV2_HOST_ENTRY","success":true}')
        DEV2_MEM_STATUS = ('{"data":{"total":"100","free":"40","stack":"0,0,0,0,0,0"},"operation":"go",'
                           '"oid":"DEV2_MEM_STATUS","success":true}')
        DEV2_PROC_STATUS = ('{"data":{"CPUUsage":"25","stack":"0,0,0,0,0,0"},"operation":"go",'
                            '"oid":"DEV2_PROC_STATUS","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            _token = True
            page = 'portForward'
            fail_status_once = True
            fail_map_once = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if method == 'GET':
                    if url.endswith('status.htm'):
                        if self.fail_status_once:
                            self.fail_status_once = False
                            raise ClientException('timeout')
                        self.page = 'status'
                    elif url.endswith('networkMap.htm'):
                        if self.fail_map_once:
                            self.fail_map_once = False
                            raise ClientException('timeout')
                        self.page = 'networkMap'
                    self.pages.append(url)
                    return 200, ''
                if not data_str:
                    raise ClientException()
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                if 'DEV2_ADT_WAN' in data_str:
                    return 200, DEV2_ADT_WAN
                if 'DEV2_ADT_WIFI_COMMON' in data_str:
                    return 200, DEV2_ADT_WIFI_COMMON if self.page == 'networkMap' else EMPTY_OID
                if 'DEV2_HOST_ENTRY' in data_str:
                    return 200, DEV2_HOST_ENTRY if self.page == 'networkMap' else EMPTY_OID
                if 'DEV2_MEM_STATUS' in data_str:
                    return 200, DEV2_MEM_STATUS if self.page == 'status' else EMPTY_OID
                if 'DEV2_PROC_STATUS' in data_str:
                    return 200, DEV2_PROC_STATUS if self.page == 'status' else EMPTY_OID
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        client.pages = []

        first = client.get_status()
        self.assertTrue(client._ui_page_retry_status)
        self.assertTrue(client._ui_page_retry_map)
        self.assertIsNone(first.mem_usage)
        self.assertIsNone(first.cpu_usage)
        self.assertEqual(first.clients_total, 0)

        second = client.get_status()
        self.assertTrue(client._ui_page_access_quirk)
        self.assertAlmostEqual(second.mem_usage, 0.6)
        self.assertEqual(second.cpu_usage, 0.25)
        self.assertEqual(second.clients_total, 1)
        self.assertTrue(second.wifi_2g_enable)

    def test_get_ipv4_reservations_page_retry_survives_transient_error(self) -> None:
        EMPTY_OID = '{"success":true,"errorcode":0}'
        RES = ('{"data":[{"enable":"1","chaddr":"bf:75:44:4c:dc:9e","yiaddr":"192.168.1.50",'
               '"stack":"1,1,0,0,0,0"}],"operation":"gl","oid":"DEV2_DHCPV4_POOL_STATICADDR","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            _token = True
            allow_dhcp = False
            fail_once = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if method == 'GET':
                    if url.endswith('dhcp.htm'):
                        if self.fail_once:
                            self.fail_once = False
                            raise ClientException('timeout')
                        self.allow_dhcp = True
                    return 200, ''
                if not data_str:
                    raise ClientException()
                if 'DEV2_DHCPV4_POOL_STATICADDR' in data_str:
                    return 200, RES if self.allow_dhcp else EMPTY_OID
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        self.assertEqual(client.get_ipv4_reservations(), [])
        self.assertTrue(client._ui_page_retry_dhcp)

        result = client.get_ipv4_reservations()
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].ipaddr, '192.168.1.50')
        self.assertTrue(client._ui_page_access_quirk)

    def test_get_status_page_retry_survives_http_5xx(self) -> None:
        """HTTP 5xx from a UI page must not permanently disable retries (#257)."""
        EMPTY_OID = '{"success":true,"errorcode":0}'
        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.1.1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        DEV2_ADT_WAN = ('{"data":[{"enable":"1","MACAddr":"BF-75-44-4C-DC-9E","connIPv4Address":"203.0.113.10",'
                        '"connIPv4Gateway":"203.0.113.1","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                        '"oid":"DEV2_ADT_WAN","success":true}')
        DEV2_ADT_WIFI_COMMON = ('{"data":[{"primaryEnable":"1","guestEnable":"0","stack":"1,0,0,0,0,0"}],'
                                '"operation":"gl","oid":"DEV2_ADT_WIFI_COMMON","success":true}')
        DEV2_HOST_ENTRY = ('{"data":[{"active":"1","X_TP_LanConnType":"1","physAddress":"66-E2-02-BD-B5-1B",'
                           '"IPAddress":"192.168.1.20","hostName":"phone","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                           '"oid":"DEV2_HOST_ENTRY","success":true}')
        DEV2_MEM_STATUS = ('{"data":{"total":"100","free":"40","stack":"0,0,0,0,0,0"},"operation":"go",'
                           '"oid":"DEV2_MEM_STATUS","success":true}')
        DEV2_PROC_STATUS = ('{"data":{"CPUUsage":"25","stack":"0,0,0,0,0,0"},"operation":"go",'
                            '"oid":"DEV2_PROC_STATUS","success":true}')

        class TPLinkEXClientTest(TPLinkEXClient):
            _token = True
            page = 'portForward'
            fail_status_once = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if method == 'GET':
                    if url.endswith('status.htm'):
                        if self.fail_status_once:
                            self.fail_status_once = False
                            return 503, 'Service Unavailable'
                        self.page = 'status'
                    elif url.endswith('networkMap.htm'):
                        self.page = 'networkMap'
                    return 200, ''
                if not data_str:
                    raise ClientException()
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                if 'DEV2_ADT_WAN' in data_str:
                    return 200, DEV2_ADT_WAN
                if 'DEV2_ADT_WIFI_COMMON' in data_str:
                    return 200, DEV2_ADT_WIFI_COMMON if self.page == 'networkMap' else EMPTY_OID
                if 'DEV2_HOST_ENTRY' in data_str:
                    return 200, DEV2_HOST_ENTRY if self.page == 'networkMap' else EMPTY_OID
                if 'DEV2_MEM_STATUS' in data_str:
                    return 200, DEV2_MEM_STATUS if self.page == 'status' else EMPTY_OID
                if 'DEV2_PROC_STATUS' in data_str:
                    return 200, DEV2_PROC_STATUS if self.page == 'status' else EMPTY_OID
                raise ClientException()

        client = TPLinkEXClientTest('', '')

        first = client.get_status()
        self.assertTrue(client._ui_page_retry_status)
        self.assertIsNone(first.mem_usage)
        self.assertIsNone(first.cpu_usage)

        second = client.get_status()
        self.assertTrue(client._ui_page_access_quirk)
        self.assertAlmostEqual(second.mem_usage, 0.6)
        self.assertEqual(second.cpu_usage, 0.25)
        self.assertEqual(second.clients_total, 1)

    def test_get_status_page_retry_latches_off_on_http_404(self) -> None:
        """HTTP 404 for a UI page means the firmware lacks it; latch retries off."""
        DEV2_ADT_LAN = ('{"data":[{"MACAddress":"a0:28:84:de:dd:5c","IPAddress":"192.168.1.1","stack":"1,0,0,0,0,0"}],'
                        '"operation":"gl","oid":"DEV2_ADT_LAN","success":true}')
        DEV2_ADT_WAN = ('{"data":[{"enable":"1","MACAddr":"BF-75-44-4C-DC-9E","connIPv4Address":"203.0.113.10",'
                        '"connIPv4Gateway":"203.0.113.1","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                        '"oid":"DEV2_ADT_WAN","success":true}')
        DEV2_ADT_WIFI_COMMON = ('{"data":[{"primaryEnable":"1","guestEnable":"0","stack":"1,0,0,0,0,0"}],'
                                '"operation":"gl","oid":"DEV2_ADT_WIFI_COMMON","success":true}')
        DEV2_HOST_ENTRY = ('{"data":[{"active":"1","X_TP_LanConnType":"0","physAddress":"66-E2-02-BD-B5-1B",'
                           '"IPAddress":"192.168.1.20","hostName":"host1","stack":"1,0,0,0,0,0"}],"operation":"gl",'
                           '"oid":"DEV2_HOST_ENTRY","success":true}')
        EMPTY_OID = '{"success":true,"errorcode":0}'

        class TPLinkEXClientTest(TPLinkEXClient):
            _token = True

            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if method == 'GET':
                    if url.endswith('status.htm'):
                        return 404, 'Not Found'
                    return 200, ''
                if not data_str:
                    raise ClientException()
                if 'DEV2_ADT_LAN' in data_str:
                    return 200, DEV2_ADT_LAN
                if 'DEV2_ADT_WAN' in data_str:
                    return 200, DEV2_ADT_WAN
                if 'DEV2_ADT_WIFI_COMMON' in data_str:
                    return 200, DEV2_ADT_WIFI_COMMON
                if 'DEV2_HOST_ENTRY' in data_str:
                    return 200, DEV2_HOST_ENTRY
                if 'DEV2_MEM_STATUS' in data_str or 'DEV2_PROC_STATUS' in data_str:
                    return 200, EMPTY_OID
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        status = client.get_status()

        self.assertIsNone(status.mem_usage)
        self.assertIsNone(status.cpu_usage)
        self.assertFalse(client._ui_page_retry_status)
        self.assertFalse(client._ui_page_access_quirk)

    def test_get_vpn_status_empty_oids(self) -> None:
        class TPLinkEXClientTest(TPLinkEXClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False):
                return 200, '{"success":true,"errorcode":0}'

        client = TPLinkEXClientTest('', '')
        status = client.get_vpn_status()
        self.assertFalse(status.openvpn_enable)
        self.assertFalse(status.pptpvpn_enable)
        self.assertEqual(status.openvpn_clients_total, 0)
        self.assertEqual(status.pptpvpn_clients_total, 0)

    def test_get_lte_serving_cells_empty_oid(self) -> None:
        class TPLinkEXClientTest(TPLinkEXClient):
            def _request(self, url, method='POST', data_str=None, encrypt=False):
                if 'DEV2_LTE_SERVING_CELL_INFO' in data_str:
                    return 200, '{"success":true,"errorcode":0}'
                raise ClientException()

        client = TPLinkEXClientTest('', '')
        self.assertEqual(client.get_lte_serving_cells(), [])

    @staticmethod
    def _dsl_client(line, channels, failure=None):
        class TPLinkEXDSLClient(TPLinkEXClient):
            def __init__(self):
                super().__init__('', '')
                self._token = True
                self.requests = []

            def req_act(self, acts):
                oid = acts[0].oid
                self.requests.append((acts[0].type, oid, acts[0].attrs))
                if failure is not None:
                    raise failure
                if oid == 'DEV2_DSL_LINE':
                    return '', [line]
                if oid == 'DEV2_DSL_CHANNEL':
                    return '', [channels]
                if oid == 'WAN_DSL_INTF_CFG':
                    return '', [[]]
                raise ClientError('unexpected OID')

        return TPLinkEXDSLClient()

    def test_get_dsl_status_ex_vx1800v_fixture(self) -> None:
        # Sanitised values captured from the verified VX1800v DEV2 model.
        line = [{
            'linkStatus': 'Up', 'X_TP_ModulationTypeUsed': 'VDSL2',
            'X_TP_AnnexType': 'Annex A', 'upstreamMaxBitRate': '18048',
            'downstreamMaxBitRate': '91323', 'upstreamNoiseMargin': '59',
            'downstreamNoiseMargin': '25', 'upstreamAttenuation': '1',
            'downstreamAttenuation': '90',
        }]
        channels = [{
            'linkEncapsulationSupported': 'G.993.2_Annex_K_PTM',
            'upstreamCurrRate': '18070', 'downstreamCurrRate': '71714',
        }]
        client = self._dsl_client(line, channels)

        result = client.get_dsl_status()

        self.assertIsInstance(result, DSLStatus)
        self.assertEqual(result.status, 'Up')
        self.assertEqual(result.modulation, 'VDSL2')
        self.assertEqual(result.annex, 'Annex A')
        self.assertEqual(result.upstream_curr_rate, 18070)
        self.assertEqual(result.downstream_curr_rate, 71714)
        self.assertEqual(result.upstream_max_rate, 18048)
        self.assertEqual(result.downstream_max_rate, 91323)
        self.assertEqual(result.upstream_noise_margin, 5.9)
        self.assertEqual(result.downstream_noise_margin, 2.5)
        self.assertEqual(result.upstream_attenuation, 0.1)
        self.assertEqual(result.downstream_attenuation, 9.0)
        self.assertEqual(client.requests, [
            (client.ActItem.GL, 'DEV2_DSL_LINE', []),
            (client.ActItem.GL, 'DEV2_DSL_CHANNEL', []),
        ])

    def test_get_dsl_status_ex_empty_line(self) -> None:
        client = self._dsl_client([], [])
        result = client.get_dsl_status()

        self.assertIsNone(result.status)
        self.assertIsNone(result.upstream_max_rate)
        self.assertFalse(result.is_up)
        self.assertEqual(client.requests, [
            (client.ActItem.GL, 'DEV2_DSL_LINE', []),
            (client.ActItem.GL, 'WAN_DSL_INTF_CFG', [
                'status', 'modulationType', 'X_TP_AnnexType',
                'upstreamCurrRate', 'downstreamCurrRate',
                'upstreamMaxRate', 'downstreamMaxRate',
                'upstreamNoiseMargin', 'downstreamNoiseMargin',
                'upstreamAttenuation', 'downstreamAttenuation', 'X_TP_UpTime',
            ]),
        ])

    def test_get_dsl_status_ex_unsupported_line_object_returns_empty(self) -> None:
        # A successful EX act with no data is the repository's unsupported-object shape.
        client = self._dsl_client(None, [])

        result = client.get_dsl_status()

        self.assertIsNone(result.status)
        self.assertEqual(client.requests, [
            (client.ActItem.GL, 'DEV2_DSL_LINE', []),
            (client.ActItem.GL, 'WAN_DSL_INTF_CFG', [
                'status', 'modulationType', 'X_TP_AnnexType',
                'upstreamCurrRate', 'downstreamCurrRate',
                'upstreamMaxRate', 'downstreamMaxRate',
                'upstreamNoiseMargin', 'downstreamNoiseMargin',
                'upstreamAttenuation', 'downstreamAttenuation', 'X_TP_UpTime',
            ]),
        ])

    def test_get_dsl_status_ex_empty_line_falls_back_to_legacy_object(self) -> None:
        class TPLinkEXLegacyDSLClient(TPLinkEXClient):
            def __init__(self):
                super().__init__('', '')
                self._token = True
                self.requests = []

            def req_act(self, acts):
                oid = acts[0].oid
                self.requests.append(oid)
                if oid == 'DEV2_DSL_LINE':
                    return '', [[]]
                if oid == 'WAN_DSL_INTF_CFG':
                    return '', [[{
                        'status': 'Up', 'modulationType': 'VDSL2',
                        'upstreamCurrRate': '1000', 'downstreamCurrRate': '2000',
                    }]]
                raise ClientError('unexpected OID')

        client = TPLinkEXLegacyDSLClient()

        result = client.get_dsl_status()

        self.assertEqual(result.status, 'Up')
        self.assertEqual(result.upstream_curr_rate, 1000)
        self.assertEqual(client.requests, ['DEV2_DSL_LINE', 'WAN_DSL_INTF_CFG'])

    def test_get_dsl_status_ex_legacy_fallback_error_propagates(self) -> None:
        class TPLinkEXLegacyErrorClient(TPLinkEXClient):
            def __init__(self):
                super().__init__('', '')
                self._token = True

            def req_act(self, acts):
                if acts[0].oid == 'DEV2_DSL_LINE':
                    return '', [[]]
                raise ClientError('legacy object failure')

        with self.assertRaises(ClientError):
            TPLinkEXLegacyErrorClient().get_dsl_status()

    def test_get_dsl_status_ex_selects_ptm_channel_in_any_position(self) -> None:
        channels = [
            {'linkEncapsulationSupported': 'Other', 'upstreamCurrRate': '1', 'downstreamCurrRate': '2'},
            {'linkEncapsulationSupported': 'G.993.2_Annex_K_PTM',
             'upstreamCurrRate': '18070', 'downstreamCurrRate': '71714'},
        ]
        result = self._dsl_client([{'linkStatus': 'Up'}], channels).get_dsl_status()

        self.assertEqual(result.upstream_curr_rate, 18070)
        self.assertEqual(result.downstream_curr_rate, 71714)

    def test_get_dsl_status_ex_missing_ptm_preserves_line_statistics(self) -> None:
        line = [{'linkStatus': 'Up', 'upstreamMaxBitRate': '18048', 'downstreamNoiseMargin': '25'}]
        result = self._dsl_client(line, [{'linkEncapsulationSupported': 'Other'}]).get_dsl_status()

        self.assertIsNone(result.upstream_curr_rate)
        self.assertEqual(result.upstream_max_rate, 18048)
        self.assertEqual(result.downstream_noise_margin, 2.5)

    def test_get_dsl_status_ex_disconnected_line(self) -> None:
        line = [{'linkStatus': 'Down', 'X_TP_ModulationType': 'VDSL2',
                 'upstreamMaxBitRate': '0', 'downstreamMaxBitRate': '43643'}]
        client = self._dsl_client(line, [])
        result = client.get_dsl_status()

        self.assertEqual(result.status, 'Down')
        self.assertEqual(result.modulation, 'VDSL2')
        self.assertEqual(result.upstream_max_rate, 0)
        self.assertEqual(result.downstream_max_rate, 43643)
        self.assertFalse(result.is_up)
        self.assertEqual([request[1] for request in client.requests], [
            'DEV2_DSL_LINE', 'DEV2_DSL_CHANNEL',
        ])

    def test_get_dsl_status_ex_missing_zero_and_malformed_values(self) -> None:
        line = [{'linkStatus': 'Up', 'upstreamNoiseMargin': '0', 'downstreamAttenuation': '0',
                 'upstreamMaxBitRate': 'bad', 'downstreamMaxBitRate': ''}]
        result = self._dsl_client(line, [{'linkEncapsulationSupported': 'G.993.2_Annex_K_PTM',
                                          'upstreamCurrRate': 'bad', 'downstreamCurrRate': '0'}]).get_dsl_status()

        self.assertEqual(result.upstream_noise_margin, 0.0)
        self.assertEqual(result.downstream_attenuation, 0.0)
        self.assertIsNone(result.upstream_max_rate)
        self.assertIsNone(result.downstream_max_rate)
        self.assertIsNone(result.upstream_curr_rate)
        self.assertEqual(result.downstream_curr_rate, 0)

    def test_get_dsl_status_ex_modulation_fallback(self) -> None:
        line = [{'X_TP_ModulationTypeUsed': '', 'X_TP_ModulationType': 'VDSL2'}]
        result = self._dsl_client(line, []).get_dsl_status()

        self.assertEqual(result.modulation, 'VDSL2')

    def test_get_dsl_status_ex_transport_failure_propagates(self) -> None:
        failure = RequestsConnectionError('offline test')
        client = self._dsl_client([], [], failure=failure)

        with self.assertRaises(RequestsConnectionError):
            client.get_dsl_status()

    def test_get_dsl_status_ex_api_error_propagates(self) -> None:
        client = self._dsl_client([], [], failure=ClientError('unsupported object'))

        with self.assertRaises(ClientError):
            client.get_dsl_status()

    def test_get_dsl_status_ex_empty_dict_falls_back_to_legacy_object(self) -> None:
        class TPLinkEXEmptyDictDSLClient(TPLinkEXClient):
            def __init__(self):
                super().__init__('', '')
                self._token = True
                self.requests = []

            def req_act(self, acts):
                oid = acts[0].oid
                self.requests.append(oid)
                if oid == 'DEV2_DSL_LINE':
                    return '', [[{}]]
                if oid == 'WAN_DSL_INTF_CFG':
                    return '', [[{
                        'status': 'Up', 'modulationType': 'VDSL2',
                        'upstreamCurrRate': '1000', 'downstreamCurrRate': '2000',
                    }]]
                raise ClientError('unexpected OID')

        client = TPLinkEXEmptyDictDSLClient()
        result = client.get_dsl_status()

        self.assertEqual(result.status, 'Up')
        self.assertEqual(result.upstream_curr_rate, 1000)
        self.assertEqual(client.requests, ['DEV2_DSL_LINE', 'WAN_DSL_INTF_CFG'])

    def test_get_dsl_status_ex_skips_disabled_line_record(self) -> None:
        line = [
            {'linkStatus': 'Disabled', 'upstreamMaxBitRate': '1'},
            {'linkStatus': 'Up', 'upstreamMaxBitRate': '18048'},
        ]
        result = self._dsl_client(line, []).get_dsl_status()

        self.assertEqual(result.status, 'Up')
        self.assertEqual(result.upstream_max_rate, 18048)

    def test_get_dsl_status_ex_channel_error_keeps_line_statistics(self) -> None:
        class TPLinkEXChannelErrorClient(TPLinkEXClient):
            def __init__(self):
                super().__init__('', '')
                self._token = True

            def req_act(self, acts):
                if acts[0].oid == 'DEV2_DSL_LINE':
                    return '', [[{'linkStatus': 'Up', 'upstreamMaxBitRate': '18048'}]]
                raise ClientError('channel object failure')

        result = TPLinkEXChannelErrorClient().get_dsl_status()

        self.assertEqual(result.status, 'Up')
        self.assertEqual(result.upstream_max_rate, 18048)
        self.assertIsNone(result.upstream_curr_rate)

    def test_get_dsl_status_ex_channel_timeout_propagates(self) -> None:
        class TPLinkEXChannelTimeoutClient(TPLinkEXClient):
            def __init__(self):
                super().__init__('', '')
                self._token = True

            def req_act(self, acts):
                if acts[0].oid == 'DEV2_DSL_LINE':
                    return '', [[{'linkStatus': 'Up'}]]
                raise Timeout('channel timeout')

        with self.assertRaises(Timeout):
            TPLinkEXChannelTimeoutClient().get_dsl_status()

    def test_get_dsl_status_ex_non_ptm_channel_rates(self) -> None:
        line = [{'linkStatus': 'Up', 'X_TP_ModulationTypeUsed': 'ADSL2+'}]
        channels = [{
            'linkEncapsulationSupported': 'G.992.3_Annex_K_ATM',
            'upstreamCurrRate': '800', 'downstreamCurrRate': '8000',
        }]
        result = self._dsl_client(line, channels).get_dsl_status()

        self.assertEqual(result.modulation, 'ADSL2+')
        self.assertEqual(result.upstream_curr_rate, 800)
        self.assertEqual(result.downstream_curr_rate, 8000)

    def test_get_dsl_status_ex_line_current_rates_fallback(self) -> None:
        line = [{'linkStatus': 'Up', 'upstreamCurrRate': '111', 'downstreamCurrRate': '222'}]
        result = self._dsl_client(line, []).get_dsl_status()

        self.assertEqual(result.upstream_curr_rate, 111)
        self.assertEqual(result.downstream_curr_rate, 222)

    def test_get_dsl_status_ex_latches_missing_dev2_line(self) -> None:
        client = self._dsl_client([], [])
        client.get_dsl_status()
        client.requests.clear()
        client.get_dsl_status()

        self.assertEqual([request[1] for request in client.requests], ['WAN_DSL_INTF_CFG'])

    def test_get_dsl_status_ex_keeps_dev2_after_success(self) -> None:
        client = self._dsl_client([{'linkStatus': 'Up'}], [])
        client.get_dsl_status()
        client.requests.clear()

        def req_act(acts):
            oid = acts[0].oid
            client.requests.append((acts[0].type, oid, acts[0].attrs))
            if oid == 'DEV2_DSL_LINE':
                return '', [[]]
            raise ClientError('unexpected OID')

        client.req_act = req_act
        result = client.get_dsl_status()

        self.assertIsNone(result.status)
        self.assertEqual([request[1] for request in client.requests], ['DEV2_DSL_LINE'])

    def test_get_dsl_status_ex_gcm_heirs_keep_dev2_reader(self) -> None:
        self.assertIs(TPLinkEXClientGCM.get_dsl_status, TPLinkEXClient.get_dsl_status)
        self.assertIs(TPLinkEXClientGCMOAEP.get_dsl_status, TPLinkEXClient.get_dsl_status)

    def test_gcm_oaep_client_uses_oaep_wrapper(self) -> None:
        client = TPLinkEXClientGCMOAEP('http://192.168.0.1', 'password')
        self.assertIsInstance(client._encryption, EncryptionWrapperMRGCMOAEP)
        self.assertEqual(client.username, 'user')

    def test_gcm_oaep_registered_before_gcm_in_provider(self) -> None:
        clients = list(TplinkRouterProvider.get_clients())
        self.assertIn(TPLinkEXClientGCMOAEP.__name__, clients)
        self.assertLess(
            clients.index(TPLinkEXClientGCMOAEP.__name__),
            clients.index('TPLinkEXClientGCM'),
        )


if __name__ == '__main__':
    main()
