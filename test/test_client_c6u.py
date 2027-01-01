from unittest import main, TestCase
from unittest.mock import patch, Mock
from macaddress import EUI48
from ipaddress import IPv4Address, IPv6Address
from json import dumps, loads
from urllib.parse import parse_qsl
from tplinkrouterc6u import (
    TplinkRouter,
    TplinkRouterV1_11,
    Connection,
    Status,
    Firmware,
    IPv4Status,
    IPv6Status,
    Device,
    MeshNode,
    MeshApClients,
    MeshClient,
    ClientException,
    VPN,
    WifiStatus,
    VpnClientStatus,
    VpnClientServer,
    VpnClientDevice,
    AccessControlStatus,
    BlockedDevice,
    DeviceIsolationStatus,
    IsolatedDevice,
    ParentalControlProfile,
    ParentalControlDevice,
    RouterPortStatus,
    QoSSettings,
    SecuritySettings,
)
from tplinkrouterc6u.common.exception import ClientError, SessionExpired


class TestTPLinkClient(TestCase):
    router_class = TplinkRouter
    firmware_path = 'admin/firmware?form=upgrade'
    game_accelerator_path = 'admin/smart_network?form=game_accelerator'
    easymesh_device_list_path = 'admin/easymesh_network?form=get_mesh_device_list_all'
    easymesh_sclient_list_path = 'admin/easymesh_network?form=mesh_sclient_list_all'
    onemesh_topology_path = 'admin/onemesh_network?form=mesh_topology'
    openvpn_config_path = 'admin/openvpn?form=config'
    pptpd_config_path = 'admin/pptpd?form=config'
    vpn_uses_data_param = True

    @staticmethod
    def _easymesh_sclient_mac(path: str, data: str) -> str | None:
        """MAC for mesh_sclient_detail: on the path when operation= is embedded, else in data."""
        if 'mac=' in path:
            return path.rsplit('mac=', 1)[-1]
        return dict(parse_qsl(data)).get('mac')

    def test_init_preserves_luci_headers(self) -> None:
        """TplinkEncryption must not wipe headers set by TplinkBaseRouter (HA #460)."""
        client = self.router_class('http://192.168.1.1', 'password')
        self.assertTrue(client._headers_request)
        self.assertTrue(client._headers_login)
        self.assertEqual(
            client._headers_request.get('Referer'),
            'http://192.168.1.1/webpages/index.html',
        )
        self.assertEqual(client._headers_request.get('Origin'), 'http://192.168.1.1')
        # TplinkRouterJson sets JSON Content-Type; SG / form clients leave it unset.
        if 'Content-Type' in client._headers_request:
            self.assertEqual(client._headers_request['Content-Type'], 'application/json')
        self.assertEqual(
            client._headers_login.get('Referer'),
            'http://192.168.1.1/webpages/index.html',
        )
        self.assertEqual(
            client._headers_login.get('Content-Type'),
            'application/x-www-form-urlencoded',
        )

    def test_get_firmware(self) -> None:
        response = '''
        {
            "success": true,
            "data": {
                "hardware_version": "h_version 3.2",
                "model": "TP-Link C6U",
                "firmware_version": "f_version 1"
            }
        }
'''
        firmware_path = self.firmware_path

        class TPLinkRouterTest(self.router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == firmware_path:
                    return loads(response)['data']
                raise ClientException()

        client = TPLinkRouterTest('', '')
        firmware = client.get_firmware()

        self.assertIsInstance(firmware, Firmware)
        self.assertEqual(firmware.firmware_version, 'f_version 1')
        self.assertEqual(firmware.hardware_version, 'h_version 3.2')
        self.assertEqual(firmware.model, 'TP-Link C6U')

    def test_reboot_schedule(self) -> None:
        calls = []

        class TPLinkRouterTest(self.router_class):
            stored = {'enable': 'on', 'time': '03:00', 'cycle': 'week', 'day': 'Mon'}
            write_answer = {}
            keep = False
            drop_after_write = ()

            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path != 'admin/reboot?form=set':
                    raise ClientException()
                body = dict(parse_qsl(data))
                calls.append(body)
                if body.get('operation') == 'read':
                    return dict(self.stored)
                if body.get('operation') == 'write':
                    if not self.keep:
                        self.stored = {k: v for k, v in body.items() if k != 'operation'}
                        for key in self.drop_after_write:
                            self.stored.pop(key, None)
                    return self.write_answer
                raise ClientException()

        client = TPLinkRouterTest('', '')
        schedule = client.get_reboot_schedule()
        self.assertTrue(schedule.enable)
        self.assertEqual((schedule.time, schedule.cycle, schedule.day), ('03:00', 'week', 'Mon'))

        client.set_reboot_schedule(False)
        self.assertEqual(calls[-2], {'operation': 'write', 'enable': 'off', 'time': '03:00',
                                     'cycle': 'week', 'day': 'Mon'})
        self.assertEqual(calls[-1], {'operation': 'read'})

        # The web UI spells two weekdays its own way (Tues, Thur); they are sent as given
        client.set_reboot_schedule(True, time='04:30', day='Tues')
        self.assertEqual(calls[-2], {'operation': 'write', 'enable': 'on', 'time': '04:30',
                                     'cycle': 'week', 'day': 'Tues'})

        client.write_answer = {'errorcode': 'invalid', 'success': False}
        with self.assertRaises(ClientError):
            client.set_reboot_schedule(False)

        # The router answered the write but kept the schedule off
        client.write_answer = {}
        client.keep = True
        with self.assertRaises(ClientException):
            client.set_reboot_schedule(True)

        # A requested field that does not read back is not a confirmed write
        client.stored = {'enable': 'on', 'cycle': 'week', 'day': 'Mon'}
        with self.assertRaises(ClientError):
            client.set_reboot_schedule(True, time='04:30')
        client.stored = {'enable': 'on', 'time': '', 'cycle': 'week', 'day': 'Mon'}
        with self.assertRaises(ClientError):
            client.set_reboot_schedule(True, time='04:30')
        # A field only kept from the old form may be dropped by the router
        client.keep = False
        client.write_answer = {}
        client.drop_after_write = ('day',)
        client.stored = {'enable': 'on', 'time': '03:00', 'cycle': 'week', 'day': 'Mon'}
        client.set_reboot_schedule(True, cycle='day')
        client.stored = {'enable': 'on', 'time': '03:00', 'cycle': 'week', 'day': 'Mon'}
        with self.assertRaises(ClientError):
            client.set_reboot_schedule(True, day='Tues')
        client.drop_after_write = ()

        client.stored = {}
        schedule = client.get_reboot_schedule()
        self.assertIsNone(schedule.enable)
        self.assertIsNone(schedule.time)
        self.assertIsNone(schedule.cycle)
        self.assertIsNone(schedule.day)

    def test_auto_upgrade(self) -> None:
        calls = []

        class TPLinkRouterTest(self.router_class):
            stored = {'enable': 'off', 'time': '3'}
            write_answer = {}
            keep = False

            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path != 'admin/firmware?form=auto_upgrade':
                    raise ClientException()
                body = dict(parse_qsl(data))
                calls.append(body)
                if body.get('operation') == 'read':
                    return dict(self.stored)
                if body.get('operation') == 'write':
                    if not self.keep:
                        self.stored = {**self.stored, **{k: v for k, v in body.items() if k != 'operation'}}
                    return self.write_answer
                raise ClientException()

        client = TPLinkRouterTest('', '')
        auto = client.get_auto_upgrade()
        self.assertFalse(auto.enable)
        self.assertEqual(auto.time, 3)

        client.set_auto_upgrade(True)
        self.assertEqual(calls[-2], {'operation': 'write', 'enable': 'on'})
        self.assertEqual(calls[-1], {'operation': 'read'})
        self.assertTrue(client.get_auto_upgrade().enable)

        client.set_auto_upgrade(True, time=4)
        self.assertEqual(calls[-2], {'operation': 'write', 'enable': 'on', 'time': '4'})
        self.assertEqual(client.get_auto_upgrade().time, 4)

        for bad in (24, -1, True, '4'):
            with self.assertRaises(ValueError):
                client.set_auto_upgrade(True, time=bad)

        client.write_answer = {'errorcode': 'invalid', 'success': False}
        with self.assertRaises(ClientError):
            client.set_auto_upgrade(False)

        # The router answered the write but kept the old values
        client.write_answer = {}
        client.stored = {'enable': 'on', 'time': '4'}
        client.keep = True
        with self.assertRaises(ClientException):
            client.set_auto_upgrade(False)
        with self.assertRaises(ClientException):
            client.set_auto_upgrade(True, time=5)

        client.stored = {'enable': 'on'}
        with self.assertRaises(ClientError):
            client.set_auto_upgrade(True, time=4)
        client.set_auto_upgrade(True)

        # Booleans and fractions are not hours: int(True)==1 and int(3.9)==3
        client.keep = True
        client.stored = {'enable': 'on', 'time': True}
        auto = client.get_auto_upgrade()
        self.assertIsNone(auto.time)
        with self.assertRaises(ClientError):
            client.set_auto_upgrade(True, time=1)
        client.stored = {'enable': 'on', 'time': 3.9}
        self.assertIsNone(client.get_auto_upgrade().time)
        with self.assertRaises(ClientError):
            client.set_auto_upgrade(True, time=3)
        client.stored = {'enable': 'on', 'time': '03'}
        self.assertEqual(client.get_auto_upgrade().time, 3)

        client.stored = {}
        auto = client.get_auto_upgrade()
        self.assertIsNone(auto.enable)
        self.assertIsNone(auto.time)

    def test_get_status(self) -> None:
        response_status = '''
{
    "success": true,
    "data": {
        "wireless_2g_wep_format3": "hex",
        "wireless_5g_disabled": "off",
        "wireless_5g_wep_type2": "64",
        "storage_available_unit": "B",
        "storage_vendor": "",
        "usb_storages": {},
        "storage_available": 0,
        "printer_count": 0,
        "printer_name": "None",
        "wan_ipv4_netmask": "255.255.255.0",
        "storage_capacity": 0,
        "access_devices_wired": [
            {
                "wire_type": "wired",
                "macaddr": "3d:24:25:24:30:79",
                "ipaddr": "192.168.1.228",
                "hostname": "SERVER"
            },
            {
                "wire_type": "wired",
                "macaddr": "ac:04:d6:25:2a:96",
                "ipaddr": "192.168.1.254",
                "hostname": "UNKNOWN"
            }
        ],
        "wireless_2g_wds_status": "disable",
        "wireless_2g_wep_type3": "64",
        "wireless_2g_wep_format2": "hex",
        "wan_ipv6_conntype": "none",
        "mem_usage": 0.43,
        "access_devices_wireless_host": [
            {
                "wire_type": "2.4G",
                "macaddr": "06:82:9d:2b:8f:c6",
                "ipaddr": "192.168.1.186",
                "hostname": "UNKNOWN"
            },
            {
                "wire_type": "2.4G",
                "macaddr": "06:55:9d:2b:8f:a7",
                "ipaddr": "Unknown",
                "hostname": "Unknown"
            }
        ],
        "guest_5g_psk_key": "",
        "cpu_usage": 0.28,
        "conn_type": "1",
        "guest_2g_encryption": "none",
        "wireless_5g_encryption": "psk",
        "guest_5g_ssid": "TP-Link_Guest_21CC_5G",
        "guest_5g_hidden": "off",
        "guest_access": "off",
        "wireless_2g_txpower": "high",
        "guest_5g_enable": "off",
        "wireless_2g_macaddr": "macaddr",
        "wireless_5g_disabled_all": "off",
        "guest_5g_extinfo": {
            "support_wds_show": "no",
            "support_band": "both"
        },
        "wireless_5g_current_channel": "48",
        "wireless_2g_port": "1812",
        "wireless_2g_wpa_cipher": "auto",
        "wireless_5g_wep_key4": "",
        "wireless_2g_htmode": "40",
        "guest_5g_encryption": "none",
        "wireless_2g_wep_key3": "",
        "wireless_5g_psk_cipher": "auto",
        "guest_2g_psk_cipher": "aes",
        "wireless_5g_wep_format1": "hex",
        "wireless_2g_wep_select": "1",
        "wireless_2g_wep_type2": "64",
        "wireless_5g_wep_select": "1",
        "wireless_2g_psk_key": "password",
        "wireless_2g_wep_type1": "64",
        "wireless_5g_ssid": "ssid_5Ghz",
        "wireless_2g_wep_key1": "",
        "wireless_2g_current_channel": "1",
        "wan_ipv4_snddns": "8.8.8.8",
        "wan_ipv6_ip6addr": "::",
        "wireless_5g_extinfo": {
            "support_wds_show": "no",
            "support_band": "both"
        },
        "guest_2g_hidden": "off",
        "wireless_2g_channel": "1",
        "wireless_2g_enable": "on",
        "wireless_2g_extinfo": {
            "support_wds_show": "no",
            "support_band": "both"
        },
        "wireless_2g_wpa_version": "auto",
        "wireless_5g_psk_key": "password",
        "wireless_2g_wep_format4": "hex",
        "lan_ipv4_netmask": "255.255.255.0",
        "wireless_5g_wep_key2": "",
        "wireless_5g_enable": "on",
        "wireless_5g_wep_type1": "64",
        "wireless_5g_wep_key1": "",
        "lan_macaddr": "06:e6:97:9e:23:f5",
        "wireless_2g_encryption": "psk",
        "wireless_2g_psk_cipher": "auto",
        "wireless_5g_port": "1812",
        "guest_2g_psk_version": "rsn",
        "wireless_5g_wpa_cipher": "auto",
        "guest_5g_disabled": "off",
        "wireless_5g_hwmode": "anac_5",
        "wan_ipv6_gateway": "::",
        "lan_ipv6_link_local_addr": "FE80::1E3B:F3FF:FE30:21CC/64",
        "wireless_5g_wep_type4": "64",
        "wireless_5g_wep_format4": "hex",
        "wan_ipv6_snddns": "::",
        "wireless_2g_disabled": "off",
        "wireless_5g_wep_format3": "hex",
        "wan_ipv6_pridns": "::",
        "wireless_2g_hidden": "off",
        "wireless_2g_psk_version": "auto",
        "guest_isolate": "off",
        "wan_macaddr": "d6:0b:40:57:da:60",
        "wireless_5g_wps_state": "configured",
        "wireless_2g_wps_state": "configured",
        "wireless_5g_hidden": "off",
        "wireless_5g_psk_version": "auto",
        "wireless_5g_wep_format2": "hex",
        "wireless_2g_ssid": "ssid_2.4Ghz",
        "wireless_2g_wep_key4": "",
        "wireless_5g_wep_mode": "auto",
        "wan_ipv4_ipaddr": "192.168.1.100",
        "guest_2g_extinfo": {
            "support_wds_show": "no",
            "support_band": "both"
        },
        "lan_ipv6_assign_type": "slaac",
        "wireless_2g_wep_format1": "hex",
        "wireless_2g_wep_key2": "",
        "lan_ipv6_ipaddr": "FE80::1E3B:F3FF:FE30:21CC/64",
        "wireless_2g_server": "",
        "wireless_5g_htmode": "80",
        "guest_5g_psk_cipher": "aes",
        "guest_2g_disabled": "off",
        "wan_ipv4_gateway": "192.168.1.254",
        "wireless_2g_disabled_all": "off",
        "guest_2g_psk_key": "",
        "wireless_5g_wpa_key": "",
        "guest_5g_psk_version": "rsn",
        "guest_2g_ssid": "TP-Link_Guest_21CC",
        "wireless_2g_wpa_key": "",
        "wireless_5g_server": "",
        "wireless_5g_macaddr": "macaddr",
        "lan_ipv4_dhcp_enable": "Off",
        "wireless_5g_txpower": "high",
        "wireless_2g_wep_type4": "64",
        "wireless_2g_hwmode": "bgn",
        "wireless_5g_channel": "48",
        "wan_ipv6_enable": "on",
        "wan_ipv4_pridns": "192.168.1.254",
        "guest_2g_enable": "off",
        "wireless_5g_wep_key3": "",
        "wireless_2g_wep_mode": "auto",
        "wireless_5g_wpa_version": "auto",
        "wireless_5g_wep_type3": "64",
        "storage_capacity_unit": "B",
        "wan_ipv4_conntype": "static",
        "lan_ipv4_ipaddr": "192.168.1.100",
        "wireless_5g_wds_status": "disable"
    }
}
        '''
        response_stats = '''
  {
      "data": [
          {
              "mac": "06:82:9d:2b:8f:c6",
              "type": "2.4GHz",
              "encryption": "wpa/wpa2-psk",
              "rxpkts": 4867482,
              "txpkts": 450333
          },
          {
              "mac": "1f:7a:bd:f7:20:0d",
              "type": "5GHz",
              "encryption": "wpa/wpa2-psk",
              "rxpkts": 2953078,
              "txpkts": 134815
          }
      ],
      "timeout": false,
      "success": true,
      "operator": "load"
  }
                '''

        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/status?form=all&operation=read':
                    return loads(response_status)['data']
                elif path == 'admin/wireless?form=statistics':
                    return loads(response_stats)['data']
                raise ClientException()

        client = TPLinkRouterTest('', '')
        status = client.get_status()

        self.assertIsInstance(status, Status)
        self.assertEqual(status.wan_macaddr, 'D6-0B-40-57-DA-60')
        self.assertIsInstance(status.wan_macaddress, EUI48)
        self.assertEqual(status.lan_macaddr, '06-E6-97-9E-23-F5')
        self.assertIsInstance(status.lan_macaddress, EUI48)
        self.assertEqual(status.wan_ipv4_addr, '192.168.1.100')
        self.assertIsInstance(status.lan_ipv4_address, IPv4Address)
        self.assertEqual(status.lan_ipv4_addr, '192.168.1.100')
        self.assertEqual(status.wan_ipv4_gateway, '192.168.1.254')
        self.assertIsInstance(status.wan_ipv4_address, IPv4Address)
        self.assertTrue(status.wan_ipv6_enabled)
        self.assertEqual(status.wan_ipv6_addr, '::')
        self.assertEqual(status.lan_ipv4_dhcp_enable, False)
        self.assertEqual(status.wired_total, 2)
        self.assertEqual(status.wifi_clients_total, 3)
        self.assertEqual(status.guest_clients_total, 0)
        self.assertEqual(status.clients_total, 5)
        self.assertEqual(status.iot_clients_total, None)
        self.assertEqual(status.guest_2g_enable, False)
        self.assertEqual(status.guest_5g_enable, False)
        self.assertEqual(status.iot_2g_enable, None)
        self.assertEqual(status.iot_5g_enable, None)
        self.assertEqual(status.wifi_2g_enable, True)
        self.assertEqual(status.wifi_5g_enable, True)
        self.assertIsNone(status.ewan_connected)
        self.assertEqual(status.wan_ipv4_uptime, None)
        self.assertEqual(status.mem_usage, 0.43)
        self.assertEqual(status.conn_type, '1')
        self.assertEqual(status.cpu_usage, 0.28)
        self.assertEqual(len(status.devices), 5)
        self.assertIsInstance(status.devices[0], Device)
        self.assertEqual(status.devices[0].type, Connection.WIRED)
        self.assertEqual(status.devices[0].macaddr, '3D-24-25-24-30-79')
        self.assertIsInstance(status.devices[0].macaddress, EUI48)
        self.assertEqual(status.devices[0].ipaddr, '192.168.1.228')
        self.assertIsInstance(status.devices[0].ipaddress, IPv4Address)
        self.assertEqual(status.devices[0].hostname, 'SERVER')
        self.assertEqual(status.devices[0].packets_sent, None)
        self.assertEqual(status.devices[0].packets_received, None)
        self.assertEqual(status.devices[0].active, True)
        self.assertIsInstance(status.devices[0], Device)
        self.assertEqual(status.devices[1].type, Connection.WIRED)
        self.assertEqual(status.devices[1].macaddr, 'AC-04-D6-25-2A-96')
        self.assertIsInstance(status.devices[1].macaddress, EUI48)
        self.assertEqual(status.devices[1].ipaddr, '192.168.1.254')
        self.assertIsInstance(status.devices[1].ipaddress, IPv4Address)
        self.assertEqual(status.devices[1].hostname, 'UNKNOWN')
        self.assertEqual(status.devices[1].packets_sent, None)
        self.assertEqual(status.devices[1].packets_received, None)
        self.assertEqual(status.devices[1].active, True)
        self.assertIsInstance(status.devices[2], Device)
        self.assertEqual(status.devices[2].type, Connection.HOST_2G)
        self.assertEqual(status.devices[2].macaddr, '06-82-9D-2B-8F-C6')
        self.assertEqual(status.devices[2].ipaddr, '192.168.1.186')
        self.assertEqual(status.devices[2].hostname, 'UNKNOWN')
        self.assertEqual(status.devices[2].packets_sent, 450333)
        self.assertEqual(status.devices[2].packets_received, 4867482)
        self.assertEqual(status.devices[2].active, True)
        self.assertIsInstance(status.devices[3], Device)
        self.assertEqual(status.devices[3].type, Connection.HOST_2G)
        self.assertEqual(status.devices[3].macaddr, '06-55-9D-2B-8F-A7')
        self.assertEqual(status.devices[3].ipaddr, '0.0.0.0')
        self.assertEqual(status.devices[3].hostname, 'Unknown')
        self.assertEqual(status.devices[3].packets_sent, None)
        self.assertEqual(status.devices[3].packets_received, None)
        self.assertEqual(status.devices[3].active, True)
        self.assertIsInstance(status.devices[4], Device)
        self.assertEqual(status.devices[4].type, Connection.HOST_5G)
        self.assertEqual(status.devices[4].macaddr, '1F-7A-BD-F7-20-0D')
        self.assertEqual(status.devices[4].ipaddr, '0.0.0.0')
        self.assertEqual(status.devices[4].hostname, '')
        self.assertEqual(status.devices[4].packets_sent, 134815)
        self.assertEqual(status.devices[4].packets_received, 2953078)
        self.assertEqual(status.devices[4].active, True)
        self.assertIsNone(client._easymesh)  # get_status no longer probes EasyMesh
        for device in status.devices:
            self.assertIsNone(device.ap_name)

    def test_get_status_ax_55(self) -> None:
        response_status = '''
{
    "success": true,
    "data": {
        "lan_macaddr": "06:e6:97:9e:23:f5",
        "access_devices_wired": [
            {
                "wire_type": "wired",
                "macaddr": "3d:24:25:24:30:79",
                "ipaddr": "192.168.1.228",
                "hostname": "SERVER"
            },
            {
                "wire_type": "wired",
                "macaddr": "ac:04:d6:25:2a:96",
                "ipaddr": "192.168.1.254",
                "hostname": "UNKNOWN"
            }
        ],
        "access_devices_wireless_host": [
            {
                "wire_type": "2.4G",
                "macaddr": "06:82:9d:2b:8f:c6",
                "ipaddr": "192.168.1.186",
                "hostname": "UNKNOWN"
            }
        ],
        "guest_2g_enable": "on",
        "wireless_2g_enable": "on"
    }
}
        '''
        response_stats = '''
  {
      "data": [
          {"mac": "06:82:9d:2b:8f:c6"},
          {"mac": "1f:7a:bd:f7:20:0d"}
      ],
      "timeout": false,
      "success": true,
      "operator": "load"
  }
                '''

        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/status?form=all&operation=read':
                    return loads(response_status)['data']
                elif path == 'admin/wireless?form=statistics':
                    return loads(response_stats)['data']
                raise ClientException()

        client = TPLinkRouterTest('', '')
        status = client.get_status()

        self.assertIsInstance(status, Status)
        self.assertEqual(status.wan_macaddr, None)
        self.assertEqual(status.lan_macaddr, '06-E6-97-9E-23-F5')
        self.assertIsInstance(status.lan_macaddress, EUI48)
        self.assertEqual(status.wan_ipv4_addr, None)
        self.assertEqual(status.lan_ipv4_addr, None)
        self.assertEqual(status.wan_ipv4_gateway, None)
        self.assertEqual(status.wired_total, 2)
        self.assertEqual(status.wifi_clients_total, 2)
        self.assertEqual(status.guest_clients_total, 0)
        self.assertEqual(status.clients_total, 4)
        self.assertEqual(status.iot_clients_total, None)
        self.assertEqual(status.guest_2g_enable, True)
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
        self.assertEqual(len(status.devices), 4)
        self.assertIsInstance(status.devices[0], Device)
        self.assertEqual(status.devices[0].type, Connection.WIRED)
        self.assertEqual(status.devices[0].macaddr, '3D-24-25-24-30-79')
        self.assertIsInstance(status.devices[0].macaddress, EUI48)
        self.assertEqual(status.devices[0].ipaddr, '192.168.1.228')
        self.assertIsInstance(status.devices[0].ipaddress, IPv4Address)
        self.assertEqual(status.devices[0].hostname, 'SERVER')
        self.assertEqual(status.devices[0].packets_sent, None)
        self.assertEqual(status.devices[0].packets_received, None)
        self.assertIsInstance(status.devices[1], Device)
        self.assertEqual(status.devices[1].type, Connection.WIRED)
        self.assertEqual(status.devices[1].macaddr, 'AC-04-D6-25-2A-96')
        self.assertIsInstance(status.devices[1].macaddress, EUI48)
        self.assertEqual(status.devices[1].ipaddr, '192.168.1.254')
        self.assertIsInstance(status.devices[1].ipaddress, IPv4Address)
        self.assertEqual(status.devices[1].hostname, 'UNKNOWN')
        self.assertEqual(status.devices[1].packets_sent, None)
        self.assertEqual(status.devices[1].packets_received, None)
        self.assertIsInstance(status.devices[2], Device)
        self.assertEqual(status.devices[2].type, Connection.HOST_2G)
        self.assertEqual(status.devices[2].macaddr, '06-82-9D-2B-8F-C6')
        self.assertIsInstance(status.devices[2].macaddress, EUI48)
        self.assertEqual(status.devices[2].ipaddr, '192.168.1.186')
        self.assertIsInstance(status.devices[2].ipaddress, IPv4Address)
        self.assertEqual(status.devices[2].hostname, 'UNKNOWN')
        self.assertEqual(status.devices[2].packets_sent, None)
        self.assertEqual(status.devices[2].packets_received, None)
        self.assertIsInstance(status.devices[3], Device)
        self.assertEqual(status.devices[3].type, Connection.UNKNOWN)
        self.assertEqual(status.devices[3].macaddr, '1F-7A-BD-F7-20-0D')
        self.assertEqual(status.devices[3].ipaddr, '0.0.0.0')
        self.assertEqual(status.devices[3].hostname, '')
        self.assertEqual(status.devices[3].packets_sent, None)
        self.assertEqual(status.devices[3].packets_received, None)
        self.assertIsNone(client._easymesh)  # get_status no longer probes EasyMesh
        for device in status.devices:
            self.assertIsNone(device.ap_name)

    def test_get_status_wan_uptime(self) -> None:
        router_class = self.router_class

        for raw, expected in (
            ('', None), ('86400', 86400), (3600, 3600), (None, None), ('-', None), (0, 0), ('0', 0),
        ):
            data = {'lan_macaddr': '06:e6:97:9e:23:f5'}
            if raw is not None:
                data['wan_ipv4_uptime'] = raw

            class TPLinkRouterTest(router_class):
                def request(self, path: str, data_: str,
                            ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                    if path == 'admin/status?form=all&operation=read':
                        return data
                    if path == 'admin/wireless?form=statistics':
                        return []
                    raise ClientException()

            with self.subTest(raw=raw):
                status = TPLinkRouterTest('', '').get_status()
                self.assertEqual(status.wan_ipv4_uptime, expected)

    def test_get_status_with_game_accelerator(self) -> None:
        response_status = '''
{
    "success": true,
    "data": {
        "lan_macaddr": "06:e6:97:9e:23:f5",
        "access_devices_wired": [
            {
                "wire_type": "wired",
                "macaddr": "3d:24:25:24:30:79",
                "ipaddr": "192.168.1.228",
                "hostname": "SERVER"
            },
            {
                "wire_type": "wired",
                "macaddr": "ac:04:d6:25:2a:96",
                "ipaddr": "192.168.1.254",
                "hostname": "UNKNOWN"
            }
        ],
        "access_devices_wireless_host": [
            {
                "wire_type": "2.4G",
                "macaddr": "06:82:9d:2b:8f:c6",
                "ipaddr": "192.168.1.186",
                "hostname": "UNKNOWN"
            }
        ],
        "guest_2g_enable": "on",
        "wireless_2g_enable": "on"
    }
}
'''
        response_game_accelerator = '''
  {
      "data": [
          {"mac": "06:82:9d:2b:8f:c6", "deviceTag":"2.4G", "isGuest":false, "ip":"192.168.1.186",
          "deviceName":"name1", "uploadSpeed":12, "downloadSpeed":77},
          {"mac": "fb:90:b8:2a:8a:b1", "deviceTag":"iot_2.4G", "isGuest":false, "ip":"192.168.1.187",
          "deviceName":"name2"},
          {"mac": "54:b3:a2:f7:be:ea", "deviceTag":"iot_5G", "isGuest":false, "ip":"192.168.1.188",
          "deviceName":"name3"},
          {"mac": "3c:ae:e1:83:94:9d", "deviceTag":"iot_6G", "isGuest":false, "ip":"192.168.1.189",
          "deviceName":"name4", "signal": -52}
      ],
      "timeout": false,
      "success": true
  }
'''
        response_stats = '''
  {
      "data": [
          {
              "mac": "06:82:9d:2b:8f:c6",
              "type": "2.4GHz",
              "encryption": "wpa/wpa2-psk",
              "rxpkts": 4867482,
              "txpkts": 450333
          },
          {
              "mac": "1f:7a:bd:f7:20:0d",
              "type": "5GHz",
              "encryption": "wpa/wpa2-psk",
              "rxpkts": 2953078,
              "txpkts": 134815
          }
      ],
      "timeout": false,
      "success": true,
      "operator": "load"
  }
'''

        router_class = self.router_class
        game_accelerator_path = self.game_accelerator_path

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/status?form=all&operation=read':
                    return loads(response_status)['data']
                elif path == game_accelerator_path:
                    return loads(response_game_accelerator)['data']
                elif path == 'admin/wireless?form=statistics':
                    return loads(response_stats)['data']
                raise ClientException()

        client = TPLinkRouterTest('', '')
        status = client.get_status()

        self.assertIsInstance(status, Status)
        self.assertEqual(status.wan_macaddr, None)
        self.assertEqual(status.lan_macaddr, '06-E6-97-9E-23-F5')
        self.assertIsInstance(status.lan_macaddress, EUI48)
        self.assertEqual(status.wan_ipv4_addr, None)
        self.assertEqual(status.lan_ipv4_addr, None)
        self.assertEqual(status.wan_ipv4_gateway, None)
        self.assertEqual(status.wired_total, 2)
        self.assertEqual(status.wifi_clients_total, 2)
        self.assertEqual(status.guest_clients_total, 0)
        self.assertEqual(status.clients_total, 7)
        self.assertEqual(status.iot_clients_total, 3)
        self.assertEqual(status.guest_2g_enable, True)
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
        self.assertEqual(len(status.devices), 7)
        self.assertIsInstance(status.devices[0], Device)
        self.assertEqual(status.devices[0].type, Connection.WIRED)
        self.assertEqual(status.devices[0].macaddr, '3D-24-25-24-30-79')
        self.assertIsInstance(status.devices[0].macaddress, EUI48)
        self.assertEqual(status.devices[0].ipaddr, '192.168.1.228')
        self.assertIsInstance(status.devices[0].ipaddress, IPv4Address)
        self.assertEqual(status.devices[0].hostname, 'SERVER')
        self.assertEqual(status.devices[0].packets_sent, None)
        self.assertEqual(status.devices[0].packets_received, None)
        self.assertIsInstance(status.devices[1], Device)
        self.assertEqual(status.devices[1].type, Connection.WIRED)
        self.assertEqual(status.devices[1].macaddr, 'AC-04-D6-25-2A-96')
        self.assertIsInstance(status.devices[1].macaddress, EUI48)
        self.assertEqual(status.devices[1].ipaddr, '192.168.1.254')
        self.assertIsInstance(status.devices[1].ipaddress, IPv4Address)
        self.assertEqual(status.devices[1].hostname, 'UNKNOWN')
        self.assertEqual(status.devices[1].packets_sent, None)
        self.assertEqual(status.devices[1].packets_received, None)
        self.assertIsInstance(status.devices[2], Device)
        self.assertEqual(status.devices[2].type, Connection.HOST_2G)
        self.assertEqual(status.devices[2].macaddr, '06-82-9D-2B-8F-C6')
        self.assertIsInstance(status.devices[2].macaddress, EUI48)
        self.assertEqual(status.devices[2].ipaddr, '192.168.1.186')
        self.assertIsInstance(status.devices[2].ipaddress, IPv4Address)
        self.assertEqual(status.devices[2].hostname, 'UNKNOWN')
        self.assertEqual(status.devices[2].packets_sent, 450333)
        self.assertEqual(status.devices[2].packets_received, 4867482)
        self.assertEqual(status.devices[2].up_speed, 12)
        self.assertEqual(status.devices[2].down_speed, 77)
        self.assertIsInstance(status.devices[3], Device)
        self.assertEqual(status.devices[3].type, Connection.IOT_2G)
        self.assertEqual(status.devices[3].macaddr, 'FB-90-B8-2A-8A-B1')
        self.assertIsInstance(status.devices[3].macaddress, EUI48)
        self.assertEqual(status.devices[3].ipaddr, '192.168.1.187')
        self.assertIsInstance(status.devices[3].ipaddress, IPv4Address)
        self.assertEqual(status.devices[3].hostname, 'name2')
        self.assertEqual(status.devices[3].packets_sent, None)
        self.assertEqual(status.devices[3].packets_received, None)
        self.assertIsInstance(status.devices[4], Device)
        self.assertEqual(status.devices[4].type, Connection.IOT_5G)
        self.assertEqual(status.devices[4].macaddr, '54-B3-A2-F7-BE-EA')
        self.assertIsInstance(status.devices[4].macaddress, EUI48)
        self.assertEqual(status.devices[4].ipaddr, '192.168.1.188')
        self.assertIsInstance(status.devices[4].ipaddress, IPv4Address)
        self.assertEqual(status.devices[4].hostname, 'name3')
        self.assertEqual(status.devices[4].packets_sent, None)
        self.assertEqual(status.devices[4].packets_received, None)
        self.assertIsInstance(status.devices[5], Device)
        self.assertEqual(status.devices[5].type, Connection.IOT_6G)
        self.assertEqual(status.devices[5].macaddr, '3C-AE-E1-83-94-9D')
        self.assertIsInstance(status.devices[5].macaddress, EUI48)
        self.assertEqual(status.devices[5].ipaddr, '192.168.1.189')
        self.assertIsInstance(status.devices[5].ipaddress, IPv4Address)
        self.assertEqual(status.devices[5].hostname, 'name4')
        self.assertEqual(status.devices[5].packets_sent, None)
        self.assertEqual(status.devices[5].packets_received, None)
        self.assertEqual(status.devices[5].signal, -52)
        self.assertIsInstance(status.devices[6], Device)
        self.assertEqual(status.devices[6].type, Connection.HOST_5G)
        self.assertEqual(status.devices[6].macaddr, '1F-7A-BD-F7-20-0D')
        self.assertIsInstance(status.devices[6].macaddress, EUI48)
        self.assertEqual(status.devices[6].ipaddr, '0.0.0.0')
        self.assertIsInstance(status.devices[6].ipaddress, IPv4Address)
        self.assertEqual(status.devices[6].hostname, '')
        self.assertEqual(status.devices[6].packets_sent, 134815)
        self.assertEqual(status.devices[6].packets_received, 2953078)
        self.assertIsNone(client._easymesh)  # get_status no longer probes EasyMesh
        for device in status.devices:
            self.assertIsNone(device.ap_name)

    def test_get_status_mlo_device_tag_from_game_accelerator(self) -> None:
        """GE800: MLO clients appear only in game_accelerator with deviceTag mlo (#233)."""
        response_status = '''
{
    "success": true,
    "data": {
        "lan_macaddr": "06:e6:97:9e:23:f5",
        "access_devices_wireless_host": [
            {
                "wire_type": "5G",
                "macaddr": "aa:aa:aa:aa:aa:01",
                "ipaddr": "192.168.0.50",
                "hostname": "phone"
            }
        ],
        "wireless_5g_enable": "on",
        "mlo_host_2g_enable": "on",
        "mlo_host_5g_enable": "on",
        "mlo_host_6g_enable": "on"
    }
}
'''
        response_game_accelerator = '''
{
    "data": [
        {
            "deviceName": "laptop",
            "deviceTag": "mlo",
            "isGuest": false,
            "host": "HOST",
            "mac": "aa:bb:cc:dd:ee:01",
            "ip": "192.168.0.100",
            "signal": -42,
            "txrate": 1208000,
            "rxrate": 1441000,
            "txrateMlo": {"mlo_host_2g": 1000, "mlo_host_5g": 6000, "mlo_host_6g": 1201000},
            "rxrateMlo": {"mlo_host_2g": 0, "mlo_host_5g": 0, "mlo_host_6g": 1441000}
        },
        {
            "deviceName": "iot-cam",
            "deviceTag": "6G",
            "isGuest": false,
            "mac": "aa:bb:cc:dd:ee:02",
            "ip": "192.168.0.101",
            "signal": -55
        }
    ],
    "timeout": false,
    "success": true
}
'''
        response_stats = '''
{"data": [], "timeout": false, "success": true, "operator": "load"}
'''

        router_class = self.router_class
        game_accelerator_path = self.game_accelerator_path

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/status?form=all&operation=read':
                    return loads(response_status)['data']
                elif path == game_accelerator_path:
                    return loads(response_game_accelerator)['data']
                elif path == 'admin/wireless?form=statistics':
                    return loads(response_stats)['data']
                raise ClientException()

        client = TPLinkRouterTest('', '')
        status = client.get_status()

        self.assertTrue(status.wifi_mlo_2g_enable)
        self.assertTrue(status.wifi_mlo_5g_enable)
        self.assertTrue(status.wifi_mlo_6g_enable)
        # 1 from access_devices + 1 MLO + 1 6G from game_accelerator
        self.assertEqual(status.wifi_clients_total, 3)
        self.assertEqual(status.clients_total, 3)
        self.assertEqual(len(status.devices), 3)

        by_mac = {d.macaddr.lower(): d for d in status.devices}
        mlo = by_mac['aa-bb-cc-dd-ee-01']
        self.assertEqual(mlo.type, Connection.HOST_MLO)
        self.assertEqual(mlo.type.get_band(), 'MLO')
        self.assertTrue(mlo.type.is_host_wifi())
        self.assertEqual(mlo.hostname, 'laptop')
        self.assertEqual(mlo.signal, -42)
        self.assertEqual(mlo.tx_rate, 1208000)
        self.assertEqual(mlo.rx_rate, 1441000)

        sixg = by_mac['aa-bb-cc-dd-ee-02']
        self.assertEqual(sixg.type, Connection.HOST_6G)
        self.assertEqual(sixg.type.get_band(), '6G')

        self.assertIsNone(client._easymesh)  # get_status no longer probes EasyMesh

    def test_get_status_skips_mlo_secondary_link_in_statistics(self) -> None:
        """BE450: statistics rows for MLO radio links use a rotating LAA MAC (HA #416)."""
        response_status = '''
{
    "success": true,
    "data": {
        "lan_macaddr": "06:e6:97:9e:23:f5",
        "mlo_host_2g_enable": "on",
        "mlo_host_5g_enable": "on",
        "mlo_host_6g_enable": "off",
        "access_devices_wireless_host": []
    }
}
'''
        response_game_accelerator = '''
{
    "data": [
        {
            "deviceName": "iPad",
            "deviceTag": "mlo",
            "isGuest": false,
            "mac": "aa:bb:cc:dd:ee:10",
            "ip": "192.168.0.50",
            "onlineTime": 120
        }
    ],
    "success": true
}
'''
        # 06:... has the locally administered bit; empty type → UNKNOWN.
        response_stats = '''
{
    "data": [
        {"mac": "06:11:22:33:44:55", "type": "", "rxpkts": 0, "txpkts": 0},
        {"mac": "aa:bb:cc:dd:ee:10", "type": "5GHz", "rxpkts": 10, "txpkts": 20}
    ],
    "success": true, "operator": "load"
}
'''
        router_class = self.router_class
        game_accelerator_path = self.game_accelerator_path

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/status?form=all&operation=read':
                    return loads(response_status)['data']
                if path == game_accelerator_path:
                    return loads(response_game_accelerator)['data']
                if path == 'admin/wireless?form=statistics':
                    return loads(response_stats)['data']
                raise ClientException()

        status = TPLinkRouterTest('', '').get_status()
        self.assertEqual(len(status.devices), 1)
        self.assertEqual(status.devices[0].macaddr, 'AA-BB-CC-DD-EE-10')
        self.assertEqual(status.devices[0].type, Connection.HOST_MLO)
        self.assertEqual(status.devices[0].packets_sent, 20)
        self.assertEqual(status.devices[0].packets_received, 10)
        self.assertEqual(status.wifi_clients_total, 1)
        self.assertEqual(status.clients_total, 1)

    def test_get_status_keeps_unknown_manufacturer_mac_in_statistics(self) -> None:
        """Stale IoT/UNKNOWN rows with a vendor OUI must still be tracked (HA #416 ESP32 case)."""
        response_status = '''
{
    "success": true,
    "data": {
        "lan_macaddr": "06:e6:97:9e:23:f5",
        "mlo_host_2g_enable": "on",
        "access_devices_wireless_host": []
    }
}
'''
        # AC:... has U/L bit clear (universally administered).
        response_stats = '''
{
    "data": [{"mac": "ac:11:22:33:44:55", "type": "", "rxpkts": 1, "txpkts": 2}],
    "success": true, "operator": "load"
}
'''
        router_class = self.router_class
        game_accelerator_path = self.game_accelerator_path

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/status?form=all&operation=read':
                    return loads(response_status)['data']
                if path == game_accelerator_path:
                    return []
                if path == 'admin/wireless?form=statistics':
                    return loads(response_stats)['data']
                raise ClientException()

        status = TPLinkRouterTest('', '').get_status()
        self.assertEqual(len(status.devices), 1)
        self.assertEqual(status.devices[0].macaddr, 'AC-11-22-33-44-55')
        self.assertEqual(status.devices[0].type, Connection.UNKNOWN)
        self.assertEqual(status.wifi_clients_total, 1)

    def test_get_status_merges_mac_formats_across_sources(self) -> None:
        """Colon/dash and case differences must not create duplicate clients."""
        response_status = '''
{
    "success": true,
    "data": {
        "lan_macaddr": "06:e6:97:9e:23:f5",
        "access_devices_wireless_host": [
            {"wire_type": "5G", "macaddr": "aa:bb:cc:dd:ee:ff",
             "ipaddr": "192.168.1.10", "hostname": "phone"}
        ]
    }
}
'''
        response_game_accelerator = '''
{
    "data": [
        {"mac": "AA-BB-CC-DD-EE-FF", "deviceTag": "5G", "isGuest": false,
         "ip": "192.168.1.10", "deviceName": "phone", "onlineTime": 10, "signal": -40}
    ],
    "success": true
}
'''
        response_stats = '''
{
    "data": [{"mac": "aa-bb-cc-dd-ee-ff", "type": "5GHz", "rxpkts": 5, "txpkts": 6}],
    "success": true, "operator": "load"
}
'''
        router_class = self.router_class
        game_accelerator_path = self.game_accelerator_path

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/status?form=all&operation=read':
                    return loads(response_status)['data']
                if path == game_accelerator_path:
                    return loads(response_game_accelerator)['data']
                if path == 'admin/wireless?form=statistics':
                    return loads(response_stats)['data']
                raise ClientException()

        status = TPLinkRouterTest('', '').get_status()
        self.assertEqual(len(status.devices), 1)
        self.assertEqual(status.devices[0].macaddr, 'AA-BB-CC-DD-EE-FF')
        self.assertEqual(status.devices[0].signal, -40)
        self.assertEqual(status.devices[0].packets_sent, 6)
        self.assertEqual(status.wifi_clients_total, 1)

    def test_is_locally_administered_mac(self) -> None:
        self.assertTrue(self.router_class._is_locally_administered_mac('06-11-22-33-44-55'))
        self.assertTrue(self.router_class._is_locally_administered_mac('02:00:00:00:00:01'))
        self.assertFalse(self.router_class._is_locally_administered_mac('AC-11-22-33-44-55'))
        self.assertFalse(self.router_class._is_locally_administered_mac('a8:bb:cc:dd:ee:ff'))

    def test_get_status_with_game_accelerator_fallback_values(self) -> None:
        response_status = '''
    {
        "success": true,
        "data": {
            "lan_macaddr": "06:e6:97:9e:23:f5",
            "access_devices_wireless_host": [
                {
                    "wire_type": "5G",
                    "macaddr": "f4:aa:bb:cc:dd:ee",
                    "ipaddr": "192.168.1.110",
                    "hostname": "CLIENT1"
                }
            ]
        }
    }
'''
        response_game_accelerator = '''
  {
      "data": [
          {"mac": "f4:aa:bb:cc:dd:ee", "deviceTag":"5G", "isGuest":false, "ip":"192.168.1.110",
          "deviceName":"CLIENT1", "downSpeed":112458738, "upSpeed":704111,
          "txRate":1441170, "rxRate":1080880, "online_time":34990.64,
          "trafficUsed":19594852347, "signal": -60},
          {"deviceName":"no-mac-device"}
      ],
      "timeout": false,
      "success": true
  }
'''
        response_stats = '''
  {
      "data": [],
      "timeout": false,
      "success": true,
      "operator": "load"
  }
'''

        router_class = self.router_class
        game_accelerator_path = self.game_accelerator_path

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/status?form=all&operation=read':
                    return loads(response_status)['data']
                elif path == game_accelerator_path:
                    return loads(response_game_accelerator)['data']
                elif path == 'admin/wireless?form=statistics':
                    return loads(response_stats)['data']
                raise ClientException()

        client = TPLinkRouterTest('', '')
        status = client.get_status()

        self.assertEqual(len(status.devices), 1)
        device = status.devices[0]
        self.assertEqual(device.macaddr, 'F4-AA-BB-CC-DD-EE')
        self.assertEqual(device.ipaddr, '192.168.1.110')
        self.assertEqual(device.hostname, 'CLIENT1')
        self.assertEqual(device.down_speed, 112458738)
        self.assertEqual(device.up_speed, 704111)
        self.assertEqual(device.tx_rate, 1441170)
        self.assertEqual(device.rx_rate, 1080880)
        self.assertEqual(device.online_time, 34990.64)
        self.assertEqual(device.traffic_usage, 19594852347)
        self.assertEqual(device.signal, -60)
        self.assertIsNone(client._easymesh)  # get_status no longer probes EasyMesh
        self.assertIsNone(device.ap_name)

    def test_get_status_with_game_accelerator_alt_keys(self) -> None:
        response_status = '''
    {
        "success": true,
        "data": {
            "lan_macaddr": "06:e6:97:9e:23:f5",
            "access_devices_wireless_host": [
                {
                    "wire_type": "5G",
                    "macaddr": "aa:bb:cc:dd:ee:ff",
                    "ipaddr": "192.168.1.120",
                    "hostname": "CLIENT2"
                }
            ]
        }
    }
'''
        response_game_accelerator = '''
  {
      "data": [
          {"mac": "aa:bb:cc:dd:ee:ff", "deviceTag":"5G", "isGuest":false, "ip":"192.168.1.120",
          "deviceName":"CLIENT2", "downloadSpeed":12345, "uploadSpeed":2345,
          "txrate":300, "rxrate":400, "onlineTime":123.45,
          "trafficUsage":987654321, "signal": -55}
      ],
      "timeout": false,
      "success": true
  }
'''
        response_stats = '''
  {
      "data": [],
      "timeout": false,
      "success": true,
      "operator": "load"
  }
'''

        router_class = self.router_class
        game_accelerator_path = self.game_accelerator_path

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/status?form=all&operation=read':
                    return loads(response_status)['data']
                elif path == game_accelerator_path:
                    return loads(response_game_accelerator)['data']
                elif path == 'admin/wireless?form=statistics':
                    return loads(response_stats)['data']
                raise ClientException()

        client = TPLinkRouterTest('', '')
        status = client.get_status()

        self.assertEqual(len(status.devices), 1)
        device = status.devices[0]
        self.assertEqual(device.macaddr, 'AA-BB-CC-DD-EE-FF')
        self.assertEqual(device.ipaddr, '192.168.1.120')
        self.assertEqual(device.hostname, 'CLIENT2')
        self.assertEqual(device.down_speed, 12345)
        self.assertEqual(device.up_speed, 2345)
        self.assertEqual(device.tx_rate, 300)
        self.assertEqual(device.rx_rate, 400)
        self.assertEqual(device.online_time, 123.45)
        self.assertTrue(device.active)
        self.assertEqual(device.traffic_usage, 987654321)
        self.assertEqual(device.signal, -55)
        self.assertIsNone(client._easymesh)  # get_status no longer probes EasyMesh
        self.assertIsNone(device.ap_name)

    def test_get_status_primary_list_inactive_when_smart_network_online_time_zero(self) -> None:
        # AX53: wired client via AP stays in access_devices_* after shutdown while
        # game_accelerator already reports onlineTime 0 (HA #449).
        response_status = '''
    {
        "success": true,
        "data": {
            "lan_macaddr": "06:e6:97:9e:23:f5",
            "access_devices_wired": [
                {
                    "wire_type": "wired",
                    "macaddr": "aa:bb:cc:dd:ee:01",
                    "ipaddr": "192.168.1.50",
                    "hostname": "Tony-PC"
                }
            ]
        }
    }
'''
        response_game_accelerator = '''
  {
      "data": [
          {"mac": "aa:bb:cc:dd:ee:01", "deviceTag":"wired", "isGuest":false, "ip":"192.168.1.50",
          "deviceName":"Tony-PC", "downloadSpeed":0, "uploadSpeed":0,
          "txRate":0, "rxRate":0, "onlineTime":0, "trafficUsage":0}
      ],
      "timeout": false,
      "success": true
  }
'''
        response_stats = '''
  {
      "data": [],
      "timeout": false,
      "success": true,
      "operator": "load"
  }
'''

        router_class = self.router_class
        game_accelerator_path = self.game_accelerator_path

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/status?form=all&operation=read':
                    return loads(response_status)['data']
                elif path == game_accelerator_path:
                    return loads(response_game_accelerator)['data']
                elif path == 'admin/wireless?form=statistics':
                    return loads(response_stats)['data']
                raise ClientException()

        client = TPLinkRouterTest('', '')
        status = client.get_status()

        self.assertEqual(len(status.devices), 1)
        device = status.devices[0]
        self.assertEqual(device.hostname, 'Tony-PC')
        self.assertEqual(device.online_time, 0)
        self.assertFalse(device.active)

    def test_get_status_does_not_query_easymesh(self) -> None:
        """get_status must not hit EasyMesh or set Device.ap_name (use get_mesh_clients)."""
        response_status = '''
{
    "success": true,
    "data": {
        "lan_macaddr": "24:00:00:00:00:18",
        "access_devices_wireless_host": [
            {
                "wire_type": "2.4G",
                "macaddr": "e8:00:00:00:00:be",
                "ipaddr": "10.1.1.2",
                "hostname": "Solarman"
            }
        ],
        "wireless_2g_enable": "on"
    }
}
'''
        response_stats = '{"data": [], "timeout": false, "success": true, "operator": "load"}'
        router_class = self.router_class
        requested = []

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                requested.append(path)
                if path == 'admin/status?form=all&operation=read':
                    return loads(response_status)['data']
                if path == 'admin/wireless?form=statistics':
                    return loads(response_stats)['data']
                raise ClientException('unexpected path: {}'.format(path))

        client = TPLinkRouterTest('', '')
        self.assertIsNone(client._easymesh)
        status = client.get_status()

        self.assertIsNone(client._easymesh)
        self.assertFalse(any('easymesh_network' in path for path in requested))
        self.assertEqual(len(status.devices), 1)
        self.assertIsNone(status.devices[0].ap_name)
        self.assertIsNone(status.devices[0].signal)

    def test_get_mesh_nodes(self) -> None:
        """EasyMesh node list on BE-series firmware: adds signal_strength and support_reboot."""
        response = """
{
    "success": true,
    "data": [
        {
            "mac": "24-00-00-00-00-01",
            "client_num": 34,
            "ip": "10.1.1.1",
            "role": "main_router",
            "name": "Main router",
            "model": "Archer BE550",
            "status": "connected",
            "location": "Living Room",
            "vendor": "TP-Link",
            "device_type": "WirelessRouter"
        },
        {
            "mac": "24-00-00-00-00-02",
            "connect_type": "wireless",
            "support_reboot": true,
            "location": "Other",
            "signal_strength": 2,
            "client_num": 8,
            "parent_mac": "24-00-00-00-00-01",
            "vendor": "TP-Link",
            "mesh_type": "easymesh",
            "name": "Satellite AX55",
            "model": "Archer AX55",
            "status": "connected",
            "ip": "10.1.1.63",
            "role": "satellite_router",
            "device_type": "WirelessRouter"
        },
        {
            "mac": "24-00-00-00-00-03",
            "connect_type": "wireless",
            "support_reboot": true,
            "location": "Other",
            "signal_strength": 3,
            "client_num": 1,
            "parent_mac": "24-00-00-00-00-02",
            "vendor": "TP-Link",
            "mesh_type": "easymesh",
            "name": "Satellite RE330",
            "model": "RE330",
            "status": "connected",
            "ip": "10.1.1.62",
            "role": "satellite_router",
            "device_type": "RangeExtender"
        },
        {
            "mac": "24-00-00-00-00-04",
            "connect_type": "wire",
            "support_reboot": false,
            "client_num": 10,
            "parent_mac": "24-00-00-00-00-01",
            "vendor": "TP-Link",
            "mesh_type": "easymesh",
            "name": "Satellite RE500X",
            "model": "RE500X",
            "status": "disconnected",
            "ip": "10.1.1.60",
            "role": "satellite_router",
            "device_type": "RangeExtender"
        }
    ]
}
"""

        router_class = self.router_class
        easymesh_device_list_path = self.easymesh_device_list_path

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == easymesh_device_list_path:
                    return loads(response)['data']
                raise ClientException()

        client = TPLinkRouterTest('', '')
        mesh_nodes = client.get_mesh_nodes()

        self.assertEqual(len(mesh_nodes), 4)

        main_router = mesh_nodes[0]
        self.assertTrue(main_router.is_main_router)
        self.assertEqual(main_router.role, 'main_router')
        self.assertEqual(main_router.macaddr, '24-00-00-00-00-01')
        self.assertIsInstance(main_router.macaddress, EUI48)
        self.assertEqual(main_router.ipaddr, '10.1.1.1')
        self.assertIsInstance(main_router.ipaddress, IPv4Address)
        self.assertEqual(main_router.name, 'Main router')
        self.assertEqual(main_router.model, 'Archer BE550')
        self.assertEqual(main_router.status, 'connected')
        self.assertEqual(main_router.device_type, 'WirelessRouter')
        self.assertEqual(main_router.vendor, 'TP-Link')
        self.assertEqual(main_router.location, 'Living Room')
        self.assertEqual(main_router.client_num, 34)
        # The main router reports no uplink, so these stay unset
        self.assertIsNone(main_router.parent_macaddr)
        self.assertIsNone(main_router.parent_macaddress)
        self.assertIsNone(main_router.connect_type)
        self.assertIsNone(main_router.mesh_type)
        self.assertIsNone(main_router.signal_level)
        self.assertIsNone(main_router.support_reboot)

        satellite = mesh_nodes[1]
        self.assertFalse(satellite.is_main_router)
        self.assertEqual(satellite.role, 'satellite_router')
        self.assertEqual(satellite.parent_macaddr, '24-00-00-00-00-01')
        self.assertIsInstance(satellite.parent_macaddress, EUI48)
        self.assertEqual(satellite.connect_type, 'wireless')
        self.assertEqual(satellite.mesh_type, 'easymesh')
        self.assertEqual(satellite.signal_level, 2)
        self.assertTrue(satellite.support_reboot)
        self.assertEqual(satellite.client_num, 8)
        self.assertEqual(satellite.device_type, 'WirelessRouter')

        # Multi-hop: this node uplinks through another satellite, not the main router
        self.assertEqual(mesh_nodes[2].parent_macaddr, '24-00-00-00-00-02')
        self.assertEqual(mesh_nodes[2].device_type, 'RangeExtender')

        wired = mesh_nodes[3]
        self.assertEqual(wired.connect_type, 'wired')
        self.assertEqual(wired.status, 'disconnected')
        self.assertFalse(wired.support_reboot)
        # location is optional and absent for this node
        self.assertIsNone(wired.location)

    def test_get_mesh_nodes_ax_payload_omits_signal_and_reboot(self) -> None:
        """AX-series list has no signal_strength / support_reboot; those stay None."""
        # From res/EasyMesh-device-list-responses.txt (AX55), same shape as get_status tests
        response = """
{
    "success": true,
    "data": [
        {
            "mac": "24-00-00-00-00-18",
            "client_num": 28,
            "ip": "10.1.1.251",
            "role": "main_router",
            "name": "AX55 main",
            "model": "Archer AX55",
            "status": "connected",
            "location": "meals",
            "vendor": "TP-Link",
            "device_type": "WirelessRouter"
        },
        {
            "mac": "60-00-00-00-00-F5",
            "connect_type": "wire",
            "client_num": 3,
            "parent_mac": "24-00-00-00-00-18",
            "ip": "10.1.1.5",
            "mesh_type": "easymesh",
            "name": "Archer AX23",
            "model": "Archer AX23",
            "status": "connected",
            "role": "satellite_router",
            "device_type": "WirelessRouter"
        },
        {
            "mac": "A8-00-00-00-00-EE",
            "connect_type": "wireless",
            "client_num": 1,
            "parent_mac": "24-00-00-00-00-18",
            "name": "RE200",
            "model": "RE200",
            "status": "connected",
            "ip": "10.1.1.36",
            "role": "satellite_router",
            "device_type": "RangeExtender"
        }
    ]
}
"""

        router_class = self.router_class
        easymesh_device_list_path = self.easymesh_device_list_path

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == easymesh_device_list_path:
                    return loads(response)['data']
                raise ClientException()

        client = TPLinkRouterTest('', '')
        mesh_nodes = client.get_mesh_nodes()

        self.assertEqual(len(mesh_nodes), 3)
        self.assertTrue(mesh_nodes[0].is_main_router)
        self.assertEqual(mesh_nodes[1].parent_macaddr, '24-00-00-00-00-18')
        self.assertEqual(mesh_nodes[1].connect_type, 'wired')
        self.assertEqual(mesh_nodes[2].device_type, 'RangeExtender')
        for node in mesh_nodes:
            self.assertIsNone(node.signal_level)
            self.assertIsNone(node.support_reboot)

    def test_reboot_mesh_node(self) -> None:
        router_class = self.router_class
        calls: list[tuple[str, str]] = []

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                calls.append((path, data))
                return {}

        client = TPLinkRouterTest('', '')
        client.reboot_mesh_node('5C-E9-31-27-C4-46')

        self.assertEqual(len(calls), 1)
        path, data = calls[0]
        self.assertEqual(path, 'admin/easymesh_network?form=available_mesh_device_manage')
        self.assertEqual(dict(parse_qsl(data)), {'operation': 'reboot', 'mac': '5C-E9-31-27-C4-46'})

    def test_reboot_mesh_node_sends_mac_in_router_notation(self) -> None:
        router_class = self.router_class
        sent: list[dict] = []

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                sent.append(dict(parse_qsl(data)))
                return {}

        client = TPLinkRouterTest('', '')
        client.reboot_mesh_node('5c:e9:31:27:c4:46')
        client.reboot_mesh_node(str(EUI48('5c-e9-31-27-c4-46')))

        self.assertEqual([item['mac'] for item in sent], ['5C-E9-31-27-C4-46'] * 2)

    def test_reboot_mesh_node_rejects_invalid_mac(self) -> None:
        router_class = self.router_class
        calls: list[str] = []

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                calls.append(path)
                return {}

        client = TPLinkRouterTest('', '')

        with self.assertRaises(ValueError):
            client.reboot_mesh_node('not-a-mac')
        self.assertEqual(calls, [])

    def test_reboot_mesh_node_propagates_router_error(self) -> None:
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                raise ClientException('TplinkRouter - Response with error')

        client = TPLinkRouterTest('', '')

        with self.assertRaises(ClientException):
            client.reboot_mesh_node('5C-E9-31-27-C4-46')

    def test_mesh_node_is_main_router_accepts_both_role_vocabularies(self) -> None:
        """One predicate serves every family: EasyMesh says main_router, Deco says master."""
        self.assertTrue(MeshNode(role='main_router').is_main_router)
        self.assertTrue(MeshNode(role='master').is_main_router)
        self.assertFalse(MeshNode(role='satellite_router').is_main_router)
        self.assertFalse(MeshNode().is_main_router)

    def test_get_mesh_nodes_returns_empty_when_unsupported(self) -> None:
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                raise ClientException()

        client = TPLinkRouterTest('', '')

        self.assertEqual(client.get_mesh_nodes(), [])
        self.assertFalse(client._easymesh)
        self.assertFalse(client._onemesh)
        # Once both flags are cleared the forms are not requested again
        self.assertEqual(client.get_mesh_nodes(), [])

    def test_get_mesh_nodes_empty_response(self) -> None:
        router_class = self.router_class
        easymesh_device_list_path = self.easymesh_device_list_path
        calls: list[str] = []

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                calls.append(path)
                if path == easymesh_device_list_path:
                    return []
                raise ClientException()

        client = TPLinkRouterTest('', '')

        self.assertEqual(client.get_mesh_nodes(), [])
        self.assertTrue(client._easymesh)
        self.assertIsNone(client._onemesh)
        self.assertEqual(calls, [easymesh_device_list_path])
        # Empty EasyMesh must not fall through to OneMesh on later polls either
        self.assertEqual(client.get_mesh_nodes(), [])
        self.assertEqual(calls, [easymesh_device_list_path, easymesh_device_list_path])

    def test_get_mesh_clients(self) -> None:
        response_easymesh_list = '''
{
    "success": true,
    "data": [
        {"mac": "24-00-00-00-00-18", "role": "main_router", "name": "AX55 main"},
        {"mac": "60-00-00-00-00-F5", "role": "satellite_router", "name": "Archer AX23"},
        {"name": "no-mac-skipped"}
    ]
}
'''
        response_sclient_main = '''
{
    "success": true,
    "data": {
        "mac": "24-00-00-00-00-18",
        "mac_24g": "24-00-00-00-00-19",
        "mac_5g": "24-00-00-00-00-1A",
        "mesh_nclient_list": [
            {"mac": "34-00-00-00-00-A8", "name": "Aircon_Bedroom", "is_wired": false,
             "ip": "10.1.1.27"},
            {"name": "missing-mac-skipped"}
        ],
        "name": "AX55 main"
    }
}
'''
        response_sclient_ax23 = '''
{
    "success": true,
    "data": {
        "mac": "60-00-00-00-00-F5",
        "mesh_nclient_list": [
            {"mac": "E8-00-00-00-00-BE", "signal_strength": -47, "connection_type": "2.4G",
             "ip": "10.1.1.2", "guest": "NON_GUEST", "name": "Solarman", "rxrate": 72,
             "is_wired": false, "txrate": 14}
        ]
    }
}
'''
        sclient_by_mac = {
            '24-00-00-00-00-18': response_sclient_main,
            '60-00-00-00-00-F5': response_sclient_ax23,
        }
        router_class = self.router_class
        easymesh_device_list_path = self.easymesh_device_list_path

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == easymesh_device_list_path:
                    return loads(response_easymesh_list)['data']
                if path.startswith('admin/easymesh_network?form=mesh_sclient_detail'):
                    mac = TestTPLinkClient._easymesh_sclient_mac(path, data)
                    return loads(sclient_by_mac[mac])['data']
                raise ClientException()

        client = TPLinkRouterTest('', '')
        result = client.get_mesh_clients()

        self.assertEqual(len(result), 2)
        self.assertIsInstance(result[0], MeshApClients)
        self.assertEqual(result[0].name, 'AX55 main')
        self.assertEqual(result[0].macaddr, '24-00-00-00-00-18')
        self.assertEqual(result[0].macaddr_24g, '24-00-00-00-00-19')
        self.assertEqual(result[0].macaddr_5g, '24-00-00-00-00-1A')
        self.assertIsNone(result[0].macaddr_6g)
        self.assertEqual(len(result[0].clients), 1)
        self.assertIsInstance(result[0].clients[0], MeshClient)
        self.assertEqual(result[0].clients[0].macaddr, '34-00-00-00-00-A8')
        self.assertEqual(result[0].clients[0].hostname, 'Aircon_Bedroom')
        self.assertEqual(result[0].clients[0].ipaddr, '10.1.1.27')
        self.assertFalse(result[0].clients[0].is_wired)

        self.assertEqual(result[1].name, 'Archer AX23')
        self.assertEqual(len(result[1].clients), 1)
        self.assertEqual(result[1].clients[0].macaddr, 'E8-00-00-00-00-BE')
        self.assertEqual(result[1].clients[0].signal, -47)
        self.assertEqual(result[1].clients[0].connection_type, '2.4G')
        self.assertEqual(result[1].clients[0].rx_rate, 72)
        self.assertEqual(result[1].clients[0].tx_rate, 14)

    def test_get_mesh_clients_detail_errors_are_skipped(self) -> None:
        """A failing mesh_sclient_detail must not abort get_mesh_clients or disable EasyMesh."""
        response_easymesh_list = '''
{
    "success": true,
    "data": [
        {"mac": "24-00-00-00-00-18", "role": "main_router", "name": "AX55 main"},
        {"mac": "60-00-00-00-00-F5", "role": "satellite_router", "name": "Archer AX23"}
    ]
}
'''
        response_sclient_ax23 = '''
{
    "success": true,
    "data": {
        "mac": "60-00-00-00-00-F5",
        "role": "satellite_router",
        "name": "Archer AX23",
        "mesh_nclient_list": [
            {"mac": "E8-00-00-00-00-BE", "signal_strength": -47, "name": "Solarman"}
        ]
    }
}
'''
        router_class = self.router_class
        easymesh_device_list_path = self.easymesh_device_list_path

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == easymesh_device_list_path:
                    return loads(response_easymesh_list)['data']
                if path.startswith('admin/easymesh_network?form=mesh_sclient_detail'):
                    mac = TestTPLinkClient._easymesh_sclient_mac(path, data)
                    if mac == '24-00-00-00-00-18':
                        raise ClientException('detail failed')
                    if mac == '60-00-00-00-00-F5':
                        return loads(response_sclient_ax23)['data']
                raise ClientException()

        client = TPLinkRouterTest('', '')
        result = client.get_mesh_clients()

        self.assertTrue(client._easymesh)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].name, 'Archer AX23')
        self.assertEqual(len(result[0].clients), 1)
        self.assertEqual(result[0].clients[0].macaddr, 'E8-00-00-00-00-BE')
        self.assertEqual(result[0].clients[0].signal, -47)

    def test_get_mesh_clients_returns_empty_when_unsupported(self) -> None:
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                raise ClientException()

        client = TPLinkRouterTest('', '')
        self.assertEqual(client.get_mesh_clients(), [])
        self.assertFalse(client._easymesh)
        self.assertFalse(client._onemesh)
        self.assertEqual(client.get_mesh_clients(), [])

    def test_get_mesh_nodes_onemesh(self) -> None:
        response_onemesh = '''
{
    "success": true,
    "data": {
        "mac": "24-00-00-00-00-18",
        "ip": "192.168.0.1",
        "name": "AX11000",
        "model": "Archer AX11000",
        "device_type": "WirelessRouter",
        "mesh_nclient_num": 37,
        "mesh_sclient_list": [
            {
                "mac": "60-00-00-00-00-F5",
                "ip": "192.168.0.2",
                "name": "RE705X",
                "model": "RE705X",
                "status": "connected",
                "device_type": "RangeExtender",
                "mesh_nclient_num": 15,
                "signal_strength": 3
            }
        ]
    }
}
'''
        router_class = self.router_class
        easymesh_device_list_path = self.easymesh_device_list_path
        onemesh_topology_path = self.onemesh_topology_path

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == easymesh_device_list_path:
                    raise ClientException('no easymesh')
                if path == onemesh_topology_path:
                    return loads(response_onemesh)['data']
                raise ClientException()

        client = TPLinkRouterTest('', '')
        nodes = client.get_mesh_nodes()

        self.assertFalse(client._easymesh)
        self.assertTrue(client._onemesh)
        self.assertEqual(len(nodes), 2)
        self.assertEqual(nodes[0].role, 'main_router')
        self.assertEqual(nodes[0].mesh_type, 'onemesh')
        self.assertEqual(nodes[0].macaddr, '24-00-00-00-00-18')
        self.assertEqual(nodes[0].client_num, 37)
        self.assertTrue(nodes[0].is_main_router)
        self.assertEqual(nodes[1].role, 'extender')
        self.assertEqual(nodes[1].macaddr, '60-00-00-00-00-F5')
        self.assertEqual(nodes[1].parent_macaddr, '24-00-00-00-00-18')
        self.assertEqual(nodes[1].client_num, 15)
        self.assertEqual(nodes[1].signal_level, 3)
        self.assertEqual(nodes[1].status, 'connected')

    def test_get_mesh_clients_onemesh(self) -> None:
        response_onemesh = '''
{
    "success": true,
    "data": {
        "mac": "24-00-00-00-00-18",
        "name": "AX11000",
        "mesh_nclient_list": [
            {"mac": "34-00-00-00-00-A8", "name": "phone", "ip": "192.168.0.10",
             "wire_type": "2.4G", "guest": "NON_GUEST", "device_type": "phone"},
            {"name": "missing-mac-skipped"}
        ],
        "mesh_sclient_list": [
            {
                "mac": "60-00-00-00-00-F5",
                "name": "RE705X",
                "mac_24g": "60-00-00-00-00-F6",
                "mac_5g": "60-00-00-00-00-F7",
                "link_speed_24g": 229400,
                "link_speed_5g": "1134300",
                "mesh_nclient_list": [
                    {"mac": "E8-00-00-00-00-BE", "name": "laptop", "ip": "192.168.0.20",
                     "connection_type": "5G", "device_type": "pc"}
                ]
            }
        ]
    }
}
'''
        router_class = self.router_class
        easymesh_device_list_path = self.easymesh_device_list_path
        onemesh_topology_path = self.onemesh_topology_path

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == easymesh_device_list_path:
                    raise ClientException('no easymesh')
                if path == onemesh_topology_path:
                    return loads(response_onemesh)['data']
                raise ClientException()

        client = TPLinkRouterTest('', '')
        result = client.get_mesh_clients()

        self.assertFalse(client._easymesh)
        self.assertTrue(client._onemesh)
        self.assertEqual(len(result), 2)
        self.assertEqual(result[0].name, 'AX11000')
        self.assertEqual(result[0].macaddr, '24-00-00-00-00-18')
        self.assertEqual(len(result[0].clients), 1)
        self.assertEqual(result[0].clients[0].hostname, 'phone')
        self.assertEqual(result[0].clients[0].connection_type, '2.4G')
        self.assertEqual(result[0].clients[0].device_type, 'phone')
        self.assertEqual(result[1].name, 'RE705X')
        self.assertEqual(result[1].macaddr_24g, '60-00-00-00-00-F6')
        self.assertEqual(result[1].link_speed_24g, 229400)
        self.assertEqual(result[1].link_speed_5g, 1134300)
        self.assertEqual(len(result[1].clients), 1)
        self.assertEqual(result[1].clients[0].connection_type, '5G')
        self.assertEqual(result[1].clients[0].device_type, 'pc')

    def test_get_mesh_clients_onemesh_empty_payload(self) -> None:
        """Falsy OneMesh payload must return [] without UnboundLocalError."""
        router_class = self.router_class
        easymesh_device_list_path = self.easymesh_device_list_path
        onemesh_topology_path = self.onemesh_topology_path

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == easymesh_device_list_path:
                    raise ClientException('no easymesh')
                if path == onemesh_topology_path:
                    return None
                raise ClientException()

        client = TPLinkRouterTest('', '')
        self.assertEqual(client.get_mesh_clients(), [])
        self.assertFalse(client._easymesh)
        self.assertTrue(client._onemesh)

    def _axe75_sclient_list(self) -> list:
        return [
            {
                'mac': '00-00-00-00-00-01',
                'connect_type': 'wireless',
                'signal_strength': 3,
                'client_num': 7,
                'ip': '192.168.0.11',
                'mesh_type': 'easymesh',
                'name': 'Kitchen RE705X',
                'model': 'RE705X',
                'status': 'connected',
                'location': 'kitchen',
                'vendor': 'TP-Link',
                'device_type': 'RangeExtender',
            },
            {
                'mac': '00-00-00-00-00-02',
                'connect_type': 'wire',
                'signal_strength': 0,
                'client_num': 5,
                'ip': ' ',
                'mesh_type': 'easymesh',
                'name': 'RE705X-Outdoor',
                'model': 'RE705X-Outdoor',
                'status': 'connected',
                'location': 'other',
                'vendor': 'TP-Link',
                'device_type': 'RangeExtender',
            },
        ]

    def _axe75_topology(self) -> dict:
        return {
            'mac': '00-00-00-00-00-04',
            'ip': '192.168.0.1',
            'name': 'AXE75',
            'model': 'AXE5400 Tri-Band Wi-Fi 6E Router',
            'device_type': 'WirelessRouter',
            'mesh_nclient_num': 48,
            'mesh_sclient_list': {},
            'mesh_nclient_list': [
                {
                    'mac': '00-00-00-00-00-22',
                    'name': 'desk',
                    'ip': '192.168.0.20',
                    'wire_type': 'wired',
                    'guest': 'NON_GUEST',
                    'device_type': 'Controller',
                },
            ],
        }

    def test_get_mesh_nodes_sclient_list_fallback(self) -> None:
        """AXE75 has no get_mesh_device_list_all; satellites come from mesh_sclient_list_all."""
        router_class = self.router_class
        easymesh_device_list_path = self.easymesh_device_list_path
        easymesh_sclient_list_path = self.easymesh_sclient_list_path
        onemesh_topology_path = self.onemesh_topology_path
        satellites = self._axe75_sclient_list()
        topology = self._axe75_topology()
        calls: list[str] = []

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                calls.append(path)
                if path == easymesh_device_list_path:
                    raise ClientException('no such callback')
                if path == easymesh_sclient_list_path:
                    return satellites
                if path == onemesh_topology_path:
                    return topology
                raise ClientException()

        client = TPLinkRouterTest('', '')
        nodes = client.get_mesh_nodes()

        self.assertTrue(client._easymesh)
        self.assertTrue(client._easymesh_sclient_list)
        self.assertIsNone(client._onemesh)
        self.assertEqual(len(nodes), 3)
        self.assertEqual(nodes[0].role, 'main_router')
        self.assertTrue(nodes[0].is_main_router)
        self.assertEqual(nodes[0].macaddr, '00-00-00-00-00-04')
        self.assertEqual(nodes[0].ipaddr, '192.168.0.1')
        self.assertEqual(nodes[0].name, 'AXE75')
        self.assertEqual(nodes[0].client_num, 48)
        self.assertIsNone(nodes[0].mesh_type)
        self.assertEqual(nodes[1].role, 'satellite_router')
        self.assertEqual(nodes[1].mesh_type, 'easymesh')
        self.assertEqual(nodes[1].connect_type, 'wireless')
        self.assertEqual(nodes[1].signal_level, 3)
        self.assertEqual(nodes[1].client_num, 7)
        self.assertIsNone(nodes[1].parent_macaddr)
        self.assertEqual(nodes[2].connect_type, 'wired')
        self.assertIsNone(nodes[2].ipaddr)
        self.assertEqual(
            calls, [easymesh_device_list_path, easymesh_sclient_list_path, onemesh_topology_path])

        calls.clear()
        client.get_mesh_nodes()
        self.assertEqual(calls, [easymesh_sclient_list_path, onemesh_topology_path])

    def test_get_mesh_nodes_keeps_primary_easymesh_form(self) -> None:
        router_class = self.router_class
        easymesh_device_list_path = self.easymesh_device_list_path
        calls: list[str] = []

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                calls.append(path)
                if path == easymesh_device_list_path:
                    return [{'mac': '24-00-00-00-00-18', 'role': 'main_router', 'name': 'AX55'}]
                raise ClientException('fallback must not run')

        client = TPLinkRouterTest('', '')
        nodes = client.get_mesh_nodes()

        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0].name, 'AX55')
        self.assertTrue(client._easymesh)
        self.assertIsNone(client._easymesh_sclient_list)
        self.assertEqual(calls, [easymesh_device_list_path])

    def test_get_mesh_clients_sclient_list_fallback(self) -> None:
        router_class = self.router_class
        easymesh_device_list_path = self.easymesh_device_list_path
        easymesh_sclient_list_path = self.easymesh_sclient_list_path
        onemesh_topology_path = self.onemesh_topology_path
        satellites = self._axe75_sclient_list()
        topology = self._axe75_topology()
        detail = {
            '00-00-00-00-00-01': {
                'mac': '00-00-00-00-00-01',
                'mac_24g': '00-00-00-00-00-06',
                'mac_5g': '00-00-00-00-00-05',
                'link_speed_24g': 292864,
                'link_speed_5g': 737280,
                'signal_level_24g': 3,
                'mesh_nclient_list': [
                    {
                        'mac': '00-00-00-00-00-07',
                        'name': 'phone',
                        'ip': '192.168.0.30',
                        'connection_type': '2.4G',
                        'signal_strength': -55,
                        'rxrate': 86,
                        'txrate': 86,
                    },
                ],
            },
            '00-00-00-00-00-02': {
                'mac': '00-00-00-00-00-02',
                'mesh_nclient_list': [],
            },
        }

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == easymesh_device_list_path:
                    raise ClientException('no such callback')
                if path == easymesh_sclient_list_path:
                    return satellites
                if path == onemesh_topology_path:
                    return topology
                if path.startswith('admin/easymesh_network?form=mesh_sclient_detail'):
                    mac = TestTPLinkClient._easymesh_sclient_mac(path, data)
                    if mac == '00-00-00-00-00-04':
                        raise ClientException('no controller detail')
                    return detail[mac]
                raise ClientException()

        client = TPLinkRouterTest('', '')
        result = client.get_mesh_clients()

        self.assertEqual(len(result), 3)
        self.assertEqual(result[0].macaddr, '00-00-00-00-00-04')
        self.assertEqual(result[0].name, 'AXE75')
        self.assertEqual(len(result[0].clients), 1)
        self.assertEqual(result[0].clients[0].macaddr, '00-00-00-00-00-22')
        self.assertEqual(result[0].clients[0].connection_type, 'wired')
        self.assertEqual(result[0].clients[0].hostname, 'desk')
        self.assertEqual(result[1].macaddr, '00-00-00-00-00-01')
        self.assertEqual(result[1].macaddr_5g, '00-00-00-00-00-05')
        self.assertEqual(result[1].link_speed_5g, 737280)
        self.assertEqual(result[1].clients[0].signal, -55)
        self.assertEqual(result[1].clients[0].rx_rate, 86)
        self.assertEqual(result[2].macaddr, '00-00-00-00-00-02')
        self.assertEqual(result[2].clients, [])

    def test_get_mesh_nodes_sclient_list_error_after_support_raises(self) -> None:
        router_class = self.router_class
        easymesh_device_list_path = self.easymesh_device_list_path
        easymesh_sclient_list_path = self.easymesh_sclient_list_path
        onemesh_topology_path = self.onemesh_topology_path
        satellites = self._axe75_sclient_list()
        topology = self._axe75_topology()
        state = {'fail': False}

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == easymesh_device_list_path:
                    raise ClientException('no such callback')
                if path == easymesh_sclient_list_path:
                    if state['fail']:
                        raise ClientException('later miss')
                    return satellites
                if path == onemesh_topology_path:
                    return topology
                raise ClientException()

        client = TPLinkRouterTest('', '')
        self.assertEqual(len(client.get_mesh_nodes()), 3)
        state['fail'] = True
        with self.assertRaises(ClientException):
            client.get_mesh_nodes()
        self.assertTrue(client._easymesh)
        self.assertTrue(client._easymesh_sclient_list)

    def test_get_mesh_nodes_sclient_list_session_expired_does_not_latch(self) -> None:
        router_class = self.router_class
        easymesh_device_list_path = self.easymesh_device_list_path
        easymesh_sclient_list_path = self.easymesh_sclient_list_path

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == easymesh_device_list_path:
                    raise ClientException('no such callback')
                if path == easymesh_sclient_list_path:
                    raise SessionExpired()
                raise ClientException()

        client = TPLinkRouterTest('', '')
        with self.assertRaises(SessionExpired):
            client.get_mesh_nodes()
        self.assertIsNone(client._easymesh)
        self.assertIsNone(client._easymesh_sclient_list)
        self.assertIsNone(client._onemesh)

    def test_get_status_with_perf_request(self) -> None:
        response_status = '''
    {
        "success": true,
        "data": {
            "lan_macaddr": "06:e6:97:9e:23:f5",
            "guest_2g_enable": "on",
            "wireless_2g_enable": "on"
        }
    }
    '''
        perf_stats = '''
      {
          "data": {"mem_usage":0.47, "cpu_usage":0.25},
          "timeout": false,
          "success": true,
          "operator": "load"
      }
    '''
        response_stats = '''
      {
          "data": [],
          "timeout": false,
          "success": true,
          "operator": "load"
      }
    '''

        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/status?form=all&operation=read':
                    return loads(response_status)['data']
                elif path == 'admin/status?form=perf&operation=read':
                    return loads(perf_stats)['data']
                elif path == 'admin/wireless?form=statistics':
                    return loads(response_stats)['data']
                raise ClientException()

        client = TPLinkRouterTest('', '')
        status = client.get_status()

        self.assertIsInstance(status, Status)
        self.assertEqual(status.wan_macaddr, None)
        self.assertEqual(status.lan_macaddr, '06-E6-97-9E-23-F5')
        self.assertIsInstance(status.lan_macaddress, EUI48)
        self.assertEqual(status.wan_ipv4_addr, None)
        self.assertEqual(status.lan_ipv4_addr, None)
        self.assertEqual(status.wan_ipv4_gateway, None)
        self.assertEqual(status.wired_total, 0)
        self.assertEqual(status.wifi_clients_total, 0)
        self.assertEqual(status.guest_clients_total, 0)
        self.assertEqual(status.clients_total, 0)
        self.assertEqual(status.iot_clients_total, None)
        self.assertEqual(status.guest_2g_enable, True)
        self.assertEqual(status.guest_5g_enable, None)
        self.assertEqual(status.guest_6g_enable, None)
        self.assertEqual(status.iot_2g_enable, None)
        self.assertEqual(status.iot_5g_enable, None)
        self.assertEqual(status.iot_6g_enable, None)
        self.assertEqual(status.wifi_2g_enable, True)
        self.assertEqual(status.wifi_5g_enable, None)
        self.assertEqual(status.wifi_6g_enable, None)
        self.assertEqual(status.wan_ipv4_uptime, None)
        self.assertEqual(status.mem_usage, 0.47)
        self.assertEqual(status.cpu_usage, 0.25)
        self.assertEqual(len(status.devices), 0)
        self.assertIsNone(client._easymesh)  # get_status no longer probes EasyMesh

    def test_set_wifi(self) -> None:
        check_url = ''
        check_data = ''
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                nonlocal check_url, check_data
                check_url = path
                check_data = data
                return None

        client = TPLinkRouterTest('', '')
        result = client.set_wifi(Connection.HOST_2G, False)
        self.assertIsNone(result)
        self.assertEqual(check_url, 'admin/wireless?form=wireless_2g')
        self.assertEqual(check_data, 'operation=write&enable=off')
        client.set_wifi(Connection.HOST_2G, True)
        self.assertEqual(check_url, 'admin/wireless?form=wireless_2g')
        self.assertEqual(check_data, 'operation=write&enable=on')
        client.set_wifi(Connection.HOST_5G, False)
        self.assertEqual(check_url, 'admin/wireless?form=wireless_5g')
        self.assertEqual(check_data, 'operation=write&enable=off')
        client.set_wifi(Connection.HOST_6G, True)
        self.assertEqual(check_url, 'admin/wireless?form=wireless_6g')
        self.assertEqual(check_data, 'operation=write&enable=on')
        client.set_wifi(Connection.GUEST_2G, True)
        self.assertEqual(check_url, 'admin/wireless?form=guest_2g')
        self.assertEqual(check_data, 'operation=write&enable=on')
        client.set_wifi(Connection.GUEST_5G, False)
        self.assertEqual(check_url, 'admin/wireless?form=guest_5g')
        self.assertEqual(check_data, 'operation=write&enable=off')
        client.set_wifi(Connection.GUEST_6G, True)
        self.assertEqual(check_url, 'admin/wireless?form=guest_6g')
        self.assertEqual(check_data, 'operation=write&enable=on')
        client.set_wifi(Connection.IOT_2G, True)
        self.assertEqual(check_url, 'admin/wireless?form=iot_2g')
        self.assertEqual(check_data, 'operation=write&enable=on')
        client.set_wifi(Connection.IOT_5G, False)
        self.assertEqual(check_url, 'admin/wireless?form=iot_5g')
        self.assertEqual(check_data, 'operation=write&enable=off')
        client.set_wifi(Connection.IOT_6G, True)
        self.assertEqual(check_url, 'admin/wireless?form=iot_6g')
        self.assertEqual(check_data, 'operation=write&enable=on')

    def _reservation_router(self, rows: list, max_rules: int | None = 64, drop_writes: bool = False,
                            envelope: str | None = None):
        """Return (client, calls) backed by an in-memory reservation table.

        Mimics the LuCI form: load returns the rows (optionally wrapped in a
        ``list`` envelope) plus ``others.max_rules``; insert/update/remove
        mutate the table unless ``drop_writes`` simulates a router that answers
        success without saving (Archer AX1800 with a full table).
        """
        calls = []
        table = [dict(r) for r in rows]
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | list | None:
                calls.append((path, data))
                body = dict(parse_qsl(data)) if data and '=' in data else {}
                op = body.get('operation') or ('load' if 'operation=load' in path else None)
                if op == 'load':
                    self._last_response_others = {'max_rules': max_rules} if max_rules is not None else None
                    items = [dict(r) for r in table]
                    return {envelope: items} if envelope else items
                if drop_writes:
                    return None
                if op == 'insert':
                    table.append(loads(body['new']))
                elif op == 'update':
                    old = loads(body['old'])
                    for i, item in enumerate(table):
                        if item['mac'] == old['mac']:
                            table[i] = loads(body['new'])
                elif op == 'remove':
                    del table[int(body['index'])]
                return None

        return TPLinkRouterTest('', ''), calls

    def test_get_ipv4_reservations_info(self) -> None:
        client, _ = self._reservation_router([
            {'mac': '02-00-00-00-00-16', 'ip': '10.0.0.116', 'comment': 'auto', 'hostname': 'auto', 'enable': 'on'},
            {'mac': 'AA-BB-CC-DD-EE-FF', 'ip': '10.0.0.50', 'comment': '', 'enable': 'off'},
            # Empty comment must fall back to hostname (AX UI name field).
            {'mac': '02-00-00-00-00-20', 'ip': '10.0.0.20', 'comment': '', 'hostname': 'phone', 'enable': 'on'},
        ])
        info = client.get_ipv4_reservations_info()
        self.assertEqual(info.max_rules, 64)
        self.assertEqual(info.used, 3)
        self.assertEqual(info.free, 61)
        self.assertFalse(info.is_full)
        self.assertEqual(info.reservations[0].hostname, 'auto')
        self.assertEqual(info.reservations[1].macaddr, 'AA-BB-CC-DD-EE-FF')
        self.assertFalse(info.reservations[1].enabled)
        self.assertEqual(info.reservations[2].hostname, 'phone')

    def test_get_ipv4_reservations_info_without_max(self) -> None:
        client, _ = self._reservation_router([], max_rules=None, envelope='list')
        info = client.get_ipv4_reservations_info()
        self.assertIsNone(info.max_rules)
        self.assertIsNone(info.free)
        self.assertFalse(info.is_full)

    def test_add_ipv4_reservation(self) -> None:
        client, calls = self._reservation_router([])
        result = client.add_ipv4_reservation('02:00:00:00:00:16', '10.0.0.116', 'auto')
        self.assertIsNone(result)
        self.assertEqual(len(calls), 3)
        check_url, check_data = calls[1]
        self.assertEqual(check_url, 'admin/dhcps?form=reservation')
        body = dict(parse_qsl(check_data))
        self.assertEqual(body['operation'], 'insert')
        self.assertEqual(
            loads(body['new']),
            {'mac': '02-00-00-00-00-16', 'ip': '10.0.0.116', 'comment': 'auto', 'hostname': 'auto',
             'enable': 'on'})

        # MAC is normalised to dash-uppercase and a disabled entry sends enable=off
        client.add_ipv4_reservation('aa-bb-cc-dd-ee-ff', '10.0.0.50', enable=False)
        body = dict(parse_qsl(calls[-2][1]))
        self.assertEqual(
            loads(body['new']),
            {'mac': 'AA-BB-CC-DD-EE-FF', 'ip': '10.0.0.50', 'comment': '', 'hostname': '', 'enable': 'off'})

    def test_add_ipv4_reservation_without_verify(self) -> None:
        client, calls = self._reservation_router([])
        client.add_ipv4_reservation('02:00:00:00:00:16', '10.0.0.116', 'auto', verify=False)
        self.assertEqual(len(calls), 1)
        self.assertEqual(dict(parse_qsl(calls[0][1]))['operation'], 'insert')

    def test_add_ipv4_reservation_table_full(self) -> None:
        rows = [{'mac': '02-00-00-00-00-{:02X}'.format(i), 'ip': '10.0.0.{}'.format(i), 'comment': '',
                 'enable': 'on'} for i in range(2)]
        client, calls = self._reservation_router(rows, max_rules=2)
        with self.assertRaises(ClientException) as ctx:
            client.add_ipv4_reservation('02:00:00:00:00:16', '10.0.0.116')
        self.assertIn('full', str(ctx.exception))
        self.assertEqual(len(calls), 1)  # nothing was sent

    def test_add_ipv4_reservation_not_persisted(self) -> None:
        client, _ = self._reservation_router([], drop_writes=True)
        with self.assertRaises(ClientException) as ctx:
            client.add_ipv4_reservation('02:00:00:00:00:16', '10.0.0.116')
        self.assertIn('did not store', str(ctx.exception))

    def test_add_ipv4_reservation_duplicates(self) -> None:
        client, calls = self._reservation_router([
            {'mac': '02-00-00-00-00-16', 'ip': '10.0.0.116', 'comment': 'auto', 'enable': 'on'},
        ])
        with self.assertRaises(ClientException):
            client.add_ipv4_reservation('02-00-00-00-00-16', '10.0.0.117')
        with self.assertRaises(ClientException):
            client.add_ipv4_reservation('02-00-00-00-00-17', '10.0.0.116')
        # Normalised IP match (whitespace) must still count as a duplicate.
        with self.assertRaises(ClientException):
            client.add_ipv4_reservation('02-00-00-00-00-17', ' 10.0.0.116 ')
        with self.assertRaises(ClientException):
            client.add_ipv4_reservation('02-00-00-00-00-17', 'not-an-ip')
        self.assertTrue(all('operation=load' in d or 'operation=load' in p for p, d in calls))

    def test_update_ipv4_reservation(self) -> None:
        client, calls = self._reservation_router([
            {'mac': '02-00-00-00-00-16', 'ip': '10.0.0.116', 'comment': 'auto', 'hostname': 'auto', 'enable': 'on'},
            {'mac': '2E-6B-B3-EC-42-40', 'ip': '10.0.0.212', 'comment': 'phone', 'hostname': 'phone',
             'enable': 'on'},
        ])
        result = client.update_ipv4_reservation('2e:6b:b3:ec:42:40', macaddr='aa:60:27:17:8d:45')

        self.assertEqual(len(calls), 3)
        path, data = calls[1]
        self.assertEqual(path, 'admin/dhcps?form=reservation')
        body = dict(parse_qsl(data))
        self.assertEqual(body['operation'], 'update')
        self.assertEqual(body['key'], '2E-6B-B3-EC-42-40')
        self.assertEqual(loads(body['old']), {'mac': '2E-6B-B3-EC-42-40', 'ip': '10.0.0.212', 'comment': 'phone',
                                              'hostname': 'phone', 'enable': 'on'})
        self.assertEqual(loads(body['new']), {'mac': 'AA-60-27-17-8D-45', 'ip': '10.0.0.212', 'comment': 'phone',
                                              'hostname': 'phone', 'enable': 'on'})
        self.assertEqual(result.macaddr, 'AA-60-27-17-8D-45')
        self.assertEqual(result.ipaddr, '10.0.0.212')
        self.assertEqual(result.hostname, 'phone')

    def test_update_ipv4_reservation_ip_comment_enable(self) -> None:
        client, calls = self._reservation_router([
            {'mac': '02-00-00-00-00-16', 'ip': '10.0.0.116', 'comment': 'auto', 'hostname': 'auto', 'enable': 'on'},
        ])
        result = client.update_ipv4_reservation('02-00-00-00-00-16', ipaddr='10.0.0.120', comment='renamed',
                                                enable=False)
        new = loads(dict(parse_qsl(calls[1][1]))['new'])
        self.assertEqual(new, {'mac': '02-00-00-00-00-16', 'ip': '10.0.0.120', 'comment': 'renamed',
                               'hostname': 'renamed', 'enable': 'off'})
        self.assertEqual(result.ipaddr, '10.0.0.120')
        self.assertEqual(result.hostname, 'renamed')
        self.assertFalse(result.enabled)

    def test_update_ipv4_reservation_errors(self) -> None:
        rows = [
            {'mac': '02-00-00-00-00-16', 'ip': '10.0.0.116', 'comment': 'a', 'enable': 'on'},
            {'mac': '02-00-00-00-00-17', 'ip': '10.0.0.117', 'comment': 'b', 'enable': 'on'},
        ]
        client, _ = self._reservation_router(rows)
        with self.assertRaises(ClientException):
            client.update_ipv4_reservation('00:11:22:33:44:55', ipaddr='10.0.0.1')
        with self.assertRaises(ClientException):
            client.update_ipv4_reservation('02-00-00-00-00-16', macaddr='02-00-00-00-00-17')
        with self.assertRaises(ClientException):
            client.update_ipv4_reservation('02-00-00-00-00-16', ipaddr='10.0.0.117')

        client, _ = self._reservation_router(rows, drop_writes=True)
        with self.assertRaises(ClientException) as ctx:
            client.update_ipv4_reservation('02-00-00-00-00-16', ipaddr='10.0.0.120')
        self.assertIn('did not store', str(ctx.exception))

        # Comment-only update must fail verify when the router keeps the old name.
        client, _ = self._reservation_router([
            {'mac': '02-00-00-00-00-16', 'ip': '10.0.0.116', 'comment': 'auto', 'hostname': 'auto',
             'enable': 'on'},
        ], drop_writes=True)
        with self.assertRaises(ClientException) as ctx:
            client.update_ipv4_reservation('02-00-00-00-00-16', comment='renamed')
        self.assertIn('did not store', str(ctx.exception))

    def test_delete_ipv4_reservation(self) -> None:
        client, calls = self._reservation_router([
            {'mac': '02-00-00-00-00-16', 'ip': '10.0.0.116', 'comment': 'auto', 'enable': 'on'},
            # Router may store a non-dash form; remove key must echo that string.
            {'mac': 'aa:bb:cc:dd:ee:ff', 'ip': '10.0.0.50', 'comment': '', 'enable': 'off'},
        ])
        client.delete_ipv4_reservation('AA-BB-CC-DD-EE-FF')

        self.assertEqual(len(calls), 3)
        load_path, load_data = calls[0]
        self.assertIn('form=reservation', load_path)

        del_path, del_data = calls[1]
        self.assertEqual(del_path, 'admin/dhcps?form=reservation')
        body = dict(parse_qsl(del_data))
        self.assertEqual(body['operation'], 'remove')
        self.assertEqual(body['key'], 'aa:bb:cc:dd:ee:ff')
        self.assertEqual(body['index'], '1')

    def test_delete_ipv4_reservation_list_envelope(self) -> None:
        """Some firmwares wrap the reservation load as {"list": [...]} (BE805)."""
        client, calls = self._reservation_router([
            {'mac': '02-00-00-00-00-16', 'ip': '10.0.0.116', 'comment': 'auto', 'enable': 'on'},
            {'mac': 'AA-BB-CC-DD-EE-FF', 'ip': '10.0.0.50', 'comment': '', 'enable': 'off'},
        ], envelope='list')
        client.delete_ipv4_reservation('aa:bb:cc:dd:ee:ff')

        self.assertEqual(len(calls), 3)
        body = dict(parse_qsl(calls[1][1]))
        self.assertEqual(body['operation'], 'remove')
        self.assertEqual(body['key'], 'AA-BB-CC-DD-EE-FF')
        self.assertEqual(body['index'], '1')

    def test_delete_ipv4_reservation_not_persisted(self) -> None:
        client, _ = self._reservation_router([
            {'mac': 'AA-BB-CC-DD-EE-FF', 'ip': '10.0.0.50', 'comment': '', 'enable': 'off'},
        ], drop_writes=True)
        with self.assertRaises(ClientException):
            client.delete_ipv4_reservation('aa:bb:cc:dd:ee:ff')
        client, calls = self._reservation_router([
            {'mac': 'AA-BB-CC-DD-EE-FF', 'ip': '10.0.0.50', 'comment': '', 'enable': 'off'},
        ], drop_writes=True)
        client.delete_ipv4_reservation('aa:bb:cc:dd:ee:ff', verify=False)
        self.assertEqual(len(calls), 2)

    def test_delete_ipv4_reservation_not_found(self) -> None:
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | list | None:
                return [{'mac': '02-00-00-00-00-16', 'ip': '10.0.0.116', 'comment': 'auto', 'enable': 'on'}]

        client = TPLinkRouterTest('', '')
        with self.assertRaises(ClientException):
            client.delete_ipv4_reservation('00:11:22:33:44:55')

    # Access Control responses captured from an Archer C6 v6.0 (fw 1.1.0 Build 20251110, TplinkRouterSG)
    # while blocking and unblocking a test MAC. Real device MACs are replaced with test MACs.
    AC_ENABLE_READ = {'host_mac': '02-00-00-00-00-A0', 'enable': 'off'}
    AC_MODE_READ = {'access_mode': 'black'}
    AC_BLACK_LIST_EMPTY = {}  # with others {"max_rules": 64}
    AC_BLACK_LIST_ROW = {'.type': 'black_list', 'host': 'NON_HOST', 'mac': '02-00-00-00-00-01',
                         '.name': 'cfg025c3d', 'deviceType': 'other', '.anonymous': True, 'name': 'pr-test'}
    AC_REMOVE_RESPONSE = [{'success': True, 'index': '0', 'key': '02-00-00-00-00-01'}]

    @classmethod
    def _ac_row(cls, mac: str, name: str = '') -> dict:
        return dict(cls.AC_BLACK_LIST_ROW, mac=mac, name=name)

    def _access_control_router(self, rows: list, enable: str = 'off', mode: str = 'black',
                               max_rules: int | None = 64, drop_writes: bool = False):
        """Return (client, calls) backed by an in-memory Access Control state.

        Mimics admin/access_control: an empty black_list load answers ``{}``
        (as the C6 v6 does) with ``others.max_rules``; insert puts the row at
        ``index`` and remove deletes by ``index`` like the web UI expects.
        """
        calls = []
        table = [dict(r) for r in rows]
        state = {'enable': enable, 'mode': mode}
        router_class = self.router_class
        enable_read = self.AC_ENABLE_READ
        empty = self.AC_BLACK_LIST_EMPTY
        ac_row = self._ac_row
        remove_response = self.AC_REMOVE_RESPONSE

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | list | None:
                calls.append((path, data))
                body = dict(parse_qsl(data))
                op = body.get('operation')
                if path == 'admin/access_control?form=enable':
                    if op == 'read':
                        return dict(enable_read, enable=state['enable'])
                    if not drop_writes:
                        state['enable'] = body['enable']
                    return {}
                if path == 'admin/access_control?form=mode':
                    if op == 'read':
                        return {'access_mode': state['mode']}
                    if not drop_writes:
                        state['mode'] = body['access_mode']
                    return {}
                if path != 'admin/access_control?form=black_list':
                    raise AssertionError('unexpected path {}'.format(path))
                if op == 'load':
                    self._last_response_others = {'max_rules': max_rules} if max_rules is not None else None
                    return [dict(r) for r in table] if table else dict(empty)
                if op == 'insert':
                    # The router answers with the row it was sent and stores it with UCI fields added.
                    new = loads(body['new'])
                    if not drop_writes:
                        table.insert(int(body['index']), ac_row(new['mac'], new['name']))
                    return new
                if op == 'remove':
                    if not drop_writes:
                        del table[int(body['index'])]
                    return [dict(remove_response[0], index=body['index'], key=body['key'])]
                raise AssertionError('unexpected operation {}'.format(op))

        return TPLinkRouterTest('', ''), calls, state

    def test_get_access_control(self) -> None:
        client, calls, _ = self._access_control_router([])
        self.assertEqual(client.get_access_control(), AccessControlStatus(enable=False, mode='blacklist'))
        self.assertEqual(calls, [('admin/access_control?form=enable', 'operation=read'),
                                 ('admin/access_control?form=mode', 'operation=read')])

        client, _, _ = self._access_control_router([], enable='on', mode='white')
        self.assertEqual(client.get_access_control(), AccessControlStatus(enable=True, mode='whitelist'))

    def test_set_access_control(self) -> None:
        client, calls, state = self._access_control_router([])
        client.set_access_control(enable=True, mode='blacklist')
        # Enable first so the switch lands in the requested list.
        self.assertEqual(calls, [('admin/access_control?form=enable', 'operation=write&enable=on'),
                                 ('admin/access_control?form=mode', 'operation=write&access_mode=black')])
        self.assertEqual(state, {'enable': 'on', 'mode': 'black'})

        calls.clear()
        client.set_access_control(enable=False, mode='Whitelist')
        # Disable last so a restore can put whitelist back before turning off.
        self.assertEqual(calls, [('admin/access_control?form=mode', 'operation=write&access_mode=white'),
                                 ('admin/access_control?form=enable', 'operation=write&enable=off')])

        calls.clear()
        client.set_access_control(enable=True)
        self.assertEqual(calls, [('admin/access_control?form=enable', 'operation=write&enable=on')])

    def test_set_access_control_invalid(self) -> None:
        client, calls, _ = self._access_control_router([])
        with self.assertRaises(ClientException):
            client.set_access_control()
        with self.assertRaises(ClientException):
            client.set_access_control(enable=True, mode='black')
        self.assertEqual(calls, [])

    def test_get_blocked_devices_empty(self) -> None:
        client, calls, _ = self._access_control_router([])
        self.assertEqual(client.get_blocked_devices(), [])
        self.assertEqual(calls, [('admin/access_control?form=black_list', 'operation=load')])

    def test_get_blocked_devices(self) -> None:
        client, _, _ = self._access_control_router([
            self.AC_BLACK_LIST_ROW,
            self._ac_row('aa:bb:cc:dd:ee:ff'),
        ])
        devices = client.get_blocked_devices()
        self.assertEqual(len(devices), 2)
        self.assertIsInstance(devices[0], BlockedDevice)
        self.assertEqual(devices[0].macaddr, '02-00-00-00-00-01')
        self.assertEqual(devices[0].hostname, 'pr-test')
        self.assertEqual(devices[1].macaddr, 'AA-BB-CC-DD-EE-FF')
        self.assertEqual(devices[1].hostname, '')

    def test_get_blocked_devices_skips_unreadable_mac(self) -> None:
        client, _, _ = self._access_control_router([
            self._ac_row('', 'no mac'),
            self._ac_row('not-a-mac', 'garbage'),
            self.AC_BLACK_LIST_ROW,
        ])
        self.assertEqual([d.macaddr for d in client.get_blocked_devices()], ['02-00-00-00-00-01'])

    def test_block_device(self) -> None:
        client, calls, state = self._access_control_router([])
        client.block_device('02:00:00:00:00:01', 'pr-test')

        # block_device must not flip Access Control enable/mode.
        self.assertEqual([path for path, _ in calls], ['admin/access_control?form=black_list'] * 3)
        body = dict(parse_qsl(calls[1][1]))
        self.assertEqual(body['operation'], 'insert')
        self.assertEqual(body['index'], '0')
        self.assertEqual(loads(body['new']), {'name': 'pr-test', 'mac': '02-00-00-00-00-01'})
        self.assertEqual(state, {'enable': 'off', 'mode': 'black'})
        self.assertEqual([d.macaddr for d in client.get_blocked_devices()], ['02-00-00-00-00-01'])

        # Without a name the MAC is used, like the C80 client.
        client.block_device('aa-bb-cc-dd-ee-ff')
        self.assertEqual(loads(dict(parse_qsl(calls[-2][1]))['new']),
                         {'name': 'AA-BB-CC-DD-EE-FF', 'mac': 'AA-BB-CC-DD-EE-FF'})

        # The web UI limits the name to 64 characters.
        client.block_device('02:00:00:00:00:03', 'x' * 70)
        self.assertEqual(loads(dict(parse_qsl(calls[-2][1]))['new'])['name'], 'x' * 64)

    def test_block_device_whitelist_mode_untouched(self) -> None:
        client, calls, state = self._access_control_router([], enable='on', mode='white')
        client.block_device('02:00:00:00:00:01')
        self.assertEqual(state, {'enable': 'on', 'mode': 'white'})
        self.assertNotIn('admin/access_control?form=enable', [path for path, _ in calls])
        self.assertNotIn('admin/access_control?form=mode', [path for path, _ in calls])

    def test_block_device_already_listed(self) -> None:
        client, calls, _ = self._access_control_router([self.AC_BLACK_LIST_ROW])
        client.block_device('02:00:00:00:00:01', 'other name')
        self.assertEqual(len(calls), 1)  # only the load

    def test_block_device_table_full(self) -> None:
        rows = [self._ac_row('02-00-00-00-01-{:02X}'.format(i)) for i in range(2)]
        client, calls, _ = self._access_control_router(rows, max_rules=2)
        with self.assertRaises(ClientException) as ctx:
            client.block_device('02:00:00:00:00:01')
        self.assertIn('full', str(ctx.exception))
        self.assertEqual(len(calls), 1)

    def test_block_device_not_persisted(self) -> None:
        client, _, _ = self._access_control_router([], drop_writes=True)
        with self.assertRaises(ClientException) as ctx:
            client.block_device('02:00:00:00:00:01')
        self.assertIn('did not store', str(ctx.exception))

    def test_block_device_invalid_mac(self) -> None:
        client, calls, _ = self._access_control_router([])
        with self.assertRaises(ClientException):
            client.block_device('not-a-mac')
        self.assertEqual(calls, [])

    def test_unblock_device(self) -> None:
        client, calls, state = self._access_control_router([
            self._ac_row('02-00-00-00-00-02', 'tv'),
            self.AC_BLACK_LIST_ROW,
        ])
        client.unblock_device('02:00:00:00:00:01')

        # unblock_device must not flip Access Control enable/mode.
        self.assertEqual([path for path, _ in calls], ['admin/access_control?form=black_list'] * 3)
        body = dict(parse_qsl(calls[1][1]))
        self.assertEqual(body['operation'], 'remove')
        self.assertEqual(body['index'], '1')
        self.assertEqual(body['key'], '02-00-00-00-00-01')
        self.assertEqual(state, {'enable': 'off', 'mode': 'black'})
        self.assertEqual([d.macaddr for d in client.get_blocked_devices()], ['02-00-00-00-00-02'])

    def test_unblock_device_not_listed(self) -> None:
        client, calls, _ = self._access_control_router([self._ac_row('02-00-00-00-00-02', 'tv')])
        client.unblock_device('02:00:00:00:00:01')
        self.assertEqual(len(calls), 1)  # only the load

    def test_unblock_device_not_persisted(self) -> None:
        client, _, _ = self._access_control_router([self.AC_BLACK_LIST_ROW], drop_writes=True)
        with self.assertRaises(ClientException) as ctx:
            client.unblock_device('02-00-00-00-00-01')
        self.assertIn('kept it', str(ctx.exception))

    # Device Isolation (iot_security) from Archer AX55 v2.0; see HA #463.
    DI_ENABLE_PATH = 'admin/iot_security?form=enable'
    DI_LIST_PATH = 'admin/iot_security?form=isolated_list'
    DI_LIST_ROW = {
        'mac': '02-00-00-00-00-01',
        'online': True,
        'name': 'camera',
        'device_type': 'camera',
    }

    def _device_isolation_router(self, enable=True, rows: list | None = None,
                                 drop_writes: bool = False, list_error: str | None = None):
        """Return (client, calls, state) for admin/iot_security forms."""
        calls = []
        table = [dict(r) for r in (rows if rows is not None else [self.DI_LIST_ROW])]
        state = {'enable': enable}
        router_class = self.router_class
        enable_path = self.DI_ENABLE_PATH
        list_path = self.DI_LIST_PATH
        list_errorcode = list_error

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | list | None:
                calls.append((path, data))
                body = dict(parse_qsl(data))
                op = body.get('operation')
                if path == enable_path:
                    if op == 'read':
                        # Bare JSON without a success envelope, as on AX55.
                        return {'enable': state['enable']}
                    if op == 'write':
                        if not drop_writes:
                            # Firmware stores JSON bools / the literal strings true|false.
                            state['enable'] = body.get('enable') in (True, 'true', 'True')
                        return {}
                    raise AssertionError('unexpected enable operation {}'.format(op))
                if path != list_path:
                    raise AssertionError('unexpected path {}'.format(path))
                if list_errorcode is not None:
                    return {'errorcode': list_errorcode}
                if op == 'load':
                    return [dict(r) for r in table]
                if op == 'read':
                    # Same mistake the web UI does not make: read is not valid here.
                    return {'errorcode': 'no such callback'}
                raise AssertionError('unexpected list operation {}'.format(op))

        return TPLinkRouterTest('', ''), calls, state

    def test_get_device_isolation(self) -> None:
        client, calls, _ = self._device_isolation_router(enable=True)
        status = client.get_device_isolation()
        self.assertIsInstance(status, DeviceIsolationStatus)
        self.assertTrue(status.enable)
        self.assertEqual(len(status.devices), 1)
        self.assertIsInstance(status.devices[0], IsolatedDevice)
        self.assertEqual(status.devices[0].macaddr, '02-00-00-00-00-01')
        self.assertEqual(status.devices[0].hostname, 'camera')
        self.assertTrue(status.devices[0].online)
        self.assertEqual(status.devices[0].device_type, 'camera')
        self.assertEqual(calls, [
            (self.DI_ENABLE_PATH, 'operation=read'),
            (self.DI_LIST_PATH, 'operation=load'),
        ])
        # URL must not embed operation (breaks writes on TplinkRouterJson).
        self.assertNotIn('operation=', self.DI_ENABLE_PATH)
        self.assertNotIn('operation=', self.DI_LIST_PATH)

        client, _, _ = self._device_isolation_router(enable=False, rows=[])
        status = client.get_device_isolation()
        self.assertFalse(status.enable)
        self.assertEqual(status.devices, [])

    def test_get_device_isolation_skips_empty_mac(self) -> None:
        client, _, _ = self._device_isolation_router(rows=[
            {'mac': '', 'name': 'no mac', 'online': False},
            dict(self.DI_LIST_ROW),
        ])
        self.assertEqual([d.macaddr for d in client.get_device_isolation().devices],
                         ['02-00-00-00-00-01'])

    def test_get_device_isolation_list_error(self) -> None:
        client, _, _ = self._device_isolation_router(list_error='no such callback')
        with self.assertRaises(ClientError) as ctx:
            client.get_device_isolation()
        self.assertIn('no such callback', str(ctx.exception))

    def test_set_device_isolation(self) -> None:
        client, calls, state = self._device_isolation_router(enable=False)
        client.set_device_isolation(True)
        self.assertEqual(calls, [
            (self.DI_ENABLE_PATH, 'operation=write&enable=true'),
            (self.DI_ENABLE_PATH, 'operation=read'),
        ])
        self.assertTrue(state['enable'])

        calls.clear()
        client.set_device_isolation(False)
        self.assertEqual(calls, [
            (self.DI_ENABLE_PATH, 'operation=write&enable=false'),
            (self.DI_ENABLE_PATH, 'operation=read'),
        ])
        self.assertFalse(state['enable'])

    def test_set_device_isolation_not_persisted(self) -> None:
        client, _, _ = self._device_isolation_router(enable=False, drop_writes=True)
        with self.assertRaises(ClientException) as ctx:
            client.set_device_isolation(True)
        self.assertIn('did not store', str(ctx.exception))

    QOS_PATH = 'admin/smart_network?form=qos'

    def _qos_router(self, reply):
        router_class = self.router_class
        path = self.QOS_PATH

        class TPLinkRouterTest(router_class):
            def request(self, p, data, ignore_response=False, ignore_errors=False):
                if p.split('&')[0] != path:
                    raise AssertionError('unexpected path {}'.format(p))
                if isinstance(reply, Exception):
                    raise reply
                return reply

        return TPLinkRouterTest('', '')

    def test_get_qos(self) -> None:
        # Reply captured from Archer AX23 v2.0 (firmware 1.1.2 Build 20250814).
        settings = self._qos_router({
            'enable': 'off', 'up_band': '1000', 'down_band': '1000',
            'up_unit': 'mbps', 'down_unit': 'mbps'}).get_qos()
        self.assertIsInstance(settings, QoSSettings)
        self.assertFalse(settings.enabled)
        self.assertEqual(settings.download_bandwidth, 1000.0)
        self.assertEqual(settings.upload_bandwidth, 1000.0)
        self.assertIsNone(settings.mode)
        self.assertIsNone(settings.bandwidth_mode)

    def test_get_qos_unit_conversion(self) -> None:
        settings = self._qos_router({
            'enable': 'on', 'up_band': '512', 'down_band': '2',
            'up_unit': 'kbps', 'down_unit': 'gbps'}).get_qos()
        self.assertTrue(settings.enabled)
        self.assertEqual(settings.upload_bandwidth, 0.512)
        self.assertEqual(settings.download_bandwidth, 2000.0)

    def test_get_qos_unknown_unit_or_value_is_none(self) -> None:
        settings = self._qos_router({
            'enable': 'off', 'up_band': 'n/a', 'down_band': '100', 'down_unit': 'bogus'}).get_qos()
        self.assertIsNone(settings.upload_bandwidth)
        self.assertIsNone(settings.download_bandwidth)

    def test_get_qos_session_expired_propagates(self) -> None:
        with self.assertRaises(SessionExpired):
            self._qos_router(SessionExpired('session expired')).get_qos()

    def test_get_qos_missing_form_raises(self) -> None:
        with self.assertRaises(ClientError):
            self._qos_router({'success': False, 'errorcode': 'no such callback'}).get_qos()

    def test_get_qos_non_dict_raises(self) -> None:
        with self.assertRaises(ClientError):
            self._qos_router(['enable', 'off']).get_qos()

    def test_get_qos_missing_optional_fields_stay_none(self) -> None:
        settings = self._qos_router({
            'up_band': '1000', 'down_band': '1000'}).get_qos()
        self.assertIsNone(settings.enabled)
        self.assertIsNone(settings.upload_bandwidth)
        self.assertIsNone(settings.download_bandwidth)
        self.assertIsNone(settings.mode)
        self.assertIsNone(settings.bandwidth_mode)

    # Replies captured from Archer AX23 v2.0 (firmware 1.1.2 Build 20250814).
    SEC_REPLIES = {
        'admin/administration?form=remote': {
            'enable': 'off', 'managers': 'all', 'http_port': '80', 'https_port': '443'},
        'admin/administration?form=https': {'https_enable': 'off'},
        'admin/nat?form=dmz': {'enable': 'off', 'ipaddr': ''},
        'admin/security_settings?form=new_enable': {
            'enable': 'on', 'lan_ping': 'on', 'wan_ping': 'off'},
        'admin/upnp?form=enable': {'enable': 'off'},
        'admin/upnp?form=service': {},
        'admin/access_control?form=enable': {'enable': 'off'},
        'admin/access_control?form=mode': {'access_mode': 'black'},
        'admin/nat?form=vs': [
            {'name': 'a', 'protocol': 'TCP', 'enable': 'off'},
            {'name': 'b', 'protocol': 'TCP', 'enable': 'off'}],
        'admin/access_control?form=black_list': [{'mac': '02-00-00-00-00-09'}],
    }

    def _security_router(self, overrides=None, errors=None):
        replies = {**self.SEC_REPLIES, **(overrides or {})}
        err = errors or {}
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path, data, ignore_response=False, ignore_errors=False):
                base = path.split('&')[0]
                if base in err:
                    raise err[base]
                return replies[base]

        return TPLinkRouterTest('', '')

    def test_get_security_settings(self) -> None:
        settings = self._security_router().get_security_settings()
        self.assertIsInstance(settings, SecuritySettings)
        self.assertFalse(settings.remote_management)
        self.assertTrue(settings.remote_management_any_address)
        self.assertEqual(settings.remote_management_http_port, 80)
        self.assertEqual(settings.remote_management_https_port, 443)
        self.assertFalse(settings.local_https)
        self.assertFalse(settings.dmz)
        self.assertIsNone(settings.dmz_host)
        self.assertFalse(settings.upnp)
        self.assertEqual(settings.upnp_mappings, 0)
        self.assertEqual(settings.upnp_mappings_by_protocol, {})
        self.assertEqual(settings.port_forwards, 2)
        self.assertEqual(settings.port_forwards_enabled, 0)
        self.assertTrue(settings.spi_firewall)
        self.assertFalse(settings.ping_from_wan)
        self.assertTrue(settings.ping_from_lan)
        self.assertFalse(settings.access_control)
        self.assertEqual(settings.access_control_mode, 'blacklist')
        self.assertEqual(settings.access_control_blocked, 1)

    def test_get_security_settings_dmz_host(self) -> None:
        settings = self._security_router(overrides={
            'admin/nat?form=dmz': {'enable': 'on', 'ipaddr': '192.168.0.50'}}).get_security_settings()
        self.assertTrue(settings.dmz)
        self.assertEqual(settings.dmz_host, '192.168.0.50')

    def test_get_security_settings_upnp_mappings(self) -> None:
        settings = self._security_router(overrides={
            'admin/upnp?form=enable': {'enable': 'on'},
            'admin/upnp?form=service': [
                {'protocol': 'TCP'}, {'protocol': 'tcp'}, {'protocol': 'UDP'}, {}]}).get_security_settings()
        self.assertTrue(settings.upnp)
        self.assertEqual(settings.upnp_mappings, 4)
        self.assertEqual(settings.upnp_mappings_by_protocol, {'TCP': 2, 'UDP': 1})

    def test_get_security_settings_whitelist_skips_blacklist_count(self) -> None:
        settings = self._security_router(overrides={
            'admin/access_control?form=mode': {'access_mode': 'white'}}).get_security_settings()
        self.assertEqual(settings.access_control_mode, 'whitelist')
        self.assertIsNone(settings.access_control_blocked)

    def test_get_security_settings_missing_form_is_none(self) -> None:
        # A firmware without the DMZ and UPnP forms: only those fields stay None.
        settings = self._security_router(errors={
            'admin/nat?form=dmz': ClientError('no such callback'),
            'admin/upnp?form=enable': ClientError('no such callback'),
            'admin/upnp?form=service': ClientError('no such callback'),
        }).get_security_settings()
        self.assertIsNone(settings.dmz)
        self.assertIsNone(settings.upnp)
        self.assertIsNone(settings.upnp_mappings)
        self.assertTrue(settings.spi_firewall)

    def test_get_security_settings_session_expired_propagates(self) -> None:
        router = self._security_router(errors={
            'admin/administration?form=remote': SessionExpired('session expired')})
        with self.assertRaises(SessionExpired):
            router.get_security_settings()

    def test_get_security_settings_port_forward_envelopes(self) -> None:
        # Same vs-load shapes as get_ipv4_port_forwards(): a data envelope must
        # not be counted as zero rules.
        row = {'name': 'web', 'protocol': 'UDP', 'enable': 'on'}
        for payload in (
                [row],
                {'list': [row]},
                {'data': [row], 'others': {'max_rules': 64}},
        ):
            with self.subTest(payload=payload):
                settings = self._security_router(overrides={
                    'admin/nat?form=vs': payload}).get_security_settings()
                self.assertEqual(settings.port_forwards, 1)
                self.assertEqual(settings.port_forwards_enabled, 1)

    def test_get_security_settings_unreadable_tables_stay_none(self) -> None:
        settings = self._security_router(overrides={
            'admin/nat?form=vs': {'foo': 1},
            'admin/upnp?form=service': {'foo': 1},
            'admin/access_control?form=black_list': {'foo': 1},
        }).get_security_settings()
        self.assertIsNone(settings.port_forwards)
        self.assertIsNone(settings.port_forwards_enabled)
        self.assertIsNone(settings.upnp_mappings)
        self.assertIsNone(settings.access_control_blocked)

    def test_get_security_settings_access_mode_case_insensitive(self) -> None:
        settings = self._security_router(overrides={
            'admin/access_control?form=mode': {'access_mode': 'Black'}}).get_security_settings()
        self.assertEqual(settings.access_control_mode, 'blacklist')
        self.assertEqual(settings.access_control_blocked, 1)

    def test_get_security_settings_other_client_error_propagates(self) -> None:
        router = self._security_router(errors={
            'admin/administration?form=remote': ClientError('unknown response')})
        with self.assertRaises(ClientError) as ctx:
            router.get_security_settings()
        self.assertIn('unknown response', str(ctx.exception))

    def test_get_security_settings_reads_through_request_form(self) -> None:
        calls = []
        replies = self.SEC_REPLIES
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path, data, ignore_response=False, ignore_errors=False):
                calls.append((path.split('&')[0], data, ignore_errors))
                return replies[path.split('&')[0]]

        TPLinkRouterTest('', '').get_security_settings()
        self.assertTrue(calls)
        self.assertTrue(all(ignore for _, _, ignore in calls))
        self.assertIn(('admin/administration?form=remote', 'operation=read', True), calls)
        self.assertIn(('admin/nat?form=vs', 'operation=load', True), calls)
        self.assertIn(('admin/access_control?form=black_list', 'operation=load', True), calls)

    def test_get_security_settings_form_error_envelope_is_none(self) -> None:
        replies = dict(self.SEC_REPLIES)
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path, data, ignore_response=False, ignore_errors=False):
                base = path.split('&')[0]
                if base == 'admin/nat?form=dmz':
                    return {'success': False, 'errorcode': 'no such callback'}
                return replies[base]

        settings = TPLinkRouterTest('', '').get_security_settings()
        self.assertIsNone(settings.dmz)
        self.assertTrue(settings.spi_firewall)

    LED_PATH = 'admin/ledgeneral?form=setting'
    LED_NIGHT_PATH = 'admin/ledpm?form=setting'

    def _led_router(self, enable='on', drop_writes: bool = False, error: dict | None = None):
        """Return (client, calls, state) for the LED forms, as on Archer AX23 v2.0 fw 1.1.2."""
        calls = []
        state = {'enable': enable}
        led_path = self.LED_PATH
        night_path = self.LED_NIGHT_PATH
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | list | None:
                calls.append((path, data))
                if error is not None:
                    return dict(error)
                body = dict(parse_qsl(data))
                if path == night_path and body == {'operation': 'read'}:
                    return {'enable': state['enable'], 'time_start': '22:00', 'time_end': '06:00',
                            'ledpm_support': 'yes'}
                if path != led_path:
                    raise AssertionError('unexpected path {}'.format(path))
                if body['operation'] == 'write' and not drop_writes:
                    state['enable'] = body['enable']
                return {'enable': state['enable'], 'time_set': 'yes', 'ledst_support': 'yes'}

        return TPLinkRouterTest('', ''), calls, state

    def test_led_status(self) -> None:
        for raw, expected in (('on', True), ('off', False), ('', None), ('unknown', None)):
            with self.subTest(raw=raw):
                client, calls, _ = self._led_router(enable=raw)
                self.assertIs(client.led_status(), expected)
                self.assertIs(client.led_night_mode_status(), expected)
                self.assertEqual(calls, [(self.LED_PATH, 'operation=read'),
                                         (self.LED_NIGHT_PATH, 'operation=read')])

    def test_led_status_unsupported_form(self) -> None:
        client, _, _ = self._led_router(error={'success': False, 'errorcode': 'no such callback'})
        for call in (client.led_status, client.led_night_mode_status, lambda: client.set_led(True)):
            with self.assertRaises(ClientError):
                call()

    def test_set_led(self) -> None:
        client, calls, state = self._led_router(enable='on')
        client.set_led(False)
        self.assertEqual(state['enable'], 'off')
        client.set_led(True)
        self.assertEqual(state['enable'], 'on')
        self.assertEqual(calls, [
            (self.LED_PATH, 'operation=write&enable=off'),
            (self.LED_PATH, 'operation=read'),
            (self.LED_PATH, 'operation=write&enable=on'),
            (self.LED_PATH, 'operation=read'),
        ])

    def test_set_led_not_persisted(self) -> None:
        client, _, _ = self._led_router(enable='on', drop_writes=True)
        with self.assertRaises(ClientException) as ctx:
            client.set_led(False)
        self.assertIn('did not store', str(ctx.exception))

    def test_set_led_unreadable_readback(self) -> None:
        client, _, _ = self._led_router(enable='on')
        request = client.request

        def unreadable(path, data, ignore_response=False, ignore_errors=False):
            answer = request(path, data, ignore_response, ignore_errors)
            if dict(parse_qsl(data)).get('operation') == 'read':
                return {'enable': 'maybe'}
            return answer

        client.request = unreadable
        with self.assertRaises(ClientError):
            client.set_led(False)

    def test_set_led_write_error_answer(self) -> None:
        client, calls, _ = self._led_router(enable='on')

        def request(path, data, ignore_response=False, ignore_errors=False):
            calls.append((path, data))
            return {'success': False, 'errorcode': 'no such callback'}

        client.request = request
        with self.assertRaises(ClientError) as ctx:
            client.set_led(False)
        self.assertIn('no such callback', str(ctx.exception))
        self.assertEqual(calls, [(self.LED_PATH, 'operation=write&enable=off')])

    def test_set_led_write_client_error_uses_readback(self) -> None:
        # Encrypted SG raises ClientError for a plaintext {"success": true} write.
        client, calls, state = self._led_router(enable='on')
        request = client.request

        def write_raises(path, data, ignore_response=False, ignore_errors=False):
            answer = request(path, data, ignore_response, ignore_errors)
            if dict(parse_qsl(data)).get('operation') == 'write':
                raise ClientError('no encrypted data block')
            return answer

        client.request = write_raises
        client.set_led(False)
        self.assertEqual(state['enable'], 'off')
        self.assertEqual(calls, [
            (self.LED_PATH, 'operation=write&enable=off'),
            (self.LED_PATH, 'operation=read'),
        ])

    def test_set_led_session_expired_on_write(self) -> None:
        client, calls, _ = self._led_router(enable='on')

        def request(path, data, ignore_response=False, ignore_errors=False):
            calls.append((path, data))
            raise SessionExpired('write expired')

        client.request = request
        with self.assertRaises(SessionExpired):
            client.set_led(False)
        self.assertEqual(calls, [(self.LED_PATH, 'operation=write&enable=off')])

    PC_LIST_PATH = 'admin/smart_network?form=patrol_owner_list'
    PC_BLOCK_PATH = 'admin/smart_network?form=patrol_owner_block'
    # Archer C6 v2.0 fw 1.3.7: owner_id and minutes as strings, flags as JSON bools.
    PC_PROFILE_ROW = {
        'workday_bed_time_begin': '0',
        'weekend_daily_time': '120',
        'client_list': [
            {'mac': '02-00-00-00-00-01', 'name': 'Hue', 'device_id': '020000000001',
             'owner_id': '0', 'client_type': 'other'},
            {'mac': '02-00-00-00-00-02', 'name': 'Phone', 'device_id': '020000000002',
             'owner_id': '0', 'client_type': 'phone'},
        ],
        'enable_workday_bed_time': False,
        'workday_daily_time': '90',
        'workday_bed_time_end': '720',
        'website_list': {},
        'weekend_bed_time_begin': '0',
        'internet_blocked': True,
        'weekend_bed_time_end': '720',
        'name': 'Kids',
        'enable_weekend_bed_time': False,
        'enable_weekend_time_limit': True,
        'enable_workday_time_limit': False,
        'owner_id': '0',
        'key': '0',
    }

    def _parental_router(self, rows: list | dict | None = None, drop_writes: bool = False,
                         list_error: str | None = None, write_exc: Exception | None = None):
        """Return (client, calls, table) for admin/smart_network patrol forms."""
        calls = []
        table = rows if isinstance(rows, dict) else [
            dict(r) for r in (rows if rows is not None else [self.PC_PROFILE_ROW])]
        router_class = self.router_class
        list_path = self.PC_LIST_PATH
        block_path = self.PC_BLOCK_PATH

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | list | None:
                calls.append((path, data))
                body = dict(parse_qsl(data))
                op = body.get('operation')
                if path == list_path:
                    if list_error is not None:
                        # What plain request() raises for an error envelope.
                        raise ClientError('Response with error; errorcode {}'.format(list_error))
                    if op != 'load':
                        raise AssertionError('unexpected list operation {}'.format(op))
                    return table if isinstance(table, dict) else [dict(r) for r in table]
                if path == block_path and op == 'write':
                    if not drop_writes:
                        for row in table:
                            if row['owner_id'] == body['owner_id']:
                                row['internet_blocked'] = body['internet_blocked'] == 'true'
                    if write_exc is not None:
                        raise write_exc
                    return {}
                raise AssertionError('unexpected request {} {}'.format(path, data))

        return TPLinkRouterTest('', ''), calls, table

    def test_get_parental_controls(self) -> None:
        client, calls, _ = self._parental_router()
        profiles = client.get_parental_controls()
        self.assertEqual(calls, [(self.PC_LIST_PATH, 'operation=load')])
        self.assertNotIn('operation=', self.PC_LIST_PATH)
        self.assertEqual(len(profiles), 1)
        profile = profiles[0]
        self.assertIsInstance(profile, ParentalControlProfile)
        self.assertEqual(profile.owner_id, '0')
        self.assertEqual(profile.name, 'Kids')
        self.assertIs(profile.internet_blocked, True)
        self.assertEqual([d.macaddr for d in profile.devices], ['02-00-00-00-00-01', '02-00-00-00-00-02'])
        self.assertIsInstance(profile.devices[0], ParentalControlDevice)
        self.assertEqual(profile.devices[1].hostname, 'Phone')
        self.assertEqual(profile.devices[1].client_type, 'phone')
        self.assertIs(profile.workday_time_limit_enable, False)
        self.assertEqual(profile.workday_daily_time, 90)
        self.assertIs(profile.weekend_time_limit_enable, True)
        self.assertEqual(profile.weekend_daily_time, 120)
        self.assertIs(profile.workday_bed_time_enable, False)
        self.assertEqual(profile.workday_bed_time_begin, 0)
        self.assertEqual(profile.workday_bed_time_end, 720)
        self.assertIs(profile.weekend_bed_time_enable, False)
        self.assertEqual(profile.weekend_bed_time_begin, 0)
        self.assertEqual(profile.weekend_bed_time_end, 720)

    def test_get_parental_controls_optional_fields(self) -> None:
        client, _, _ = self._parental_router(rows=[{'owner_id': 3, 'name': 'Bare'}])
        profile = client.get_parental_controls()[0]
        self.assertEqual(profile.owner_id, '3')
        self.assertIsNone(profile.internet_blocked)
        self.assertEqual(profile.devices, [])
        self.assertIsNone(profile.workday_daily_time)
        self.assertIsNone(profile.weekend_bed_time_enable)

    def test_get_parental_controls_ax_hour_masks_leave_bedtime_none(self) -> None:
        # Archer AX patrol_owner_list stores Allowed Time as mon_time…sun_time, not C6 bedtime minutes.
        row = {
            'owner_id': '0', 'name': 'Tablet', 'internet_blocked': False,
            'enable_workday_time_limit': True, 'workday_daily_time': '120',
            'mon_time': [1] * 24, 'sun_time': [0] * 24,
        }
        client, _, _ = self._parental_router(rows=[row])
        profile = client.get_parental_controls()[0]
        self.assertIs(profile.workday_time_limit_enable, True)
        self.assertEqual(profile.workday_daily_time, 120)
        self.assertIsNone(profile.workday_bed_time_enable)
        self.assertIsNone(profile.workday_bed_time_begin)
        self.assertIsNone(profile.weekend_bed_time_enable)

    def test_get_parental_controls_empty(self) -> None:
        client, _, _ = self._parental_router(rows={})
        self.assertEqual(client.get_parental_controls(), [])

    def test_get_parental_controls_skips_empty_mac(self) -> None:
        row = dict(self.PC_PROFILE_ROW, client_list=[{'mac': '', 'name': 'x'}, {'name': 'no mac'}])
        client, _, _ = self._parental_router(rows=[row])
        self.assertEqual(client.get_parental_controls()[0].devices, [])

    def test_get_parental_controls_without_owner_id(self) -> None:
        client, _, _ = self._parental_router(rows=[{'name': 'Broken'}])
        with self.assertRaises(ClientError):
            client.get_parental_controls()

    def test_get_parental_controls_error(self) -> None:
        client, _, _ = self._parental_router(list_error='no such callback')
        with self.assertRaises(ClientError) as ctx:
            client.get_parental_controls()
        self.assertIn('no such callback', str(ctx.exception))

    def test_set_parental_control_internet_blocked(self) -> None:
        client, calls, table = self._parental_router()
        client.set_parental_control_internet_blocked('0', False)
        self.assertEqual(calls, [
            (self.PC_LIST_PATH, 'operation=load'),
            (self.PC_BLOCK_PATH, 'operation=write&owner_id=0&internet_blocked=false'),
            (self.PC_LIST_PATH, 'operation=load'),
        ])
        self.assertIs(table[0]['internet_blocked'], False)

        calls.clear()
        client.set_parental_control_internet_blocked(0, True)
        self.assertEqual(calls[1], (self.PC_BLOCK_PATH, 'operation=write&owner_id=0&internet_blocked=true'))
        self.assertIs(table[0]['internet_blocked'], True)

    def test_set_parental_control_internet_blocked_unknown_profile(self) -> None:
        client, calls, _ = self._parental_router()
        with self.assertRaises(ClientException) as ctx:
            client.set_parental_control_internet_blocked('7', True)
        self.assertIn('Unknown', str(ctx.exception))
        self.assertEqual(calls, [(self.PC_LIST_PATH, 'operation=load')])

    def test_update_parental_control_profile(self) -> None:
        import json as _json
        from urllib.parse import parse_qs
        client, calls, _ = self._parental_router()
        orig_request = client.request

        def fake_request(path, data='', **kwargs):
            if path == self.PC_LIST_PATH and 'operation=update' in data:
                calls.append((path, data))
                return []
            return orig_request(path, data, **kwargs)

        client.request = fake_request
        calls.clear()
        client.update_parental_control_profile(
            '0',
            workday_daily_time=120,
            workday_bed_time_end=450,
            weekend_time_limit_enable=False,
        )
        self.assertEqual(calls[0], (self.PC_LIST_PATH, 'operation=load'))
        self.assertEqual(calls[1][0], self.PC_LIST_PATH)
        params = parse_qs(calls[1][1])
        self.assertEqual(params['operation'], ['update'])
        new_row = _json.loads(params['new'][0])
        self.assertEqual(new_row['workday_daily_time'], '120')
        self.assertEqual(new_row['workday_bed_time_end'], '450')
        self.assertIs(new_row['enable_weekend_time_limit'], False)

    def test_update_parental_control_profile_unknown_profile(self) -> None:
        client, calls, _ = self._parental_router()
        with self.assertRaises(ClientException) as ctx:
            client.update_parental_control_profile('99', workday_daily_time=60)
        self.assertIn('Unknown', str(ctx.exception))
        self.assertEqual(calls, [(self.PC_LIST_PATH, 'operation=load')])

    def test_update_parental_control_profile_rejected(self) -> None:
        client, _, _ = self._parental_router()
        orig_request = client.request

        def fake_request(path, data='', **kwargs):
            if path == self.PC_LIST_PATH and 'operation=update' in data:
                return {'errorcode': 'invalid new params'}
            return orig_request(path, data, **kwargs)

        client.request = fake_request
        with self.assertRaises(ClientError):
            client.update_parental_control_profile('0', workday_daily_time=120)

    def test_update_parental_control_profile_c5400x_unsupported(self) -> None:
        from tplinkrouterc6u.client.c5400x import TplinkC5400XRouter
        router = TplinkC5400XRouter('http://192.168.0.1', 'secret')
        with self.assertRaises(NotImplementedError):
            router.update_parental_control_profile('0', workday_daily_time=120)

    def test_update_parental_control_profile_ambiguous_write_checks_unchanged_field(self) -> None:
        client, _, table = self._parental_router()
        orig_request = client.request
        current = bool(table[0]['internet_blocked'])

        def fake_request(path, data='', **kwargs):
            if path == self.PC_LIST_PATH and 'operation=update' in data:
                table[0]['internet_blocked'] = not current
                raise ClientError('missing data block')
            return orig_request(path, data, **kwargs)

        client.request = fake_request
        with self.assertRaises(ClientError):
            client.update_parental_control_profile('0', internet_blocked=current)

    def test_set_parental_control_internet_blocked_not_persisted(self) -> None:
        client, _, _ = self._parental_router(drop_writes=True)
        with self.assertRaises(ClientException) as ctx:
            client.set_parental_control_internet_blocked('0', False)
        self.assertIn('did not store', str(ctx.exception))

    def test_set_parental_control_internet_blocked_unreadable_readback(self) -> None:
        row = dict(self.PC_PROFILE_ROW, internet_blocked='')
        client, _, _ = self._parental_router(rows=[row], drop_writes=True)
        with self.assertRaises(ClientError):
            client.set_parental_control_internet_blocked('0', True)

    def test_set_parental_control_internet_blocked_write_session_expired(self) -> None:
        # The write may already have stored the flag; SessionExpired must still surface.
        row = dict(self.PC_PROFILE_ROW, internet_blocked=False)
        client, calls, table = self._parental_router(
            rows=[row], write_exc=SessionExpired('session expired'))
        with self.assertRaises(SessionExpired):
            client.set_parental_control_internet_blocked('0', True)
        self.assertIs(table[0]['internet_blocked'], True)
        self.assertEqual(len(calls), 2)

    # Port status from Archer BE230 v1.2 (TplinkRouterV1_11); see issue #274.
    # lan1 is unconnected but the firmware still fills speed=10 / duplex=HALF.
    BE230_PORT_STATUS = [
        {'duplex': 'FULL', 'name': 'wan', 'speed': 1000, 'status': 'connected', 'is_wan': True},
        {'status': 'unconnected', 'duplex': 'HALF', 'name': 'lan1', 'speed': 10},
        {'status': 'connected', 'duplex': 'FULL', 'name': 'lan2', 'speed': 1000},
        {'status': 'connected', 'duplex': 'FULL', 'name': 'lan3', 'speed': 1000},
        {'status': 'connected', 'duplex': 'FULL', 'name': 'lan4', 'speed': 1000},
    ]

    def _port_status_client(self, response):
        router_class = self.router_class
        calls = []

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | list | None:
                calls.append((path, data))
                return response

        return TPLinkRouterTest('', ''), calls

    def test_get_port_status_be230(self) -> None:
        client, calls = self._port_status_client(self.BE230_PORT_STATUS)
        ports = client.get_port_status()
        self.assertEqual(calls, [('admin/status?form=router', 'operation=read')])
        self.assertEqual([p.port for p in ports], [0, 1, 2, 3, 4])
        self.assertTrue(all(isinstance(p, RouterPortStatus) for p in ports))
        self.assertEqual((ports[0].link_up, ports[0].negotiated_speed, ports[0].negotiated_duplex),
                         (True, 1000, 'full'))
        # Placeholder speed on an empty LAN must not look like a link.
        self.assertEqual((ports[1].link_up, ports[1].negotiated_speed, ports[1].negotiated_duplex),
                         (False, None, None))
        self.assertEqual((ports[2].link_up, ports[2].negotiated_speed, ports[2].negotiated_duplex),
                         (True, 1000, 'full'))

    def test_get_port_status_wan_disconnected_but_linked(self) -> None:
        client, _ = self._port_status_client([
            {'name': 'wan', 'status': 'disconnected', 'speed': 1000, 'duplex': 'FULL'},
        ])
        ports = client.get_port_status()
        self.assertEqual((ports[0].port, ports[0].link_up, ports[0].negotiated_speed),
                         (0, True, 1000))

    def test_get_port_status_flat_keys(self) -> None:
        client, _ = self._port_status_client([
            {'wan_status': 'connected', 'wan_speed': 1000, 'wan_duplex': 'FULL'},
            {'lan1_status': 'unconnected', 'lan1_speed': 0, 'lan1_duplex': ''},
        ])
        ports = client.get_port_status()
        self.assertEqual([(p.port, p.link_up, p.negotiated_speed, p.negotiated_duplex) for p in ports],
                         [(0, True, 1000, 'full'), (1, False, None, None)])

    def test_get_port_status_empty_and_junk(self) -> None:
        for empty in ([], {}, None):
            client, _ = self._port_status_client(empty)
            self.assertEqual(client.get_port_status(), [])

        client, _ = self._port_status_client([
            {'name': 'wan', 'status': 'connected', 'speed': 1000, 'duplex': 'FULL'},
            {'other': 1},
            'junk',
            {'name': 'not-a-port', 'status': 'connected', 'speed': 100},
        ])
        ports = client.get_port_status()
        self.assertEqual([(p.port, p.link_up, p.negotiated_speed) for p in ports],
                         [(0, True, 1000)])

    def test_get_ipv4_port_forwards(self) -> None:
        """AX23 v2 fw 1.1.2 returns a bare row list from admin/nat?form=vs."""
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | list | None:
                return [
                    {'internal_port': '54535', 'name': 'qb', 'enable': 'on',
                     'external_port': '54535', 'ipaddr': '192.168.0.18', 'protocol': 'all'},
                    {'internal_port': '443', 'name': 'https', 'enable': 'off',
                     'external_port': '443-445', 'ipaddr': '192.168.0.4', 'protocol': 'tcp'},
                ]

        client = TPLinkRouterTest('', '')
        forwards = client.get_ipv4_port_forwards()

        self.assertEqual(len(forwards), 2)
        self.assertEqual(forwards[0].name, 'qb')
        self.assertEqual(forwards[0].ipaddr, '192.168.0.18')
        self.assertEqual(forwards[0].external_port, '54535')
        self.assertEqual(forwards[0].internal_port, '54535')
        self.assertEqual(forwards[0].protocol, 'ALL')
        self.assertTrue(forwards[0].enabled)
        self.assertEqual(forwards[1].external_port, '443-445')
        self.assertEqual(forwards[1].protocol, 'TCP')
        self.assertFalse(forwards[1].enabled)

    def test_ipv4_port_forwards_url_matches_client_family(self) -> None:
        """TplinkRouter strips &operation= from path attrs; SG/V1_11 keep it."""
        client = self.router_class('', '')
        self.assertTrue(client._url_ipv4_port_forwards.startswith('admin/nat?form=vs'))
        reservations_has_op = '&operation=' in client._url_ipv4_reservations
        forwards_has_op = '&operation=' in client._url_ipv4_port_forwards
        self.assertEqual(forwards_has_op, reservations_has_op)

    def test_get_ipv4_port_forwards_data_envelope(self) -> None:
        """Some models wrap the vs load as {"data": [...], "others": {...}}."""
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | list | None:
                return {
                    'data': [
                        {'internal_port': '80', 'name': 'web', 'enable': 'on',
                         'external_port': '8080', 'ipaddr': '10.0.0.7', 'protocol': 'UDP'},
                    ],
                    'others': {'max_rules': 64},
                }

        client = TPLinkRouterTest('', '')
        forwards = client.get_ipv4_port_forwards()

        self.assertEqual(len(forwards), 1)
        self.assertEqual(forwards[0].name, 'web')
        self.assertEqual(forwards[0].protocol, 'UDP')

    def test_get_ipv4_port_forwards_list_envelope(self) -> None:
        """Some firmware wraps the same rows under a list key."""
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | list | None:
                return {'list': [
                    {'internal_port': '80', 'name': 'web', 'enable': 'on',
                     'external_port': '8080', 'ipaddr': '10.0.0.7', 'protocol': 'TCP'},
                ]}

        client = TPLinkRouterTest('', '')
        forwards = client.get_ipv4_port_forwards()
        self.assertEqual(len(forwards), 1)
        self.assertEqual(forwards[0].name, 'web')
        self.assertEqual(forwards[0].internal_port, '80')

    def test_get_ipv4_port_forwards_empty(self) -> None:
        """An empty table is {} (AX23 v2 port triggering / IPv6 firewall)."""
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | list | None:
                return {}

        client = TPLinkRouterTest('', '')
        self.assertEqual(client.get_ipv4_port_forwards(), [])

    def test_get_ipv4_port_forwards_malformed(self) -> None:
        """An object without a usable row list raises ClientError."""
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | list | None:
                return {'unexpected': 1}

        client = TPLinkRouterTest('', '')
        with self.assertRaises(ClientError):
            client.get_ipv4_port_forwards()

    def test_add_ipv4_port_forward(self) -> None:
        check_url = ''
        check_data = ''
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                nonlocal check_url, check_data
                check_url = path
                check_data = data
                return None

        client = TPLinkRouterTest('', '')
        client.add_ipv4_port_forward('game', 25565, 25565, '10.0.0.30', 'udp')
        self.assertEqual(check_url, 'admin/nat?form=vs')
        body = dict(parse_qsl(check_data))
        self.assertEqual(body['operation'], 'insert')
        self.assertEqual(
            loads(body['new']),
            {'name': 'game', 'ipaddr': '10.0.0.30', 'external_port': '25565',
             'internal_port': '25565', 'protocol': 'UDP', 'enable': 'on'})

        # external port ranges and disabled rules are sent verbatim;
        # spaces around '-' are normalized away
        client.add_ipv4_port_forward('range', '8000 - 9000', 8000, '10.0.0.30',
                                     protocol='TCP', enable=False)
        body = dict(parse_qsl(check_data))
        self.assertEqual(
            loads(body['new']),
            {'name': 'range', 'ipaddr': '10.0.0.30', 'external_port': '8000-9000',
             'internal_port': '8000', 'protocol': 'TCP', 'enable': 'off'})

    def test_add_ipv4_port_forward_invalid(self) -> None:
        client = self.router_class('', '')

        with self.assertRaises(ClientException):
            client.add_ipv4_port_forward('', 80, 80, '10.0.0.30')
        with self.assertRaises(ClientException):
            client.add_ipv4_port_forward('x', '99999', 80, '10.0.0.30')
        with self.assertRaisesRegex(ClientException, 'descending port range'):
            client.add_ipv4_port_forward('x', '9000-8000', 80, '10.0.0.30')
        with self.assertRaises(ClientException):
            client.add_ipv4_port_forward('x', 80, 'abc', '10.0.0.30')
        with self.assertRaises(ClientException):
            client.add_ipv4_port_forward('x', 80, 80, '10.0.0.30', protocol='ICMP')
        with self.assertRaisesRegex(ClientException, 'Invalid IP address'):
            client.add_ipv4_port_forward('x', 80, 80, 'not-an-ip')

    def test_update_ipv4_port_forward(self) -> None:
        check_data = ''
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | list | None:
                nonlocal check_data
                if 'operation=load' in path or (data and 'operation=load' in data):
                    return [
                        {'internal_port': '54535', 'name': 'qb', 'enable': 'on',
                         'external_port': '54535', 'ipaddr': '192.168.0.18', 'protocol': 'ALL',
                         'key': 'row-key'},
                    ]
                check_data = data
                return None

        client = TPLinkRouterTest('', '')
        client.update_ipv4_port_forward('qb', internal_port=54546, enable=False)
        body = dict(parse_qsl(check_data))
        self.assertEqual(body['operation'], 'update')
        self.assertEqual(body['key'], 'qb')
        self.assertEqual(
            loads(body['old']),
            {'name': 'qb', 'ipaddr': '192.168.0.18', 'external_port': '54535',
             'internal_port': '54535', 'protocol': 'ALL', 'enable': 'on', 'key': 'row-key'})
        self.assertEqual(
            loads(body['new']),
            {'name': 'qb', 'ipaddr': '192.168.0.18', 'external_port': '54535',
             'internal_port': '54546', 'protocol': 'ALL', 'enable': 'off', 'key': 'row-key'})

    def test_update_ipv4_port_forward_rename(self) -> None:
        check_data = ''
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | list | None:
                nonlocal check_data
                if 'operation=load' in path or (data and 'operation=load' in data):
                    return [
                        {'internal_port': '80', 'name': 'web', 'enable': 'on',
                         'external_port': '8080', 'ipaddr': '10.0.0.7', 'protocol': 'TCP'},
                    ]
                check_data = data
                return None

        client = TPLinkRouterTest('', '')
        client.update_ipv4_port_forward('web', new_name='http')
        body = dict(parse_qsl(check_data))
        self.assertEqual(body['operation'], 'update')
        self.assertEqual(body['key'], 'web')
        self.assertEqual(loads(body['old'])['name'], 'web')
        self.assertEqual(loads(body['new'])['name'], 'http')

    def test_update_delete_ipv4_port_forward_list_envelope(self) -> None:
        """Update/delete also accept list-wrapped loads, not just reads."""
        writes = []
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | list | None:
                if 'operation=load' in path or (data and 'operation=load' in data):
                    return {'list': [
                        {'internal_port': '80', 'name': 'web', 'enable': 'on',
                         'external_port': '8080', 'ipaddr': '10.0.0.7', 'protocol': 'TCP'},
                        {'internal_port': '443', 'name': 'https', 'enable': 'off',
                         'external_port': '443', 'ipaddr': '10.0.0.8', 'protocol': 'TCP'},
                    ]}
                writes.append(dict(parse_qsl(data)))
                return None

        client = TPLinkRouterTest('', '')
        client.update_ipv4_port_forward('https', internal_port=8443)
        client.delete_ipv4_port_forward('https')
        self.assertEqual(len(writes), 2)
        self.assertEqual(writes[0]['operation'], 'update')
        self.assertEqual(loads(writes[0]['new'])['internal_port'], '8443')
        self.assertEqual(writes[1]['operation'], 'remove')
        self.assertEqual(writes[1]['key'], 'https')
        self.assertEqual(writes[1]['index'], '1')

    def test_update_delete_ipv4_port_forward_data_envelope(self) -> None:
        """Update/delete also accept data-wrapped loads (UI envelope with others)."""
        writes = []
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | list | None:
                if 'operation=load' in path or (data and 'operation=load' in data):
                    return {
                        'data': [
                            {'internal_port': '80', 'name': 'web', 'enable': 'on',
                             'external_port': '8080', 'ipaddr': '10.0.0.7', 'protocol': 'UDP'},
                        ],
                        'others': {'max_rules': 64},
                    }
                writes.append(dict(parse_qsl(data)))
                return None

        client = TPLinkRouterTest('', '')
        client.update_ipv4_port_forward('web', protocol='TCP')
        client.delete_ipv4_port_forward('web')
        self.assertEqual(len(writes), 2)
        self.assertEqual(writes[0]['operation'], 'update')
        self.assertEqual(loads(writes[0]['new'])['protocol'], 'TCP')
        self.assertEqual(writes[1]['operation'], 'remove')
        self.assertEqual(writes[1]['key'], 'web')
        self.assertEqual(writes[1]['index'], '0')

    def test_update_ipv4_port_forward_not_found(self) -> None:
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | list | None:
                return []

        client = TPLinkRouterTest('', '')
        with self.assertRaises(ClientException):
            client.update_ipv4_port_forward('missing', enable=False)

    def test_delete_ipv4_port_forward(self) -> None:
        calls = []
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | list | None:
                calls.append((path, data))
                if 'operation=load' in path or (data and 'operation=load' in data):
                    return [
                        {'internal_port': '54535', 'name': 'qb', 'enable': 'on',
                         'external_port': '54535', 'ipaddr': '192.168.0.18', 'protocol': 'ALL'},
                        {'internal_port': '443', 'name': 'https', 'enable': 'on',
                         'external_port': '443', 'ipaddr': '192.168.0.4', 'protocol': 'TCP'},
                    ]
                return None

        client = TPLinkRouterTest('', '')
        client.delete_ipv4_port_forward('https')

        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1][0], 'admin/nat?form=vs')
        body = dict(parse_qsl(calls[1][1]))
        self.assertEqual(body['operation'], 'remove')
        self.assertEqual(body['key'], 'https')
        self.assertEqual(body['index'], '1')

    def test_delete_ipv4_port_forward_not_found(self) -> None:
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | list | None:
                return {}

        client = TPLinkRouterTest('', '')
        with self.assertRaises(ClientException):
            client.delete_ipv4_port_forward('missing')

    def _ipv4_dhcps_router(self, setting=None, drop_writes=False, readback=None, write_error=None):
        setting = dict(setting or {
            'enable': 'on',
            'leasetime': '120',
            'pri_dns': '',
            'snd_dns': '',
            'gateway': '192.168.0.1',
            'ipaddr_start': '192.168.0.2',
            'domain': '',
            'ipaddr_end': '192.168.0.253',
        })
        calls = []
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False):
                calls.append((path, data, ignore_errors))
                if 'operation=read' in data:
                    if readback is not None and any('operation=write' in item[1] for item in calls):
                        return readback
                    return dict(setting)
                if not drop_writes:
                    body = dict(parse_qsl(data, keep_blank_values=True))
                    if 'enable' in body:
                        setting['enable'] = body['enable']
                if write_error is not None:
                    raise write_error
                return None

        return TPLinkRouterTest('', ''), calls, setting

    def test_set_ipv4_dhcps(self) -> None:
        """Read-modify-write of admin/dhcps?form=setting (AX55 capture from PR #199)."""
        client, calls, setting = self._ipv4_dhcps_router()
        result = client.set_ipv4_dhcps(False)
        self.assertIsNone(result)
        self.assertEqual(calls[0][0], client._url_ipv4_dhcps)
        self.assertEqual(calls[0][1], 'operation=read')
        self.assertEqual(calls[1][0], client._url_ipv4_dhcps_write)
        self.assertTrue(calls[1][2])
        body = dict(parse_qsl(calls[1][1], keep_blank_values=True))
        self.assertEqual(body['operation'], 'write')
        self.assertEqual(body['enable'], 'off')
        self.assertEqual(body['leasetime'], '120')
        self.assertNotIn('pri_dns', body)
        self.assertNotIn('snd_dns', body)
        self.assertEqual(body['gateway'], '192.168.0.1')
        self.assertEqual(body['ipaddr_start'], '192.168.0.2')
        self.assertEqual(body['ipaddr_end'], '192.168.0.253')
        self.assertNotIn('domain', body)
        self.assertEqual(calls[2][1], 'operation=read')
        self.assertEqual(setting['enable'], 'off')

        calls.clear()
        client.set_ipv4_dhcps(True)
        body = dict(parse_qsl(calls[1][1], keep_blank_values=True))
        self.assertEqual(body['enable'], 'on')
        self.assertNotIn('domain', body)
        self.assertEqual(setting['enable'], 'on')

    def test_set_ipv4_dhcps_missing_pool(self) -> None:
        client, calls, _ = self._ipv4_dhcps_router(setting={
            'enable': 'on',
            'leasetime': '120',
            'gateway': '192.168.0.1',
            'ipaddr_end': '192.168.0.253',
        })
        with self.assertRaises(ClientError) as ctx:
            client.set_ipv4_dhcps(False)
        self.assertIn('ipaddr_start', str(ctx.exception))
        self.assertEqual(calls, [(client._url_ipv4_dhcps, 'operation=read', False)])

    def test_set_ipv4_dhcps_not_persisted(self) -> None:
        client, _, _ = self._ipv4_dhcps_router(drop_writes=True)
        with self.assertRaises(ClientException) as ctx:
            client.set_ipv4_dhcps(False)
        self.assertIn('did not store', str(ctx.exception))

    def test_set_ipv4_dhcps_unreadable_readback(self) -> None:
        client, _, _ = self._ipv4_dhcps_router(readback={'enable': ''})
        with self.assertRaises(ClientError):
            client.set_ipv4_dhcps(False)

    def test_set_ipv4_dhcps_write_error_answer(self) -> None:
        client, calls, setting = self._ipv4_dhcps_router()

        def request(path, data, ignore_response=False, ignore_errors=False):
            calls.append((path, data, ignore_errors))
            if 'operation=read' in data:
                return {
                    'enable': setting['enable'],
                    'leasetime': '120',
                    'gateway': '192.168.0.1',
                    'ipaddr_start': '192.168.0.2',
                    'ipaddr_end': '192.168.0.253',
                }
            return {'success': False, 'errorcode': 'Ip address pool is invalid'}

        client.request = request
        with self.assertRaises(ClientError) as ctx:
            client.set_ipv4_dhcps(False)
        self.assertIn('Ip address pool is invalid', str(ctx.exception))
        self.assertEqual(len(calls), 2)

    def test_set_ipv4_dhcps_write_client_error_uses_readback(self) -> None:
        # Encrypted SG raises ClientError for a plaintext {"success": true} write.
        client, calls, setting = self._ipv4_dhcps_router(
            write_error=ClientError('no encrypted data block'))
        client.set_ipv4_dhcps(False)
        self.assertEqual(setting['enable'], 'off')
        self.assertEqual(len(calls), 3)

    def test_set_ipv4_dhcps_session_expired_on_write(self) -> None:
        client, calls, _ = self._ipv4_dhcps_router(write_error=SessionExpired('write expired'))
        with self.assertRaises(SessionExpired):
            client.set_ipv4_dhcps(False)
        self.assertEqual([item[1].split('&', 1)[0] for item in calls],
                         ['operation=read', 'operation=write'])

    def test_get_status_ewan_connected_dhcp(self) -> None:
        """DHCP WAN probes wan_ipv4_dynamic; conn_status maps to ewan_connected (capture #230)."""
        response_status = '''
{
    "success": true,
    "data": {
        "lan_macaddr": "06:e6:97:9e:23:f5",
        "wan_ipv4_conntype": "dhcp",
        "access_devices_wired": [],
        "access_devices_wireless_host": [],
        "wireless_2g_enable": "on"
    }
}
'''
        response_stats = '''
{"data": [], "timeout": false, "success": true, "operator": "load"}
'''
        wan_dyn = {'conntype': 'dhcp', 'conn_status': 'connected'}
        router_class = self.router_class
        requested = []

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                requested.append((path, data))
                if path == 'admin/status?form=all&operation=read':
                    return loads(response_status)['data']
                if path == 'admin/wireless?form=statistics':
                    return loads(response_stats)['data']
                if path == 'admin/network?form=wan_ipv4_dynamic&operation=read':
                    return dict(wan_dyn)
                raise ClientException()

        client = TPLinkRouterTest('', '')
        status = client.get_status()
        self.assertTrue(status.ewan_connected)
        wan_reqs = [(p, d) for p, d in requested if 'wan_ipv4_dynamic' in p]
        self.assertEqual(len(wan_reqs), 1)
        self.assertEqual(wan_reqs[0][0], 'admin/network?form=wan_ipv4_dynamic&operation=read')
        self.assertEqual(wan_reqs[0][1], 'operation=read')

        wan_dyn['conn_status'] = 'disconnected'
        status = client.get_status()
        self.assertFalse(status.ewan_connected)

    def test_get_status_ewan_skips_non_dhcp(self) -> None:
        response_status = '''
{
    "success": true,
    "data": {
        "lan_macaddr": "06:e6:97:9e:23:f5",
        "wan_ipv4_conntype": "static",
        "access_devices_wired": [],
        "access_devices_wireless_host": [],
        "wireless_2g_enable": "on"
    }
}
'''
        response_stats = '''
{"data": [], "timeout": false, "success": true, "operator": "load"}
'''
        router_class = self.router_class
        requested = []

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                requested.append(path)
                if path == 'admin/status?form=all&operation=read':
                    return loads(response_status)['data']
                if path == 'admin/wireless?form=statistics':
                    return loads(response_stats)['data']
                raise ClientException()

        client = TPLinkRouterTest('', '')
        status = client.get_status()
        self.assertIsNone(status.ewan_connected)
        self.assertFalse(any('wan_ipv4_dynamic' in p for p in requested))

    def test_get_status_ewan_unsupported_disables_flag(self) -> None:
        response_status = '''
{
    "success": true,
    "data": {
        "lan_macaddr": "06:e6:97:9e:23:f5",
        "wan_ipv4_conntype": "dhcp",
        "access_devices_wired": [],
        "access_devices_wireless_host": [],
        "wireless_2g_enable": "on"
    }
}
'''
        response_stats = '''
{"data": [], "timeout": false, "success": true, "operator": "load"}
'''
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/status?form=all&operation=read':
                    return loads(response_status)['data']
                if path == 'admin/wireless?form=statistics':
                    return loads(response_stats)['data']
                if path == 'admin/network?form=wan_ipv4_dynamic&operation=read':
                    raise ClientException('wan_ipv4_dynamic not supported')
                raise ClientException()

        client = TPLinkRouterTest('', '')
        self.assertTrue(client._wan_ipv4_dynamic)
        status = client.get_status()
        self.assertFalse(client._wan_ipv4_dynamic)
        self.assertIsNone(status.ewan_connected)

        requested = []

        def tracking_request(path, data, ignore_response=False, ignore_errors=False):
            requested.append(path)
            if path == 'admin/status?form=all&operation=read':
                return loads(response_status)['data']
            if path == 'admin/wireless?form=statistics':
                return loads(response_stats)['data']
            raise ClientException()

        client.request = tracking_request
        client.get_status()
        self.assertFalse(any('wan_ipv4_dynamic' in p for p in requested))

    def test_get_status_internet_status(self) -> None:
        """Network Map internet form maps internet_status (AX55 sample from #287)."""
        response_status = '''
{
    "success": true,
    "data": {
        "lan_macaddr": "06:e6:97:9e:23:f5",
        "access_devices_wired": [],
        "access_devices_wireless_host": [],
        "wireless_2g_enable": "on"
    }
}
'''
        response_stats = '''
{"data": [], "timeout": false, "success": true, "operator": "load"}
'''
        internet = {
            'wan_internet_status': 'connected',
            'internet_status': 'connected',
            'modem_internet_status': 'unplugged',
        }
        router_class = self.router_class
        requested = []

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                requested.append((path, data))
                if path == 'admin/status?form=all&operation=read':
                    return loads(response_status)['data']
                if path == 'admin/wireless?form=statistics':
                    return loads(response_stats)['data']
                if path == 'admin/status?form=internet':
                    return dict(internet)
                raise ClientException()

        client = TPLinkRouterTest('', '')
        status = client.get_status()
        self.assertEqual(status.internet_status, 'connected')
        internet_reqs = [(p, d) for p, d in requested if p == 'admin/status?form=internet']
        self.assertEqual(len(internet_reqs), 1)
        self.assertEqual(internet_reqs[0][1], 'operation=read')

        internet['internet_status'] = 'poor_connected'
        internet['wan_internet_status'] = 'poor_connected'
        status = client.get_status()
        self.assertEqual(status.internet_status, 'poor_connected')

    def test_get_status_internet_unsupported_disables_flag(self) -> None:
        response_status = '''
{
    "success": true,
    "data": {
        "lan_macaddr": "06:e6:97:9e:23:f5",
        "access_devices_wired": [],
        "access_devices_wireless_host": [],
        "wireless_2g_enable": "on"
    }
}
'''
        response_stats = '''
{"data": [], "timeout": false, "success": true, "operator": "load"}
'''
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/status?form=all&operation=read':
                    return loads(response_status)['data']
                if path == 'admin/wireless?form=statistics':
                    return loads(response_stats)['data']
                if path == 'admin/status?form=internet':
                    raise ClientException('internet form not supported')
                raise ClientException()

        client = TPLinkRouterTest('', '')
        self.assertTrue(client._internet_status)
        status = client.get_status()
        self.assertFalse(client._internet_status)
        self.assertIsNone(status.internet_status)

        requested = []

        def tracking_request(path, data, ignore_response=False, ignore_errors=False):
            requested.append(path)
            if path == 'admin/status?form=all&operation=read':
                return loads(response_status)['data']
            if path == 'admin/wireless?form=statistics':
                return loads(response_stats)['data']
            raise ClientException()

        client.request = tracking_request
        client.get_status()
        self.assertFalse(any(p == 'admin/status?form=internet' for p in requested))

    def test_get_status_internet_empty_response_disables_flag(self) -> None:
        response_status = '''
{
    "success": true,
    "data": {
        "lan_macaddr": "06:e6:97:9e:23:f5",
        "access_devices_wired": [],
        "access_devices_wireless_host": [],
        "wireless_2g_enable": "on"
    }
}
'''
        response_stats = '''
{"data": [], "timeout": false, "success": true, "operator": "load"}
'''
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/status?form=all&operation=read':
                    return loads(response_status)['data']
                if path == 'admin/wireless?form=statistics':
                    return loads(response_stats)['data']
                if path == 'admin/status?form=internet':
                    return {}
                raise ClientException()

        client = TPLinkRouterTest('', '')
        self.assertTrue(client._internet_status)
        status = client.get_status()
        self.assertFalse(client._internet_status)
        self.assertIsNone(status.internet_status)

        requested = []

        def tracking_request(path, data, ignore_response=False, ignore_errors=False):
            requested.append(path)
            if path == 'admin/status?form=all&operation=read':
                return loads(response_status)['data']
            if path == 'admin/wireless?form=statistics':
                return loads(response_stats)['data']
            raise ClientException()

        client.request = tracking_request
        client.get_status()
        self.assertFalse(any(p == 'admin/status?form=internet' for p in requested))

    def test_set_ewan_connect_renew_and_release(self) -> None:
        check_url = ''
        check_data = ''
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                nonlocal check_url, check_data
                check_url = path
                check_data = data
                return None

        client = TPLinkRouterTest('', '')
        client.set_ewan_connect(True)
        self.assertEqual(check_url, 'admin/network?form=wan_ipv4_dynamic&operation=renew')
        self.assertEqual(check_data, 'operation=renew')

        client.set_ewan_connect(False)
        self.assertEqual(check_url, 'admin/network?form=wan_ipv4_dynamic&operation=release')
        self.assertEqual(check_data, 'operation=release')

    def test_get_ipv4_status_empty(self) -> None:
        response_network = '{"result": {}, "error_code": 0}'
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/network?form=status_ipv4&operation=read':
                    return loads(response_network)['result']
                raise ClientException()

        client = TPLinkRouterTest('', '')
        result = client.get_ipv4_status()

        self.assertIsInstance(result, IPv4Status)
        self.assertEqual(result.wan_macaddr, '00-00-00-00-00-00')
        self.assertEqual(result.wan_ipv4_ipaddr, '0.0.0.0')
        self.assertEqual(result.wan_ipv4_gateway, '0.0.0.0')
        self.assertEqual(result.wan_ipv4_conntype, '')
        self.assertEqual(result.wan_ipv4_netmask, '0.0.0.0')
        self.assertEqual(result.wan_ipv4_pridns, '0.0.0.0')
        self.assertEqual(result.wan_ipv4_snddns, '0.0.0.0')
        self.assertEqual(result.lan_macaddr, '00-00-00-00-00-00')
        self.assertEqual(result.lan_ipv4_ipaddr, '0.0.0.0')
        self.assertEqual(result.lan_ipv4_netmask, '0.0.0.0')
        self.assertIsNone(result.lan_ipv4_dhcp_enable)
        self.assertEqual(result.remote, None)

    def test_get_ipv6_status(self) -> None:
        response_status_ipv6 = {
            'wan_ipv6_pridns': '2401:380:1::61',
            'wan_ipv6_enable': 'on',
            'wan_ipv6_gateway': 'fe80::e803:feff:fee5:3040',
            'wan_ipv6_conntype': 'dhcp6c',
            'wan_ipv6_snddns': '2401:380:1::62',
            'wan_ipv6_ip6addr': '2401:0005:1000::548/64',
            'lan_ipv6_assign_type': 'slaac',
        }
        response_wan_ipv6_dynamic = {
            'nonaddress_support': 1,
            'prefix': '2401:0005:0005:4800::',
            'pri_dns': '2401:380:1::61',
            'dyn_pridns': '2401:380:1::61',
            'link_status': 'plugged',
            'conn_status': 'connected',
            'conntype': 'dhcp6c',
            'ip_mode': 'prefix',
            'static_snddns': '',
            'static_pridns': '',
            'ip_config': 'auto',
            'ip6addr': '2401:0005:1000::548/64',
            'dns_mode': 'dynamic',
            'dyn_snddns': '2401:380:1::62',
            'snd_dns': '2401:380:1::62',
            'pppshare': 3,
        }
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/network?form=status_ipv6&operation=read':
                    return response_status_ipv6
                if path == 'admin/network?form=wan_ipv6_dynamic&operation=read':
                    return response_wan_ipv6_dynamic
                raise ClientException()

        client = TPLinkRouterTest('', '')
        result = client.get_ipv6_status()

        self.assertIsInstance(result, IPv6Status)
        self.assertEqual(result.wan_ipv6_enabled, True)
        self.assertEqual(result.wan_ipv6_conntype, 'dhcp6c')
        self.assertEqual(result.wan_ipv6_addr, '2401:5:1000::548')
        self.assertEqual(result.wan_ipv6_gateway, 'fe80::e803:feff:fee5:3040')
        self.assertEqual(result.wan_ipv6_pridns, IPv6Address('2401:380:1::61'))
        self.assertEqual(result.wan_ipv6_snddns, IPv6Address('2401:380:1::62'))
        self.assertEqual(result.wan_ipv6_conn_status, 'connected')
        self.assertEqual(result.ipv6_site_prefix, '2401:5:5:4800::')
        self.assertEqual(result.wan_ipv6_addr_type, None)
        self.assertEqual(result.ipv6_site_prefix_length, None)

    def _ipv6_status_for_pppoev6(self, pppoe_reply):
        """PPPoEv6 replies in the shape Archer AX23 v2.0 fw 1.1.2 sends them."""
        responses = {
            'admin/network?form=status_ipv6&operation=read': {
                'wan_ipv6_enable': 'on',
                'wan_ipv6_conntype': 'pppoev6',
                'wan_ipv6_ip6addr': '2001:db8:1::548/64',
                'wan_ipv6_gateway': 'fe80::1',
                'wan_ipv6_pridns': '2001:db8::53',
                'wan_ipv6_snddns': '2001:db8::54',
                'lan_ipv6_assign_type': 'slaac',
            },
            # The inactive dynamic form still carries the delegated prefix.
            'admin/network?form=wan_ipv6_dynamic&operation=read': {
                'prefix': '2001:db8:5:4800::',
                'conn_status': 'disconnected',
                'conntype': 'pppoev6',
                'ip6addr': '::',
            },
            'admin/network?form=wan_ipv6_pppoe&operation=read': pppoe_reply,
        }
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                response = responses[path]
                if isinstance(response, Exception):
                    raise response
                return response

        return TPLinkRouterTest('', '').get_ipv6_status()

    def test_get_ipv6_status_pppoev6_reads_pppoe_conn_status(self) -> None:
        result = self._ipv6_status_for_pppoev6({'conntype': 'pppoev6', 'conn_status': 'connected'})

        self.assertEqual(result.wan_ipv6_conn_status, 'connected')
        self.assertEqual(result.wan_ipv6_conntype, 'pppoev6')
        self.assertEqual(result.wan_ipv6_addr, '2001:db8:1::548')
        self.assertEqual(result.ipv6_site_prefix, '2001:db8:5:4800::')

    def test_get_ipv6_status_pppoev6_client_error_is_unknown(self) -> None:
        result = self._ipv6_status_for_pppoev6(ClientError('no such callback'))

        self.assertIsNone(result.wan_ipv6_conn_status)
        self.assertEqual(result.wan_ipv6_addr, '2001:db8:1::548')
        self.assertEqual(result.ipv6_site_prefix, '2001:db8:5:4800::')

    def test_get_ipv6_status_pppoev6_session_expired_propagates(self) -> None:
        with self.assertRaises(SessionExpired):
            self._ipv6_status_for_pppoev6(SessionExpired('timeout'))

    def test_get_status_wan_macaddr_empty(self) -> None:
        response_status = '''
    {
        "success": true,
        "data": {
            "lan_macaddr": "06:e6:97:9e:23:f5",
            "wan_macaddr": "",
            "wan_ipv4_ipaddr": "0.0.0.0",
            "wan_ipv4_gateway": "0.0.0.0"
        }
    }
    '''
        response_stats = '''
      {
          "data": [],
          "timeout": false,
          "success": true,
          "operator": "load"
      }
    '''
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/status?form=all&operation=read':
                    return loads(response_status)['data']
                elif path == 'admin/wireless?form=statistics':
                    return loads(response_stats)['data']
                raise ClientException()

        client = TPLinkRouterTest('', '')
        result = client.get_status()

        self.assertIsInstance(result, Status)
        self.assertEqual(result.wan_macaddr, None)
        self.assertEqual(result.wan_ipv4_addr, '0.0.0.0')
        self.assertEqual(result.wan_ipv4_gateway, '0.0.0.0')
        self.assertEqual(result.lan_macaddr, '06-E6-97-9E-23-F5')
        self.assertIsNone(client._easymesh)  # get_status no longer probes EasyMesh

    def test_get_status_wifi_disabled(self) -> None:
        """Test that get_status gracefully handles when WiFi is disabled and wireless statistics fail."""
        response_status = '''
    {
        "success": true,
        "data": {
            "lan_macaddr": "06:e6:97:9e:23:f5",
            "wan_macaddr": "06:e6:97:9e:23:f6",
            "wan_ipv4_ipaddr": "192.168.1.1",
            "wan_ipv4_gateway": "192.168.1.254",
            "lan_ipv4_ipaddr": "192.168.0.1",
            "mem_usage": 0.43,
            "cpu_usage": 0.28,
            "conn_type": "1",
            "access_devices_wired": [
                {
                    "wire_type": "wired",
                    "macaddr": "3d:24:25:24:30:79",
                    "ipaddr": "192.168.1.228",
                    "hostname": "SERVER"
                }
            ],
            "access_devices_wireless_host": [],
            "access_devices_wireless_guest": [],
            "wireless_2g_enable": "off",
            "wireless_5g_enable": "off",
            "guest_2g_enable": "off",
            "guest_5g_enable": "off"
        }
    }
    '''
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path: str, data: str,
                        ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
                if path == 'admin/status?form=all&operation=read':
                    return loads(response_status)['data']
                elif path == 'admin/wireless?form=statistics':
                    # Disabled Wi-Fi makes this form fail; get_status must keep the rest of the snapshot.
                    from tplinkrouterc6u.common.exception import ClientError
                    raise ClientError('TplinkRouter - An unknown response - Expecting value: line 1 column 1 (char 0)')
                raise ClientException()

        client = TPLinkRouterTest('', '')
        result = client.get_status()

        self.assertIsInstance(result, Status)
        self.assertEqual(result.wan_macaddr, '06-E6-97-9E-23-F6')
        self.assertEqual(result.lan_macaddr, '06-E6-97-9E-23-F5')
        self.assertEqual(result.wan_ipv4_addr, '192.168.1.1')
        self.assertEqual(result.wan_ipv4_gateway, '192.168.1.254')
        self.assertEqual(result.lan_ipv4_addr, '192.168.0.1')
        self.assertEqual(result.wired_total, 1)
        self.assertEqual(result.wifi_clients_total, 0)
        self.assertEqual(result.guest_clients_total, 0)
        self.assertEqual(result.clients_total, 1)
        self.assertEqual(result.wifi_2g_enable, False)
        self.assertEqual(result.wifi_5g_enable, False)
        self.assertEqual(len(result.devices), 1)
        self.assertEqual(result.devices[0].type, Connection.WIRED)
        self.assertIsNone(client._easymesh)  # get_status no longer probes EasyMesh
        self.assertIsNone(result.devices[0].ap_name)

    def test_vpn_status(self) -> None:
        response_openvpn_read = """
        {
            "enabled": "on",
            "proto": "udp",
            "access": "home",
            "cert_exist": true,
            "mask": "255.255.255.0",
            "port": "1194",
            "serverip": "10.8.0.0"
        }
        """

        response_pptp_read = """
        {
            "enabled": "off",
            "unencrypted_access": "on",
            "samba_access": "on",
            "netbios_pass": "on",
            "remoteip": "10.0.0.11-20"
        }
        """

        respone_vpnconn_openvpn = """[
            {"username": "admin", "remote_ip": "192.168.0.200", "ipaddr": "10.0.0.11",
             "extra": "7450", "vpntype": "openvpn", "key": "7450"},
            {"username": "admin", "remote_ip": "192.168.0.200", "ipaddr": "10.0.0.11",
             "extra": "7450", "vpntype": "openvpn", "key": "7450"}
        ]"""

        respone_vpnconn_pptpvpn = """[
            {"username": "admin", "remote_ip": "192.168.0.200", "ipaddr": "10.0.0.11",
             "extra": "7450", "vpntype": "pptp", "key": "7450"},
            {"username": "admin", "remote_ip": "192.168.0.200", "ipaddr": "10.0.0.11",
             "extra": "7450", "vpntype": "pptp", "key": "7450"},
            {"username": "admin", "remote_ip": "192.168.0.200", "ipaddr": "10.0.0.11",
             "extra": "7450", "vpntype": "pptp", "key": "7450"}
        ]"""

        router_class = self.router_class
        openvpn_config_path = self.openvpn_config_path
        pptpd_config_path = self.pptpd_config_path
        vpn_uses_data_param = self.vpn_uses_data_param

        class TPLinkRouterTest(router_class):
            def request(
                self,
                path: str,
                data: str,
                ignore_response: bool = False,
                ignore_errors: bool = False,
            ) -> dict | None:
                if path == openvpn_config_path:
                    return loads(response_openvpn_read)
                if path == pptpd_config_path:
                    return loads(response_pptp_read)
                if vpn_uses_data_param:
                    if path == "admin/vpnconn?form=config" and data == "operation=list&vpntype=openvpn":
                        return loads(respone_vpnconn_openvpn)
                    if path == "admin/vpnconn?form=config" and data == "operation=list&vpntype=pptp":
                        return loads(respone_vpnconn_pptpvpn)
                else:
                    if path == "admin/vpnconn?form=config&operation=list&vpntype=openvpn":
                        return loads(respone_vpnconn_openvpn)
                    if path == "admin/vpnconn?form=config&operation=list&vpntype=pptp":
                        return loads(respone_vpnconn_pptpvpn)
                raise ClientException()

        client = TPLinkRouterTest("", "")

        vpn_status = client.get_vpn_status()
        self.assertTrue(vpn_status.openvpn_enable)
        self.assertFalse(vpn_status.pptpvpn_enable)
        self.assertEqual(vpn_status.openvpn_clients_total, 2)
        self.assertEqual(vpn_status.pptpvpn_clients_total, 3)

    def test_set_vpn(self) -> None:
        response_openvpn_read = """
        {
            "enabled": "on",
            "proto": "udp",
            "access": "home",
            "cert_exist": true,
            "mask": "255.255.255.0",
            "port": "1194",
            "serverip": "10.8.0.0"
        }
        """

        router_class = self.router_class
        openvpn_config_path = self.openvpn_config_path

        class TPLinkRouterTest(router_class):
            def request(
                self,
                path: str,
                data: str,
                ignore_response: bool = False,
                ignore_errors: bool = False,
            ) -> dict | None:
                if path == openvpn_config_path and data == "operation=read":
                    return loads(response_openvpn_read)
                self.captured_path = path
                self.captured_data = data

        client = TPLinkRouterTest("", "")
        client.set_vpn(VPN.OPEN_VPN, True)

        expected_data = (
            "operation=write&enabled=on"
            "&proto=udp&access=home&cert_exist=True&mask=255.255.255.0&port=1194&serverip=10.8.0.0"
        )
        self.assertEqual(client.captured_path, self.openvpn_config_path)
        self.assertEqual(client.captured_data, expected_data)

    def test_get_vpn_client_status(self) -> None:
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path, data, ignore_response=False, ignore_errors=False):
                if 'admin/vpn?form=enable' in path:
                    return {'enable': 'on', 'type': '0', 'ipsec': '1'}
                if 'admin/vpn?form=server' in path:
                    return [
                        {'.name': 'cfg02769c', 'key': 'key-aaa', 'type': 'openvpn',
                         'enable': 'on', 'des': 'Server A', 'status': 'connected'},
                    ]
                if 'admin/vpn?form=vpn_user_list' in path:
                    return [
                        {'mac': 'AA:BB:CC:DD:EE:FF', 'name': 'DeviceA',
                         'client_type': 'other', 'access': 'on'},
                    ]
                raise ClientException()

        client = TPLinkRouterTest('', '')
        result = client.get_vpn_client_status()

        self.assertIsInstance(result, VpnClientStatus)
        self.assertTrue(result.enabled)
        self.assertEqual(len(result.servers), 1)
        self.assertIsInstance(result.servers[0], VpnClientServer)
        self.assertEqual(result.servers[0].id, 'key-aaa')
        self.assertEqual(len(result.devices), 1)
        self.assertIsInstance(result.devices[0], VpnClientDevice)
        self.assertEqual(result.devices[0].macaddr, 'AA-BB-CC-DD-EE-FF')
        self.assertIsInstance(result.devices[0].macaddress, EUI48)
        self.assertEqual(result.devices[0].name, 'DeviceA')
        self.assertTrue(result.devices[0].enabled)

    def test_set_vpn_client(self) -> None:
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            captured_path = None
            captured_data = None

            def request(self, path, data, ignore_response=False, ignore_errors=False):
                self.captured_path = path
                self.captured_data = data

        client = TPLinkRouterTest('', '')
        client.set_vpn_client(False)

        self.assertIn('form=enable', client.captured_path)
        self.assertIn('enable=off', client.captured_data)
        self.assertIn('operation=write', client.captured_data)

    def test_set_vpn_client_server_enable(self) -> None:
        server_list = [
            {'.name': 'cfg02769c', 'key': 'key-aaa', 'type': 'openvpn', 'enable': 'off', 'des': 'Server A'},
            {'.name': 'cfg04769c', 'key': 'key-bbb', 'type': 'openvpn', 'enable': 'on', 'des': 'Server B'},
        ]
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            captured_data = None

            def request(self, path, data, ignore_response=False, ignore_errors=False):
                if 'admin/vpn?form=server' in path and 'operation=update' not in data:
                    return server_list
                self.captured_data = data

        client = TPLinkRouterTest('', '')
        client.set_vpn_client_server('key-aaa', True)

        parsed = dict(parse_qsl(client.captured_data))
        self.assertEqual(parsed.get('operation'), 'update')
        self.assertEqual(parsed.get('key'), 'key-aaa')
        new_obj = loads(parsed['new'])
        old_obj = loads(parsed['old'])
        self.assertEqual(new_obj['enable'], 'on')
        self.assertEqual(old_obj['enable'], 'off')

    def test_set_vpn_client_server_disable(self) -> None:
        server_list = [
            {'.name': 'cfg02769c', 'key': 'key-aaa', 'type': 'openvpn', 'enable': 'on', 'des': 'Server A'},
        ]
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            captured_data = None

            def request(self, path, data, ignore_response=False, ignore_errors=False):
                if 'admin/vpn?form=server' in path and 'operation=update' not in data:
                    return server_list
                self.captured_data = data

        client = TPLinkRouterTest('', '')
        client.set_vpn_client_server('key-aaa', False)

        parsed = dict(parse_qsl(client.captured_data))
        new_obj = loads(parsed['new'])
        self.assertEqual(new_obj['enable'], 'off')

    def test_set_vpn_client_server_disable_already_inactive_is_noop(self) -> None:
        server_list = [
            {'.name': 'cfg02769c', 'key': 'key-aaa', 'type': 'openvpn', 'enable': 'off', 'des': 'Server A'},
        ]
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            request_count = 0

            def request(self, path, data, ignore_response=False, ignore_errors=False):
                self.request_count += 1
                if 'admin/vpn?form=server' in path:
                    return server_list
                raise ClientException()

        client = TPLinkRouterTest('', '')
        client.set_vpn_client_server('key-aaa', False)

        self.assertEqual(client.request_count, 1)  # only the read, no write

    def test_set_vpn_client_device(self) -> None:
        device_list = [
            {
                'mac': 'AA:BB:CC:DD:EE:FF', 'name': 'DeviceA', 'client_type': 'other',
                'access': 'on', 'server_des': 'VPN A', 'server_key': 'key-a',
            },
            {'mac': '11:22:33:44:55:66', 'name': 'DeviceB', 'client_type': 'other', 'access': 'off'},
        ]
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            captured_data = None

            def request(self, path, data, ignore_response=False, ignore_errors=False):
                if 'admin/vpn?form=vpn_user_list' in path and 'operation=update' not in data:
                    return device_list
                self.captured_data = data

        client = TPLinkRouterTest('', '')
        client.set_vpn_client_device('AA-BB-CC-DD-EE-FF', False)

        parsed = dict(parse_qsl(client.captured_data, keep_blank_values=True))
        self.assertEqual(parsed.get('operation'), 'update')
        self.assertEqual(parsed.get('key'), 'AA:BB:CC:DD:EE:FF')  # raw API format
        self.assertEqual(parsed.get('name'), 'DeviceA')
        self.assertEqual(parsed.get('mac'), 'AA:BB:CC:DD:EE:FF')
        self.assertEqual(parsed.get('access'), 'off')
        self.assertEqual(parsed.get('client_type'), 'other')
        self.assertEqual(parsed.get('server_des'), 'VPN A')
        self.assertEqual(parsed.get('server_key'), 'key-a')
        self.assertNotIn('new', parsed)
        self.assertNotIn('old', parsed)

    def test_set_vpn_client_device_null_fields_become_blank(self) -> None:
        device_list = [
            {'mac': 'AA:BB:CC:DD:EE:FF', 'name': None, 'client_type': None,
             'access': 'on', 'server_des': None, 'server_key': None},
        ]
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            captured_data = None

            def request(self, path, data, ignore_response=False, ignore_errors=False):
                if 'admin/vpn?form=vpn_user_list' in path and 'operation=update' not in data:
                    return device_list
                self.captured_data = data

        client = TPLinkRouterTest('', '')
        client.set_vpn_client_device('AA-BB-CC-DD-EE-FF', False)

        parsed = dict(parse_qsl(client.captured_data, keep_blank_values=True))
        self.assertEqual(parsed.get('name'), '')
        self.assertEqual(parsed.get('client_type'), '')
        self.assertEqual(parsed.get('server_des'), '')
        self.assertEqual(parsed.get('server_key'), '')
        self.assertNotIn('None', client.captured_data)

    def test_set_vpn_client_device_falls_back_to_old_new_envelope(self) -> None:
        device_list = [
            {
                'mac': 'AA:BB:CC:DD:EE:FF', 'name': 'DeviceA', 'client_type': 'other',
                'access': 'on', 'server_des': 'VPN A', 'server_key': 'key-a',
            },
        ]
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            writes = None

            def request(self, path, data, ignore_response=False, ignore_errors=False):
                if 'admin/vpn?form=vpn_user_list' in path and 'operation=update' not in data:
                    return device_list
                self.writes = (self.writes or []) + [data]
                if 'old=' not in data:
                    raise ClientError('flat vpn_user_list update rejected')
                return {}

        client = TPLinkRouterTest('', '')
        client.set_vpn_client_device('AA-BB-CC-DD-EE-FF', False)

        self.assertEqual(len(client.writes), 2)
        flat = dict(parse_qsl(client.writes[0], keep_blank_values=True))
        self.assertEqual(flat.get('access'), 'off')
        self.assertNotIn('new', flat)
        envelope = dict(parse_qsl(client.writes[1], keep_blank_values=True))
        self.assertEqual(envelope.get('operation'), 'update')
        self.assertEqual(envelope.get('key'), 'AA:BB:CC:DD:EE:FF')
        self.assertEqual(loads(envelope['new'])['access'], 'off')
        self.assertEqual(loads(envelope['old'])['access'], 'on')
        self.assertEqual(client._vpn_client_device_format, 'envelope')

        client.set_vpn_client_device('AA-BB-CC-DD-EE-FF', True)
        self.assertEqual(len(client.writes), 3)
        self.assertIn('old=', client.writes[2])
        self.assertNotIn('client_type=', client.writes[2])

    def test_set_vpn_client_device_session_expired_does_not_retry_envelope(self) -> None:
        device_list = [
            {'mac': 'AA:BB:CC:DD:EE:FF', 'name': 'DeviceA', 'client_type': 'other', 'access': 'on'},
        ]
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            writes = 0

            def request(self, path, data, ignore_response=False, ignore_errors=False):
                if 'admin/vpn?form=vpn_user_list' in path and 'operation=update' not in data:
                    return device_list
                self.writes += 1
                raise SessionExpired('expired')

        client = TPLinkRouterTest('', '')
        with self.assertRaises(SessionExpired):
            client.set_vpn_client_device('AA-BB-CC-DD-EE-FF', False)
        self.assertEqual(client.writes, 1)
        self.assertIsNone(client._vpn_client_device_format)

    def test_set_vpn_client_device_not_found_raises(self) -> None:
        device_list = [
            {'mac': 'AA:BB:CC:DD:EE:FF', 'name': 'DeviceA', 'client_type': 'other', 'access': 'on'},
        ]
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path, data, ignore_response=False, ignore_errors=False):
                if 'admin/vpn?form=vpn_user_list' in path:
                    return device_list
                raise ClientException()

        client = TPLinkRouterTest('', '')
        with self.assertRaises(ClientException):
            client.set_vpn_client_device('00:00:00:00:00:00', True)

    def test_set_vpn_client_server_not_found_raises(self) -> None:
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path, data, ignore_response=False, ignore_errors=False):
                if 'admin/vpn?form=server' in path:
                    return [
                        {'.name': 'cfg02769c', 'key': 'key-aaa', 'type': 'openvpn', 'enable': 'off', 'des': 'Server A'},
                    ]
                raise ClientException()

        client = TPLinkRouterTest('', '')
        with self.assertRaises(ClientException):
            client.set_vpn_client_server('key-nonexistent', True)

    def test_set_vpn_client_server_enable_already_active_is_noop(self) -> None:
        server_list = [
            {'.name': 'cfg02769c', 'key': 'key-aaa', 'type': 'openvpn', 'enable': 'on', 'des': 'Server A'},
        ]
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            request_count = 0

            def request(self, path, data, ignore_response=False, ignore_errors=False):
                self.request_count += 1
                if 'admin/vpn?form=server' in path:
                    return server_list
                raise ClientException()

        client = TPLinkRouterTest('', '')
        client.set_vpn_client_server('key-aaa', True)

        self.assertEqual(client.request_count, 1)  # only the read, no write

    def test_get_vpn_client_status_unknown_protocol_raises(self) -> None:
        router_class = self.router_class

        class TPLinkRouterTest(router_class):
            def request(self, path, data, ignore_response=False, ignore_errors=False):
                if 'admin/vpn?form=enable' in path:
                    return {'enable': 'on', 'type': '0', 'ipsec': '1'}
                if 'admin/vpn?form=server' in path:
                    return [
                        {'.name': 'cfg02769c', 'key': 'key-aaa', 'type': 'unknownproto',
                         'enable': 'off', 'des': 'Server A'},
                    ]
                raise ClientException()

        client = TPLinkRouterTest('', '')
        with self.assertRaises(ClientException):
            client.get_vpn_client_status()

    def test_decrypt_response_empty_data_returns_empty_dict(self) -> None:
        """Some firmwares (e.g. newer Deco) return {'data': ''} for endpoints they
        do not implement. _decrypt_response must not raise on those — return {} so the
        caller falls through to its standard 'invalid response' handling instead of
        bubbling up an opaque ord()/JSON error."""
        from tplinkrouterc6u.client.c6u import TplinkEncryption

        class _Stub(TplinkEncryption):
            def __init__(self):
                pass

        self.assertEqual(_Stub()._decrypt_response({'data': ''}), {})
        self.assertEqual(_Stub()._decrypt_response({}), {})

    @patch('tplinkrouterc6u.client.c6u.post')
    def test_request_error_includes_decrypted_body(self, mock_post) -> None:
        """A non-JSON body that is still AES-encrypted (e.g. an HTTP 500 from a
        Deco/BE-series Lua dispatcher) must surface the decrypted error instead
        of a generic 'An unknown response' (see #158)."""
        client = TplinkRouter('http://192.168.0.1', 'password')
        client._logged = True
        client._stok = 'stok'
        client._sysauth = 'sysauth'

        response = Mock()
        response.text = 'raw_ciphertext'
        response.json.side_effect = ValueError('Expecting value: line 1 column 1')
        mock_post.return_value = response

        with patch.object(client, '_prepare_data', return_value='prepared'), \
                patch.object(
                    client._encryption, 'aes_decrypt',
                    return_value='Failed to execute call dispatcher target: attempt to index global mode',
                ):
            with self.assertRaises(ClientError) as ctx:
                client.request('admin/wireless?form=wlan', 'operation=write')

        self.assertIn('Decrypted response', str(ctx.exception))
        self.assertIn('attempt to index global mode', str(ctx.exception))


class TestAuthMinimal(TestCase):
    def setUp(self):
        self.client = TplinkRouter('http://192.168.0.1', 'test_password')
        self.client._seq = '100'
        self.client.nn = '00'
        self.client.ee = '010001'

    def test_prepare_data_signature_state(self):
        with patch.object(self.client._encryption, 'aes_encrypt', return_value='enc'), \
             patch.object(self.client._encryption, 'get_signature', return_value='sign') as mock_sign:

            self.client._logged = False
            self.client._prepare_data('data')
            self.assertTrue(mock_sign.call_args[0][1], "Should pass True when not logged")

            self.client._logged = True
            self.client._prepare_data('data')
            self.assertFalse(mock_sign.call_args[0][1], "Should pass False when logged")


class TestWifiGeneric(TestCase):
    def setUp(self):
        self.host = 'http://192.168.0.1'
        self.password = 'test_password'
        self.client = TplinkRouter(self.host, self.password)
        self.client._logged = True
        self.client._stok = 'mock_stok'

    @patch('tplinkrouterc6u.client.c6u.post')
    def test_get_wifi(self, mock_post):
        mock_data = {
            'enable': 'on',
            'ssid': 'Generic_Guest',
            'encryption': 'portal',
            'portal_password': 'password123'
        }

        with patch.object(self.client, 'request', return_value=mock_data):
            info = self.client.get_wifi(Connection.GUEST_2G)

        self.assertIsInstance(info, WifiStatus)
        self.assertTrue(info.enable)
        self.assertEqual(info.ssid, 'Generic_Guest')
        self.assertEqual(info.portal_password, 'password123')

    @patch('tplinkrouterc6u.client.c6u.post')
    def test_get_wifi_prefixed(self, mock_post):
        mock_data = {
            'wireless_2g_enable': 'on',
            'wireless_2g_ssid': 'Host_2G'
        }

        with patch.object(self.client, 'request', return_value=mock_data):
            info = self.client.get_wifi(Connection.HOST_2G)

        self.assertTrue(info.enable)
        self.assertEqual(info.ssid, 'Host_2G')

    @patch('tplinkrouterc6u.client.c6u.post')
    def test_get_wifi_channel_auto(self, mock_post):
        # Firmware returns channel 'auto' for auto-selected channels; must map to None
        mock_data = {
            'wireless_2g_enable': 'on',
            'wireless_2g_ssid': 'Host_2G',
            'wireless_2g_channel': 'auto'
        }

        with patch.object(self.client, 'request', return_value=mock_data):
            info = self.client.get_wifi(Connection.HOST_2G)

        self.assertTrue(info.enable)
        self.assertEqual(info.ssid, 'Host_2G')
        self.assertIsNone(info.channel)

    @patch('tplinkrouterc6u.client.c6u.post')
    def test_set_wifi_enhanced(self, mock_post):
        with patch.object(self.client, 'request') as mock_request:
            self.client.set_wifi(
                wifi=Connection.GUEST_2G,
                ssid='New_SSID',
                portal_password='new_pw'
            )

        args, data = mock_request.call_args[0]
        self.assertIn('guest_2g_ssid=New_SSID', data)
        self.assertIn('guest_2g_portal_password=new_pw', data)
        self.assertIn('form=guest_2g', args)


if __name__ == '__main__':
    main()


class TestIPv4ListEnvelope(TestCase):
    """Both response shapes must work: firmware differs, so neither may be assumed.

    An Archer BE805 v1.20 on 1.5.1 Build 20260523 rel.11659(5347) answers the
    reservation load with {"list": [...]}, while other models answer with a bare
    array. Iterating the response directly walks dict KEYS on the former, so the
    first item['mac'] raises TypeError.
    """

    @patch('tplinkrouterc6u.client.c6u.post')
    def test_reservations_info_reads_others_from_real_request(self, mock_post: Mock) -> None:
        """request() returns only "data"; max_rules lives in the sibling "others" block."""
        response = Mock()
        response.json.return_value = {
            'success': True,
            'data': [{'mac': '02-00-00-00-00-01', 'ip': '10.0.0.1', 'comment': 'a', 'enable': 'on'}],
            'others': {'max_rules': 64},
        }
        mock_post.return_value = response
        client = TplinkRouterV1_11('http://192.168.0.1', 'password')
        client._logged = True
        info = client.get_ipv4_reservations_info()
        self.assertEqual(info.max_rules, 64)
        self.assertEqual(info.used, 1)
        self.assertEqual(info.free, 63)

        # A later response without "others" must not leak the previous value.
        response.json.return_value = {'success': True, 'data': []}
        self.assertIsNone(client.get_ipv4_reservations_info().max_rules)

    @patch('tplinkrouterc6u.client.c6u.post')
    def test_reservations_info_reads_others_through_aes_decrypt(self, mock_post: Mock) -> None:
        """Classic AES clients keep others inside the decrypted JSON envelope."""
        inner = dumps({
            'success': True,
            'data': [{'mac': '02-00-00-00-00-01', 'ip': '10.0.0.1', 'comment': 'a', 'enable': 'on'}],
            'others': {'max_rules': 32},
        })
        response = Mock()
        response.json.return_value = {'data': 'ciphertext'}
        mock_post.return_value = response
        client = TplinkRouter('http://192.168.0.1', 'password')
        client._logged = True
        with patch.object(client, '_prepare_data', return_value={'sign': 's', 'data': 'e'}), \
             patch.object(client._encryption, 'aes_decrypt', return_value=inner):
            info = client.get_ipv4_reservations_info()
        self.assertEqual(info.max_rules, 32)
        self.assertEqual(info.used, 1)

    @patch('tplinkrouterc6u.client.c6u.TplinkBaseRouter.request')
    def test_reservations_accept_bare_list(self, mock_request: Mock) -> None:
        mock_request.return_value = [
            {'mac': '02-00-00-00-00-01', 'ip': '10.0.0.1', 'comment': 'a', 'enable': 'on'},
        ]
        client = TplinkRouter('http://192.168.0.1', 'password')
        result = client.get_ipv4_reservations()
        self.assertEqual(len(result), 1)
        self.assertEqual(str(result[0].macaddr), '02-00-00-00-00-01')

    @patch('tplinkrouterc6u.client.c6u.TplinkBaseRouter.request')
    def test_reservations_accept_list_envelope(self, mock_request: Mock) -> None:
        mock_request.return_value = {'list': [
            {'mac': '02-00-00-00-00-02', 'ip': '10.0.0.2', 'comment': 'b', 'enable': 'on',
             'hostname': 'host', 'key': 'k'},
        ]}
        client = TplinkRouter('http://192.168.0.1', 'password')
        result = client.get_ipv4_reservations()
        self.assertEqual(len(result), 1)
        self.assertEqual(str(result[0].macaddr), '02-00-00-00-00-02')

    @patch('tplinkrouterc6u.client.c6u.TplinkBaseRouter.request')
    def test_reservations_accept_empty_object(self, mock_request: Mock) -> None:
        # AX73 v2 fw 1.3.1 returns {} when no reservations are configured (#216).
        mock_request.return_value = {}
        client = TplinkRouter('http://192.168.0.1', 'password')
        self.assertEqual(client.get_ipv4_reservations(), [])

    @patch('tplinkrouterc6u.client.c6u.TplinkBaseRouter.request')
    def test_reservations_reject_unknown_shape(self, mock_request: Mock) -> None:
        # A clear error beats TypeError from three frames deeper: the message
        # names the keys actually received, which is what a bug report needs.
        mock_request.return_value = {'unexpected': []}
        client = TplinkRouter('http://192.168.0.1', 'password')
        with self.assertRaises(ClientError) as ctx:
            client.get_ipv4_reservations()
        self.assertIn('unexpected', str(ctx.exception))

    @patch('tplinkrouterc6u.client.c6u.TplinkBaseRouter.request')
    def test_leases_accept_both_shapes(self, mock_request: Mock) -> None:
        lease = {'macaddr': '02-00-00-00-00-03', 'ipaddr': '10.0.0.3',
                 'name': 'n', 'leasetime': '1:00:00'}
        client = TplinkRouter('http://192.168.0.1', 'password')
        mock_request.return_value = [lease]
        self.assertEqual(len(client.get_ipv4_dhcp_leases()), 1)
        mock_request.return_value = {'dhcp_clients': [lease]}
        self.assertEqual(len(client.get_ipv4_dhcp_leases()), 1)


class TestJsonRequestPayload(TestCase):
    @patch('tplinkrouterc6u.client.c6u.post')
    def test_vpn_client_device_update_keeps_blank_fields(self, mock_post: Mock) -> None:
        """Flat VPN fields must survive JSON transport even when empty."""
        load = Mock()
        load.json.return_value = {'success': True, 'data': [
            {'mac': 'AA:BB:CC:DD:EE:FF', 'name': 'DeviceA', 'client_type': '',
             'access': 'on', 'server_des': '', 'server_key': ''},
        ]}
        update = Mock()
        update.json.return_value = {'success': True, 'data': {}}
        mock_post.side_effect = [load, update]
        client = TplinkRouterV1_11('http://192.168.0.1', 'password')
        client._logged = True
        client._stok = 'stok'
        client._sysauth = 'sysauth'

        client.set_vpn_client_device('AA-BB-CC-DD-EE-FF', False)

        body = loads(mock_post.call_args_list[1].kwargs['data'])
        self.assertEqual(body['operation'], 'update')
        self.assertEqual(body['access'], 'off')
        self.assertEqual(body['client_type'], '')
        self.assertEqual(body['server_des'], '')
        self.assertEqual(body['server_key'], '')

    @patch('tplinkrouterc6u.client.c6u.post')
    def test_vpn_client_device_update_quotes_url_params(self, mock_post: Mock) -> None:
        """Delimiter characters in flat fields must not break the URL query."""
        load = Mock()
        load.json.return_value = {'success': True, 'data': [
            {'mac': 'AA:BB:CC:DD:EE:FF', 'name': 'TV#1&x=2', 'client_type': '',
             'access': 'on', 'server_des': '', 'server_key': ''},
        ]}
        update = Mock()
        update.json.return_value = {'success': True, 'data': {}}
        mock_post.side_effect = [load, update]
        client = TplinkRouterV1_11('http://192.168.0.1', 'password')
        client._logged = True
        client._stok = 'stok'
        client._sysauth = 'sysauth'

        client.set_vpn_client_device('AA-BB-CC-DD-EE-FF', False)

        url = mock_post.call_args_list[1].args[0]
        query = dict(parse_qsl(url.split('?', 1)[1], keep_blank_values=True))
        self.assertEqual(query['name'], 'TV#1&x=2')
        self.assertEqual(query['access'], 'off')
        self.assertEqual(query['server_des'], '')

    @patch('tplinkrouterc6u.client.c6u.post')
    def test_set_vpn_still_omits_blank_readback_fields(self, mock_post: Mock) -> None:
        # JSON writes other than vpn_user_list must keep dropping empty keys so
        # set_vpn() does not start sending blank username/password from read-back.
        load = Mock()
        load.json.return_value = {'success': True, 'data': {
            'enabled': 'off', 'proto': 'udp', 'username': '', 'password': '',
        }}
        write = Mock()
        write.json.return_value = {'success': True, 'data': {}}
        mock_post.side_effect = [load, write]
        client = TplinkRouterV1_11('http://192.168.0.1', 'password')
        client._logged = True
        client._stok = 'stok'
        client._sysauth = 'sysauth'

        client.set_vpn(VPN.OPEN_VPN, True)

        body = loads(mock_post.call_args_list[1].kwargs['data'])
        self.assertEqual(body['operation'], 'write')
        self.assertEqual(body['enabled'], 'on')
        self.assertNotIn('username', body)
        self.assertNotIn('password', body)
