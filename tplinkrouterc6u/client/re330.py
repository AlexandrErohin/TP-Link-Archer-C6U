from dataclasses import dataclass
from logging import Logger
from urllib import parse
from urllib.parse import urlparse
from collections import defaultdict
import re
import requests
from requests import Session
from macaddress import EUI48
from tplinkrouterc6u.common.helper import get_ip, get_mac
from tplinkrouterc6u.common.package_enum import Connection
from tplinkrouterc6u.common.exception import ClientException
from tplinkrouterc6u.common.encryption import EncryptionWrapper
from tplinkrouterc6u.common.dataclass import Firmware, Status, IPv4Status, IPv4Reservation
from tplinkrouterc6u.common.dataclass import IPv4DHCPLease, Device, RepeaterStatus
from tplinkrouterc6u.client_abstract import AbstractRouter


class RouterConstants:
    AUTH_TOKEN_INDEX1 = 3
    AUTH_TOKEN_INDEX2 = 4

    HOST_WIFI_2G_REQUEST = '33|1,1,0'
    HOST_WIFI_5G_REQUEST = '33|2,1,0'

    CONNECTION_REQUESTS_MAP = {
        Connection.HOST_2G: HOST_WIFI_2G_REQUEST,
        Connection.HOST_5G: HOST_WIFI_5G_REQUEST,
    }

    CONNECTION_TYPE_MAP = {
        '0': 'Dynamic IP',
        '1': 'Static IP',
        '2': 'PPPoE',
        '3': 'L2TP',
        '4': 'PPTP'
    }


class RouterConfig:
    """Configuration parameters for the router."""
    ENCODING: str = ("yLwVl0zKqws7LgKPRQ84Mdt708T1qQ3Ha7xv3H7NyU84p21BriUWBU43odz3iP4rBL3cD02KZciXTysVXiV8"
                     "ngg6vL48rPJyAUw0HurW20xqxv9aYb4M9wK1Ae0wlro510qXeU07kV57fQMc8L6aLgMLwygtc0F10a0Dg70T"
                     "OoouyFhdysuRMO51yY5ZlOZZLEal1h0t9YQW0Ko7oBwmCAHoic4HYbUyVeU3sfQ1xtXcPcf1aT303wAQhv66qzW")
    KEY: str = "RDpbLfCPsJZ7fiv"
    PAD_CHAR: str = chr(187)


@dataclass
class EncryptionState:
    """Holds encryption-related state."""

    def __init__(self):
        self.nn_rsa = ''
        self.ee_rsa = ''
        self.seq = ''
        self.aes = EncryptionWrapper()
        self.token = ''


# Note: This router doesn't support VPN and up/down speeds per device
class TplinkRE330Router(AbstractRouter):
    DATA_REGEX = re.compile(r'id (\d+\|\d,\d,\d)\r\n(.*?)(?=\r\nid \d+\||$)', re.DOTALL)

    def __init__(self, host: str, password: str, username: str = 'admin', logger: Logger = None,
                 verify_ssl: bool = True, timeout: int = 30) -> None:
        super().__init__(host, password, username, logger, verify_ssl, timeout)
        self._session = Session()
        if self._verify_ssl is False:
            self._session.verify = False
        self._encryption = EncryptionState()
        self._plain_data = False
        self._wifi_request = None
        # get_repeater_status(): skip wlan emesh after a bare firmware error (old RE315);
        # skip the whole method when emesh, RSSI and block 32 are all absent (WR844N).
        self._wlan_emesh = True
        self._repeater_status = True
        self.host = self.host.rstrip('/')
        # Mandatory Referer header
        self._headers = {
            'Referer': self.host + '/'
        }

    def _init_session(self) -> None:
        self._session.get(self.host + "/", headers=self._headers)

    def supports(self) -> bool:
        try:
            response = self.request(2, 0, data='50|1,0,0')
            return response.status_code == 200 and response.text.startswith('00000')
        except Exception:
            return False

    def authorize(self) -> None:
        # Init session and connexion
        self._init_session()
        encoded_password = TplinkRE330Router._encrypt_password(self.password)

        # Get token encryption strings and encrypt the password
        response = self.request(7, 1)
        self._encryption.token = TplinkRE330Router._encode_token(encoded_password, response)

        # Get RSA exponent, modulus and sequence number
        response = self.request(16, 0, data='get')

        responseText = response.text.splitlines()
        if len(responseText) < 4:
            raise ClientException("Invalid response for RSA keys from router")
        self._encryption.ee_rsa = responseText[1]
        self._encryption.nn_rsa = responseText[2]
        self._encryption.seq = responseText[3]

        # Encrypt AES string
        aes_string_encrypted = EncryptionWrapper.rsa_encrypt(self._encryption.aes._get_aes_string(),
                                                             self._encryption.nn_rsa,
                                                             self._encryption.ee_rsa)
        # Mandatory intermediate request
        response = self.request(7, 0, True)
        # Register AES string for decryption on server side
        self.request(16, 0, True, data=f'set {aes_string_encrypted}')

    def logout(self) -> None:
        self.request(11, 0, True)

    def get_firmware(self) -> Firmware:
        response_text = self._post_data('0|1,0,0')
        device_datamap = dict(line.split(" ", 1) for line in response_text.split("\r\n")[1:-1])

        return Firmware(parse.unquote(device_datamap['hardVer']), parse.unquote(device_datamap['modelName']),
                        parse.unquote(device_datamap['softVer']))

    def get_status(self) -> Status:
        if self._wifi_request is None:
            request = '13|1,0,0'
            self._wifi_request = request in self._return_data_block(request)

        return self._get_status_with_wifi() if self._wifi_request else self._get_status_without_wifi()

    def _get_status_with_wifi(self) -> Status:
        mac_info_request = "1|1,0,0"
        lan_ip_request = "4|1,0,0"
        wan_ip_request = "23|1,0,0"
        device_data_request = '13|1,0,0'
        all_requests = [
            mac_info_request, lan_ip_request, wan_ip_request, device_data_request,
            RouterConstants.HOST_WIFI_2G_REQUEST, RouterConstants.HOST_WIFI_5G_REQUEST
        ]
        data_blocks = self._return_data_block('#'.join(all_requests))

        def extract_value(response_list, prefix):
            return next((s.split(prefix, 1)[1] for s in response_list if s.startswith(prefix)), None)

        network_info = {
            'lan_mac': extract_value(data_blocks[mac_info_request], "mac 0 "),
            'wan_mac': extract_value(data_blocks[mac_info_request], "mac 1 "),
            'lan_ip': extract_value(data_blocks[lan_ip_request], "ip "),
            'wan_ip': extract_value(data_blocks[wan_ip_request], "ip "),
            'gateway_ip': extract_value(data_blocks[wan_ip_request], "gateway "),
            'uptime': extract_value(data_blocks[wan_ip_request], "upTime ")
        }

        wifi_status = {}
        for key, request in RouterConstants.CONNECTION_REQUESTS_MAP.items():
            value = data_blocks.get(request)
            wifi_status[key] = extract_value(data_blocks.get(request), "bEnable ") == '1' if value else None

        mapped_devices = self._parse_devices(data_blocks[device_data_request])

        status = Status()
        status._wan_macaddr = get_mac(network_info['wan_mac'])
        status._lan_macaddr = get_mac(network_info['lan_mac'])
        status._lan_ipv4_addr = get_ip(network_info['lan_ip'])
        status._wan_ipv4_addr = get_ip(network_info['wan_ip'])
        status._wan_ipv4_gateway = get_ip(network_info['gateway_ip'])
        status.wan_ipv4_uptime = int(network_info['uptime']) // 100

        status.wifi_2g_enable = wifi_status[Connection.HOST_2G]
        status.wifi_5g_enable = wifi_status[Connection.HOST_5G]

        status.wired_total = sum(1 for device in mapped_devices if device.type == Connection.WIRED)
        status.wifi_clients_total = sum(1 for device in mapped_devices
                                        if device.type in (Connection.HOST_2G, Connection.HOST_5G))
        status.guest_clients_total = sum(1 for device in mapped_devices
                                         if device.type in (Connection.GUEST_2G, Connection.GUEST_5G))
        status.iot_clients_total = sum(1 for device in mapped_devices
                                       if device.type in (Connection.IOT_2G, Connection.IOT_5G))
        status.clients_total = (status.wired_total + status.wifi_clients_total +
                                status.guest_clients_total + status.iot_clients_total)

        status.devices = mapped_devices
        return status

    def _get_status_without_wifi(self) -> Status:
        # WR844N and similar firmwares expose clients via DHCP block 9, not device block 13.
        data_blocks = self._return_data_block('#'.join([
            '1|1,0,0',
            '4|1,0,0',
            '9|1,0,0',
            '23|1,0,0',
            '0|1,0,0',
        ]))

        mac_info = self._parse_last_values_from_block(data_blocks.get('1|1,0,0', []))
        lan_info = self._parse_last_values_from_block(data_blocks.get('4|1,0,0', []))
        wan_info = self._parse_last_values_from_block(data_blocks.get('23|1,0,0', []))
        devices = self._parse_dhcp_devices(data_blocks.get('9|1,0,0', []))

        status = Status()
        status._lan_macaddr = get_mac(mac_info.get('mac 0', '00-00-00-00-00-00'))
        status._wan_macaddr = get_mac(mac_info.get('mac 1', '00-00-00-00-00-00'))
        status._lan_ipv4_addr = get_ip(lan_info.get('ip') or self._host_ip())
        status._wan_ipv4_addr = get_ip(wan_info.get('ip') or self._host_ip())

        gateway = wan_info.get('gateway') or lan_info.get('gateway')
        if gateway and gateway != '0.0.0.0':
            status._wan_ipv4_gateway = get_ip(gateway)

        uptime = wan_info.get('upTime')
        status.wan_ipv4_uptime = int(uptime) // 100 if uptime and uptime.isdigit() else None
        status.devices = devices
        status.wired_total = 0
        status.wifi_clients_total = len(devices)
        status.clients_total = len(devices)
        status.wifi_2g_enable = True
        status.conn_type = 'Router/AP'
        return status

    def set_led_status(self, status: bool) -> None:
        text = f'id 112|1,0,0\r\nenable {1 if status else 0}\r\n'
        self._post_data(text, code=1, asyn=0)

    def get_led_status(self) -> bool:
        response_text = self._post_data('112|1,0,0', code=2, asyn=0).splitlines()
        if len(response_text) < 3:
            raise ClientException("Invalid response for LED status from router")

        return response_text[2][-1:] == '1'

    def reboot(self) -> None:
        self.request(6, 1, True)

    def set_wifi(self, wifi: Connection, enable: bool) -> None:
        enable_string = f'bEnable {int(enable)}'
        text = f'id {RouterConstants.CONNECTION_REQUESTS_MAP[wifi]}\r\n{enable_string}'
        self._post_data(text, code=1, asyn=0)

    def get_ipv4_status(self) -> IPv4Status:
        mac_info_request = "1|1,0,0"
        lan_ip_request = "4|1,0,0"
        dhcp_request = "8|1,0,0"
        link_type_request = "22|1,0,0"
        wan_ip_request = "23|1,0,0"
        static_ip_request = "24|1,0,0"
        all_requests = [
            mac_info_request, lan_ip_request, dhcp_request, link_type_request, wan_ip_request, static_ip_request]
        data_blocks = self._return_data_block('#'.join(all_requests))

        network_info = {
            'lan_mac': self._extract_value(data_blocks[mac_info_request], "mac 0 "),
            'wan_mac': self._extract_value(data_blocks[mac_info_request], "mac 1 "),
            'lan_ip': self._extract_value(data_blocks[lan_ip_request], "ip "),
            'wan_ip': self._extract_value(data_blocks[wan_ip_request], "ip "),
            'gateway_ip': self._extract_value(data_blocks[wan_ip_request], "gateway "),
            'uptime': self._extract_value(data_blocks[wan_ip_request], "upTime "),
            'wan_mask': self._extract_value(data_blocks[wan_ip_request], "mask "),
            'lan_mask': self._extract_value(data_blocks[lan_ip_request], "mask "),
            'dns_1': self._extract_value(data_blocks[wan_ip_request], "dns 0 "),
            'dns_2': self._extract_value(data_blocks[wan_ip_request], "dns 1 "),
            'dhcp_enabled': self._extract_value(data_blocks[dhcp_request], "enable "),
            'link_type': self._extract_value(data_blocks[link_type_request], "linkType "),
        }

        ipv4status = IPv4Status()
        ipv4status._wan_macaddr = get_mac(network_info['wan_mac'])
        ipv4status._wan_ipv4_ipaddr = get_ip(network_info['wan_ip'])
        ipv4status._wan_ipv4_gateway = get_ip(network_info['gateway_ip'])
        ipv4status._wan_ipv4_conntype = RouterConstants.CONNECTION_TYPE_MAP[network_info['link_type']]
        ipv4status._wan_ipv4_netmask = get_ip(network_info['wan_mask'])
        ipv4status._wan_ipv4_pridns = get_ip(network_info['dns_1'])
        ipv4status._wan_ipv4_snddns = get_ip(network_info['dns_2'])
        ipv4status._lan_macaddr = get_mac(network_info['lan_mac'])
        ipv4status._lan_ipv4_ipaddr = get_ip(network_info['lan_ip'])
        ipv4status.lan_ipv4_dhcp_enable = network_info['dhcp_enabled'] == '1'
        ipv4status._lan_ipv4_netmask = get_ip(network_info['lan_mask'])
        return ipv4status

    def get_ipv4_reservations(self) -> list[IPv4Reservation]:
        data_blocks = self._return_data_block('12|1,0,0')
        filtered_reservations = self._parse_response_to_dict(data_blocks['12|1,0,0'])

        mapped_reservations: list[IPv4Reservation] = []
        for reservation in filtered_reservations:
            reservation_to_add = IPv4Reservation(get_mac(reservation['mac']), get_ip(reservation['ip']),
                                                 reservation['name'], reservation['dhcpsEnable'] == '1')
            mapped_reservations.append(reservation_to_add)
        return mapped_reservations

    def get_dhcp_leases(self) -> list[IPv4DHCPLease]:
        data_blocks = self._return_data_block('9|1,0,0')
        filtered_leases = self._parse_response_to_dict(data_blocks['9|1,0,0'])

        mapped_leases: list[IPv4DHCPLease] = []
        for lease in filtered_leases:
            lease_to_add = IPv4DHCPLease(get_mac(lease['mac']), get_ip(lease['ip']),
                                         lease['hostName'], f'expires {lease["expires"]}')
            mapped_leases.append(lease_to_add)

        return mapped_leases

    def get_repeater_status(self) -> RepeaterStatus:
        """Wireless backhaul of the extender in repeater mode (RE300 / RE315).

        Reads the plain-instruction channel the extender's own web UI uses
        (``?code=0&asyn=0``): ``wlan emesh get meshEnable`` (mesh enable),
        ``wlan emesh get status`` (mesh connection and backhaul medium),
        ``wlan getRootApRssi 2g / 5g`` (upstream AP signal per band),
        ``main lan -gwlinkstatus`` (internet reachability), own radio MAC/channel,
        and Host Network block ``32|N,0,0`` for upstream SSID/BSSID and
        ``upstream_node_id``. Wired backhaul also fills ``front_node_*`` from
        ``wlan emesh get frontNodeInfo``.

        Older firmwares (observed RE315 1.0.10 Build 220531) answer the
        ``wlan emesh`` instructions with an error code; those fields stay ``None``
        and later polls skip the emesh group. Per-band ``connection_*`` and PHY
        rates are not reported on this family (unlike RE813XE). ``rssi_*`` is the
        raw reading normalized to dBm (the firmware answers a positive magnitude)
        and is reported whenever the firmware answers a non-zero value, including
        while the backhaul is down. A firmware with none of these answers (e.g.
        TL-WR844N) latches the method off after the first empty poll.
        """
        if not self._repeater_status:
            return RepeaterStatus()

        status = RepeaterStatus()
        got_any = False

        if self._wlan_emesh:
            mesh_enable = self._read_instruction_dict('wlan emesh get meshEnable')
            if mesh_enable is None:
                self._wlan_emesh = False
            else:
                if 'enable' in mesh_enable:
                    status.mesh_enable = mesh_enable['enable'] == '1'
                    got_any = True
                mesh_status = self._read_instruction_dict('wlan emesh get status') or {}
                if 'status' in mesh_status:
                    # Raw firmware value: '1' = connected to the EasyMesh controller.
                    status.mesh_sync_status = mesh_status['status']
                    got_any = True
                # Backhaul medium: '1' = wireless, '2' = wired.
                backhaul = mesh_status.get('type')
                if backhaul == '1':
                    status.backhaul_type = 'wireless'
                    got_any = True
                elif backhaul == '2':
                    status.backhaul_type = 'wired'
                    got_any = True
                # Upstream node when the backhaul is wired; wireless answers stay empty/zero.
                front_node = self._read_instruction_dict('wlan emesh get frontNodeInfo') or {}
                front_ip = front_node.get('ip')
                if front_ip and front_ip != '0.0.0.0':
                    status._front_node_ip = get_ip(front_ip)
                    got_any = True
                front_mac = front_node.get('mac')
                if front_mac and front_mac != '00-00-00-00-00-00':
                    status._front_node_mac = get_mac(front_mac)
                    got_any = True

        status.rssi_2g = self._read_rssi('2g')
        status.rssi_5g = self._read_rssi('5g')
        if status.rssi_2g is not None or status.rssi_5g is not None:
            got_any = True

        gateway = self._read_instruction_int('main lan -gwlinkstatus')
        if gateway is not None:
            status.internet_status = 'connected' if gateway == 1 else 'disconnected'
            got_any = True

        # Uplink identity (web UI: Network Map -> the connected-router icon, served
        # from the Host Network model): block 32 carries the bridged (upstream)
        # SSID/BSSID per band plus the upstream mesh node id.
        request_2g = '32|1,0,0'
        request_5g = '32|2,0,0'
        blocks = self._return_data_block('#'.join([request_2g, request_5g]))
        upstream_2g = self._parse_host_network_block(blocks.get(request_2g, []))
        upstream_5g = self._parse_host_network_block(blocks.get(request_5g, []))
        status.ssid_2g = self._unquote_or_none(upstream_2g.get('cBridgedSsid'))
        status.ssid_5g = self._unquote_or_none(upstream_5g.get('cBridgedSsid'))
        if upstream_2g.get('cBridgedBssid'):
            status._bssid_2g = get_mac(upstream_2g['cBridgedBssid'])
        if upstream_5g.get('cBridgedBssid'):
            status._bssid_5g = get_mac(upstream_5g['cBridgedBssid'])
        status.upstream_node_id = self._to_int(upstream_2g.get('uNodeId') or upstream_5g.get('uNodeId'))
        if (status.ssid_2g or status.ssid_5g or status._bssid_2g or status._bssid_5g
                or status.upstream_node_id is not None):
            got_any = True

        # Own radio identity: the radio MAC each band broadcasts on and its current
        # channel - not backhaul fields, they let callers fingerprint this unit
        # against on-wire captures (1905 AL MACs, scan BSSIDs).
        status._radio_mac_2g = self._read_radio_mac('2g')
        status._radio_mac_5g = self._read_radio_mac('5g')
        status.channel_2g = self._read_instruction_int('wlan channel 2g')
        status.channel_5g = self._read_instruction_int('wlan channel 5g')
        if (status._radio_mac_2g or status._radio_mac_5g
                or status.channel_2g is not None or status.channel_5g is not None):
            got_any = True

        if not got_any:
            self._repeater_status = False
        return status

    def _read_radio_mac(self, band: str) -> EUI48 | None:
        value = self._read_instruction_value(f'wlan getWirelessMac {band}')
        if not value or value in ('00-00-00-00-00-00', '00:00:00:00:00:00'):
            return None
        return get_mac(value)

    @staticmethod
    def _parse_host_network_block(lines: list[str]) -> dict[str, str]:
        """Parse Host Network block 32 lines; value is everything after the first space.

        ``_parse_last_values_from_block`` splits on the last space and would truncate
        an SSID that contains spaces (``cBridgedSsid My Home``).
        """
        values: dict[str, str] = {}
        for line in lines:
            if line == '00000' or line.startswith('id '):
                continue
            key, _, value = line.partition(' ')
            if key:
                values[key] = value.strip()
        return values

    @staticmethod
    def _unquote_or_none(value: str | None) -> str | None:
        if not value:
            return None
        return parse.unquote(value)

    def _read_rssi(self, band: str) -> int | None:
        rssi = self._read_instruction_int(f'wlan getRootApRssi {band}')
        # The firmware answers a positive magnitude (e.g. '56' for -56 dBm).
        # Zero means "no wireless reading" (wired backhaul), not 0 dBm.
        if rssi is None or rssi == 0:
            return None
        if rssi > 0:
            rssi = -rssi
        return rssi

    def _read_instruction(self, text: str) -> str | None:
        """Read one plain-text instruction; ``None`` on a firmware error answer.

        Valid answers carry the usual ``00000\r\n`` status header first; the
        firmware answers a bare error code (e.g. ``00009``) for instructions it
        does not implement. Network failures propagate as ``ClientException``.
        """
        body = (self._post_data(text, code=0, asyn=0) or '').strip()
        if not body.startswith('00000'):
            return None
        return body

    def _read_instruction_dict(self, text: str) -> dict | None:
        """Read one plain-text instruction into a ``key value`` dict."""
        body = self._read_instruction(text)
        if body is None:
            return None
        values: dict[str, str] = {}
        for line in body.splitlines()[1:]:
            key, _, value = line.partition(' ')
            if key:
                values[key] = value.strip()
        return values

    def _read_instruction_int(self, text: str) -> int | None:
        """Read one plain-text instruction answered by a bare integer."""
        return self._to_int(self._read_instruction_value(text))

    def _read_instruction_value(self, text: str) -> str | None:
        """Read the last value line of one plain-text instruction."""
        body = self._read_instruction(text)
        if body is None:
            return None
        lines = [line.strip() for line in body.splitlines()[1:] if line.strip()]
        return lines[-1] if lines else None

    @staticmethod
    def _to_int(value) -> int | None:
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    def _parse_devices(self, device_data_response: list[str]) -> list[Device]:
        filtered_devices = self._parse_response_to_dict(device_data_response)

        device_type_to_connection = {
            0: Connection.WIRED,
            1: Connection.HOST_2G, 2: Connection.GUEST_2G,
            3: Connection.HOST_5G, 4: Connection.GUEST_5G,
            13: Connection.IOT_2G, 14: Connection.IOT_5G
        }

        mapped_devices = []
        for device in filtered_devices:
            if device['online'] == '1':
                device_type = int(device['type'])
                connection_type = device_type_to_connection.get(device_type, Connection.UNKNOWN)
            else:
                connection_type = Connection.UNKNOWN

            device_to_add = Device(connection_type, get_mac(device['mac']), get_ip(device['ip']), device['name'])
            device_to_add.up_speed = 0  # Not supported by the router
            device_to_add.down_speed = 0  # Not supported by the router
            device_to_add.active = device['online'] == '1'
            mapped_devices.append(device_to_add)
        return mapped_devices

    def _parse_response_to_dict(self, response_data: list[str]) -> list[dict]:
        result_dict = defaultdict(dict)
        for entry in response_data:
            parts = entry.split(' ', 2)
            key, id_str = parts[0], parts[1]
            value = parts[2] if len(parts) == 3 else ''
            result_dict[int(id_str)][key] = value

        return [v for _, v in result_dict.items() if v.get("ip") != "0.0.0.0"]

    @staticmethod
    def _encrypt_password(pwd: str, key: str = RouterConfig.KEY, encoding: str = RouterConfig.ENCODING) -> str:
        max_len = max(len(key), len(pwd))
        pwd = pwd.ljust(max_len, RouterConfig.PAD_CHAR)
        key = key.ljust(max_len, RouterConfig.PAD_CHAR)

        result = []
        for i in range(max_len):
            result.append(encoding[(ord(pwd[i]) ^ ord(key[i])) % len(encoding)])

        return "".join(result)

    @staticmethod
    def _encode_token(encoded_password: str, response: requests.Response) -> str:
        response_text = response.text.splitlines()
        auth_info1 = response_text[RouterConstants.AUTH_TOKEN_INDEX1]
        auth_info2 = response_text[RouterConstants.AUTH_TOKEN_INDEX2]

        encoded_token = TplinkRE330Router._encrypt_password(encoded_password, auth_info1, auth_info2)
        return parse.quote(encoded_token, safe='!()*')

    def _get_signature(self, datalen: int) -> str:
        encryption = self._encryption
        r = f'{encryption.aes._get_aes_string()}&s={str(int(encryption.seq) + datalen)}'
        e = ''
        n = 0
        while n < len(r):
            e += EncryptionWrapper.rsa_encrypt(r[n:53], encryption.nn_rsa, encryption.ee_rsa)
            n += 53
        return e

    def _encrypt_body(self, text: str) -> str:
        data = self._encryption.aes.aes_encrypt(text)
        sign = self._get_signature(len(data))
        return f'sign={sign}\r\ndata={data}'

    def _decrypt_data(self, encrypted_text: str) -> str:
        # Error/OK markers (00000, 00006, …) are plain text, not ciphertext.
        if isinstance(encrypted_text, str) and encrypted_text.startswith('0000'):
            return encrypted_text
        return self._encryption.aes.aes_decrypt(encrypted_text)

    @staticmethod
    def _is_reject_encrypted(text: str) -> bool:
        # WR844N (#59): encrypted data body is rejected with error code 6.
        return isinstance(text, str) and text.startswith('00006')

    def _post_data(self, text: str, code: int = 2, asyn: int = 1) -> str:
        """Send a data request; fall back to plaintext if encryption is rejected."""
        if self._plain_data:
            response = self.request(code, asyn, True, data=text)
        else:
            response = self.request(code, asyn, True, data=self._encrypt_body(text))
            if self._is_reject_encrypted(response.text):
                self._plain_data = True
                response = self.request(code, asyn, True, data=text)
        return self._decrypt_data(response.text)

    def _return_data_block(self, request_text: str) -> dict[str, list[str]]:
        response_text = self._post_data(request_text)
        matches = TplinkRE330Router.DATA_REGEX.findall(response_text)
        return {match[0]: match[1].strip().split("\r\n") for match in matches}

    def _parse_last_values_from_block(self, lines: list[str]) -> dict[str, str]:
        values: dict[str, str] = {}
        for line in lines:
            if line == '00000' or line.startswith('id '):
                continue
            key, _, value = line.rpartition(' ')
            if key:
                values[key] = value.strip()
        return values

    def _parse_dhcp_devices(self, response_data: list[str]) -> list[Device]:
        devices: list[Device] = []
        for item in self._parse_response_to_dict(response_data):
            ip = item.get('ip')
            mac = item.get('mac')
            if not ip or not mac or mac == '00-00-00-00-00-00':
                continue
            devices.append(Device(Connection.HOST_2G, get_mac(mac), get_ip(ip),
                                  parse.unquote(item.get('hostName', ''))))
        return devices

    def _host_ip(self) -> str:
        return urlparse(self.host).hostname or '0.0.0.0'

    def _extract_value(self, response_list, prefix):
        return next((s.split(prefix, 1)[1] for s in response_list if s.startswith(prefix)), None)

    def request(self, code: int, asyn: int, use_token: bool = False, data: str = None):
        url = f"{self.host}/?code={code}&asyn={asyn}"
        if use_token:
            url += f"&id={self._encryption.token}"
        try:
            response = self._session.post(url, data=data, timeout=self.timeout,
                                          verify=self._verify_ssl, headers=self._headers)
            # Raises exception for 4XX/5XX status codes for all requests except 1st in authorize
            if not (code == 7 and asyn == 1 and use_token is False and data is None):
                response.raise_for_status()
            return response
        except requests.exceptions.RequestException as e:
            self._logger.error(f"Network error: {e}")
            raise ClientException(f"Network error: {str(e)}") from e
