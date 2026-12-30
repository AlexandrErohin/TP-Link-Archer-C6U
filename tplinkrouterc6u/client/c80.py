from logging import Logger
from urllib import parse
from collections import defaultdict
from decimal import Decimal
import json
import re
import requests
from urllib.parse import urlparse
from requests import Session
from tplinkrouterc6u.common.helper import get_ip, get_ipv6, get_mac
from tplinkrouterc6u.common.package_enum import Connection
from tplinkrouterc6u.common.exception import ClientException
from tplinkrouterc6u.common.encryption import EncryptionWrapper
from tplinkrouterc6u.common.dataclass import Firmware, Status, IPv4Status, IPv6Status, IPv4Reservation, LTEStatus
from tplinkrouterc6u.common.dataclass import (
    IPv4DHCPLease, Device, VPNStatus, BlockedDevice, AccessControlStatus,
    MeshNode, MeshApClients, MeshClient,
)
from macaddress import EUI48
from tplinkrouterc6u.client_abstract import AbstractRouter


class RouterConstants:
    AUTH_TOKEN_INDEX1 = 3
    AUTH_TOKEN_INDEX2 = 4

    HOST_WIFI_2G_REQUEST = '33|1,1,0'
    HOST_WIFI_5G_REQUEST = '33|2,1,0'
    GUEST_WIFI_2G_REQUEST = '33|1,2,0'
    GUEST_WIFI_5G_REQUEST = '33|2,2,0'
    IOT_WIFI_2G_REQUEST = '33|1,9,0'
    IOT_WIFI_5G_REQUEST = '33|2,9,0'
    IPV6_WAN_REQUEST = '45|1,0,0'
    IPV6_SITE_REQUEST = '48|1,0,0'
    # Access Control (web UI: Advanced > Security > Access Control and the network map Block button).
    # 58: ctrlEnable / isWhiteList; 73: blackList entries (devName, reserved, mac, devType).
    ACCESS_CONTROL_SWITCH_REQUEST = '58|1,0,0'
    ACCESS_CONTROL_BLACKLIST_REQUEST = '73|1,0,0'
    # EasyMesh agent list (web UI: Advanced > EasyMesh > Satellite Devices grid).
    # Sent on the plain-instruction channel (?code=0&asyn=0), answered as JSON
    # behind the usual '00000\r\n' status header, not as id blocks.
    MESH_DEVICE_LIST_REQUEST = 'mesh get_dev_list_all'

    CONNECTION_REQUESTS_MAP = {
            Connection.HOST_2G: HOST_WIFI_2G_REQUEST,
            Connection.HOST_5G: HOST_WIFI_5G_REQUEST,
            Connection.GUEST_2G: GUEST_WIFI_2G_REQUEST,
            Connection.GUEST_5G: GUEST_WIFI_5G_REQUEST,
            Connection.IOT_2G: IOT_WIFI_2G_REQUEST,
            Connection.IOT_5G: IOT_WIFI_5G_REQUEST
        }

    CONNECTION_TYPE_MAP = {
        '0': "Dynamic IP",
        '1': 'Static IP',
        '2': 'PPPoE',
        '3': 'L2TP',
        '4': 'PPTP'
    }

    CONNECTION_STATUS_MAP_IPV6 = {
        '0': "Disabled",
        '7': 'Disconnected',
        '8': 'Connecting',
        '9': 'Connected'
    }

    # Archer MR515 LTE traffic-statistics block. Other C80-family models omit it.
    LTE_TRAFFIC_REQUEST = '139|1,0,0'
    LTE_LINK_REQUEST = '140|1,0,0'
    LTE_WAN_REQUEST = '143|1,0,0'
    LTE_PROFILE_REQUEST = '144|1,0,0'
    LTE_CELL_REQUEST = '151|1,0,0'
    LTE_MOBILE_REQUEST = '153|1,0,0'

    ADDR_TYPE_MAP_IPV6 = {
        '0': "Unknown",
        '1': 'DHCPv6'
    }


class RouterConfig:
    """Configuration parameters for the router."""
    ENCODING: str = ("yLwVl0zKqws7LgKPRQ84Mdt708T1qQ3Ha7xv3H7NyU84p21BriUWBU43odz3iP4rBL3cD02KZciXTysVXiV8"
                     "ngg6vL48rPJyAUw0HurW20xqxv9aYb4M9wK1Ae0wlro510qXeU07kV57fQMc8L6aLgMLwygtc0F10a0Dg70T"
                     "OoouyFhdysuRMO51yY5ZlOZZLEal1h0t9YQW0Ko7oBwmCAHoic4HYbUyVeU3sfQ1xtXcPcf1aT303wAQhv66qzW")
    KEY: str = "RDpbLfCPsJZ7fiv"
    PAD_CHAR: str = chr(187)


class EncryptionState:
    """Holds encryption-related state."""

    def __init__(self):
        self.nn_rsa = ''
        self.ee_rsa = ''
        self.seq = ''
        self.aes = EncryptionWrapper()
        self.token = ''


class TplinkC80Router(AbstractRouter):
    DATA_REGEX = re.compile(r'id (\d+\|\d,\d,\d)\r\n(.*?)(?=\r\nid \d+\||$)', re.DOTALL)

    def __init__(self, host: str, password: str, username: str = 'admin', logger: Logger = None,
                 verify_ssl: bool = True, timeout: int = 30) -> None:
        super().__init__(host, password, username, logger, verify_ssl, timeout)
        self._session = Session()
        # Only HTTPS needs a custom SSL context (legacy renegotiation). Building it
        # via create_default_context does blocking CA disk I/O that Home Assistant
        # flags when the client is constructed on the event loop (#217). HTTP hosts
        # never need that work.
        if self.host.startswith('https://'):
            self._session.verify = TplinkC80Router._build_ssl_context(self._verify_ssl)
        elif self._verify_ssl is False:
            self._session.verify = False
        self._encryption = EncryptionState()
        self._wifi_request = None
        self._ipv6_support = True
        self._easymesh = True
        self._plain_data = False
        # None until the first LTE traffic-block probe; False after a conclusive miss.
        self._lte_support = None

    @staticmethod
    def _build_ssl_context(verify_ssl: bool):
        import ssl

        # Build manually instead of create_default_context(): that helper always
        # loads system CAs from disk (load_default_certs / set_default_verify_paths),
        # which HA detects as a blocking call on the event loop (#217). Load CAs
        # only when certificate verification is enabled.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        # C80 routers use OpenSSL legacy renegotiation, disabled by default on
        # Python 3.14+ (UNSAFE_LEGACY_RENEGOTIATION_DISABLED).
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

    def supports(self) -> bool:
        try:
            response = self.request(2, 1, data='0|1,0,0')
            return response.status_code == 200 and response.text.startswith('00000')
        except Exception:
            return False

    def authorize(self) -> None:
        encoded_password = TplinkC80Router._encrypt_password(self.password)

        response = self.request(2, 1)
        self._encryption.token = TplinkC80Router._encode_token(encoded_password, response)

        response = self.request(16, 0, data='get')

        responseText = response.text.splitlines()
        if len(responseText) < 4:
            raise ClientException("Invalid response for RSA keys from router")
        self._encryption.ee_rsa = responseText[1]
        self._encryption.nn_rsa = responseText[2]
        self._encryption.seq = responseText[3]

        aes_string_encrypted = EncryptionWrapper.rsa_encrypt(self._encryption.aes._get_aes_string(),
                                                             self._encryption.nn_rsa,
                                                             self._encryption.ee_rsa)

        # Without this set, later encrypted data posts are rejected.
        self.request(16, 0, True, data=f'set {aes_string_encrypted}')
        # Web UI always sends this after key registration; login fails on some units without it.
        response = self.request(7, 0, True)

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
            RouterConstants.HOST_WIFI_2G_REQUEST, RouterConstants.HOST_WIFI_5G_REQUEST,
            RouterConstants.GUEST_WIFI_2G_REQUEST, RouterConstants.GUEST_WIFI_5G_REQUEST,
            RouterConstants.IOT_WIFI_2G_REQUEST, RouterConstants.IOT_WIFI_5G_REQUEST
        ]
        request_text = '#'.join(all_requests)
        data_blocks = self._return_data_block(request_text)

        def extract_value(response_list, prefix):
            return next((s.split(prefix, 1)[1] for s in response_list if s.startswith(prefix)), None)

        network_info = {
            'lan_mac': extract_value(data_blocks[mac_info_request], "mac 0 "),
            'wan_mac': extract_value(data_blocks[mac_info_request], "mac 1 "),
            'lan_ip': extract_value(data_blocks[lan_ip_request], "ip "),
            'wan_ip': extract_value(data_blocks[wan_ip_request], "ip "),
            'gateway_ip': extract_value(data_blocks[wan_ip_request], "gateway "),
            'uptime': extract_value(data_blocks[wan_ip_request], "upTime "),
            'wan_status': extract_value(data_blocks[wan_ip_request], "status "),
            'internet_dns_detect': extract_value(data_blocks[wan_ip_request], "internetDnsDetect "),
        }

        wifi_status = {}
        for key, request in RouterConstants.CONNECTION_REQUESTS_MAP.items():
            value = data_blocks.get(request)
            wifi_status[key] = extract_value(data_blocks.get(request), "bEnable ") == '1' if value else None

        device_data_response = data_blocks[device_data_request]

        mapped_devices = self._parse_devices(device_data_response)

        status = Status()
        status._wan_macaddr = get_mac(network_info['wan_mac'])
        status._lan_macaddr = get_mac(network_info['lan_mac'])
        status._lan_ipv4_addr = get_ip(network_info['lan_ip'])
        status._wan_ipv4_addr = get_ip(network_info['wan_ip'])
        status._wan_ipv4_gateway = get_ip(network_info['gateway_ip'])
        status.wan_ipv4_uptime = int(network_info['uptime']) // 100
        status.ewan_connected = self._ewan_connected_from_status(network_info['wan_status'])
        status.internet_status = self._internet_status_from_dns_detect(network_info['internet_dns_detect'])

        status.wifi_2g_enable = wifi_status[Connection.HOST_2G]
        status.wifi_5g_enable = wifi_status[Connection.HOST_5G]
        status.guest_2g_enable = wifi_status[Connection.GUEST_2G]
        status.guest_5g_enable = wifi_status[Connection.GUEST_5G]
        status.iot_2g_enable = wifi_status[Connection.IOT_2G]
        status.iot_5g_enable = wifi_status[Connection.IOT_5G]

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
        self._enrich_status_ipv6(status)
        return status

    def _get_status_without_wifi(self) -> Status:
        request_text = '#'.join([
            '1|1,0,0',
            '4|1,0,0',
            '9|1,0,0',
            '23|1,0,0',
            '0|1,0,0',
        ])
        data_blocks = self._return_data_block(request_text)

        mac_info = self._parse_last_values_from_block(data_blocks.get('1|1,0,0', []))
        lan_info = self._parse_last_values_from_block(data_blocks.get('4|1,0,0', []))
        wan_info = self._parse_last_values_from_block(data_blocks.get('23|1,0,0', []))

        devices = self._parse_dhcp_devices(data_blocks.get('9|1,0,0', []))

        status = Status()
        status._lan_macaddr = get_mac(mac_info.get('mac 0', '00-00-00-00-00-00'))
        status._wan_macaddr = get_mac(mac_info.get('mac 1', '00-00-00-00-00-00'))
        status._lan_ipv4_addr = get_ip(lan_info.get('ip') or self._host_ip())
        status._wan_ipv4_addr = get_ip(wan_info.get('ip') or self._host_ip())
        status.ewan_connected = self._ewan_connected_from_status(wan_info.get('status'))
        status.internet_status = self._internet_status_from_dns_detect(wan_info.get('internetDnsDetect'))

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
        self._enrich_status_ipv6(status)
        return status

    def _enrich_status_ipv6(self, status: Status) -> None:
        """Fill Status IPv6 fields via a separate WAN probe.

        Kept out of the main status batch: some firmwares reject unknown ids.
        On failure or a response without the WAN IPv6 block, disable further
        probes for this client instance (same pattern as MR _ipv6_support).
        """
        if not self._ipv6_support:
            return
        try:
            data_blocks = self._return_data_block(RouterConstants.IPV6_WAN_REQUEST)
            wan_lines = data_blocks.get(RouterConstants.IPV6_WAN_REQUEST) if data_blocks else None
            if not wan_lines:
                self._ipv6_support = False
                return
            ipv6_wan_info = self._parse_last_values_from_block(wan_lines)
            # Match get_ipv6_status: any non-'0' status means IPv6 is enabled.
            status.wan_ipv6_enabled = ipv6_wan_info.get('status', '0') != '0'
            status._wan_ipv6_addr = get_ipv6(ipv6_wan_info.get('globalIp', '::'))
        except Exception:
            self._ipv6_support = False

    def reboot(self) -> None:
        self.request(6, 1, True)

    def set_wifi(self, wifi: Connection, enable: bool) -> None:
        enable_string = f'bEnable {int(enable)}'
        text = f'id {RouterConstants.CONNECTION_REQUESTS_MAP[wifi]}\r\n{enable_string}'
        self._post_data(text, code=1, asyn=0)

    def set_ewan_connect(self, enable: bool) -> None:
        # C80/C24 web UI: wan -linkUp / wan -linkDown (captured in #227).
        text = 'wan -linkUp' if enable else 'wan -linkDown'
        self._post_data(text, code=0, asyn=0)

    def get_access_control(self) -> AccessControlStatus:
        """Access Control enable flag and blacklist/whitelist mode (Archer C80 / C24)."""
        request = RouterConstants.ACCESS_CONTROL_SWITCH_REQUEST
        switch = self._parse_last_values_from_block(
            self._return_data_block(request).get(request, []))
        return AccessControlStatus(
            enable=switch.get('ctrlEnable') == '1',
            mode='whitelist' if switch.get('isWhiteList') == '1' else 'blacklist',
        )

    def set_access_control(self, enable: bool | None = None, mode: str | None = None) -> None:
        """Set Access Control enable and/or mode without touching the blacklist.

        ``mode`` is ``'blacklist'`` or ``'whitelist'``. Pass only the fields you want
        to change. Enabling and switching to blacklist is explicit — ``block_device``
        does not do this for you.
        """
        if enable is None and mode is None:
            raise ClientException('set_access_control requires enable and/or mode')

        mode_instruction = None
        if mode is not None:
            mode_key = mode.lower()
            if mode_key not in ('blacklist', 'whitelist'):
                raise ClientException(
                    f"Access Control mode must be 'blacklist' or 'whitelist', got {mode!r}")
            mode_instruction = (
                'advanced bm -list black' if mode_key == 'blacklist'
                else 'advanced bm -list white')

        # Enable before mode so a newly turned-on switch lands in the requested list;
        # disable after mode so restore can put whitelist back before turning off.
        if enable is True:
            self._send_instruction('advanced bm -enable')
        if mode_instruction is not None:
            self._send_instruction(mode_instruction)
        if enable is False:
            self._send_instruction('advanced bm -disable')

    def get_blocked_devices(self) -> list[BlockedDevice]:
        """Devices on the Access Control blacklist (kept even while Access Control is off or in whitelist mode)."""
        request = RouterConstants.ACCESS_CONTROL_BLACKLIST_REQUEST
        entries = self._parse_access_control_entries(
            self._return_data_block(request).get(request, []))

        devices: list[BlockedDevice] = []
        for entry in entries:
            mac = entry.get('mac', '')
            if not mac or mac == '00-00-00-00-00-00':
                continue
            devices.append(BlockedDevice(get_mac(mac), parse.unquote(entry.get('devName', ''))))
        return devices

    def block_device(self, mac: str, name: str = '') -> None:
        """Add a device to the Access Control blacklist.

        Does not enable Access Control or change blacklist/whitelist mode — call
        ``set_access_control`` for that. Already listed MACs are left as they are.
        """
        mac = self._format_mac(mac)
        blocked = {device.macaddr for device in self.get_blocked_devices()}
        if mac in blocked:
            return
        name = parse.quote(name or mac, safe="!~*'()")
        self._send_instruction(f'advanced bm -add list:black name:{name} mac:{mac}')

    def unblock_device(self, mac: str) -> None:
        """Remove a device from the Access Control blacklist; enable/mode stay as they are."""
        self._send_instruction(f'advanced bm rule -del list:black mac:{self._format_mac(mac)}')

    @staticmethod
    def _format_mac(mac: str) -> str:
        try:
            return str(EUI48(mac))  # AA-BB-CC-DD-EE-FF, the form the web UI sends
        except (ValueError, TypeError) as e:
            raise ClientException(f'Invalid MAC address: {mac!r}') from e

    def _parse_access_control_entries(self, response_data: list[str]) -> list[dict]:
        """Parse indexed Access Control rows (no IP filter — blacklist entries have no ip)."""
        result_dict: dict[int, dict] = defaultdict(dict)
        for entry in response_data:
            parts = entry.split(' ', 2)
            if len(parts) < 2:
                continue
            key, id_str = parts[0], parts[1]
            value = parts[2] if len(parts) == 3 else ''
            try:
                result_dict[int(id_str)][key] = value
            except ValueError:
                continue
        return list(result_dict.values())

    def _send_instruction(self, text: str) -> str | None:
        response = self._post_data(text, code=0, asyn=0)
        error_code = (response or '').split('\r\n', 1)[0].strip()
        if error_code != '00000':
            raise ClientException(f'Router rejected "{text}": error {error_code or "empty response"}')
        return response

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

    def get_ipv6_status(self) -> IPv6Status:
        wan_ipv6_request = RouterConstants.IPV6_WAN_REQUEST
        site_ipv6_request = RouterConstants.IPV6_SITE_REQUEST
        data_blocks = self._return_data_block('#'.join([wan_ipv6_request, site_ipv6_request]))

        network_info = {
            'wan_ipv6_status': self._extract_value(data_blocks[wan_ipv6_request], "status "),
            'wan_ipv6_getip': self._extract_value(data_blocks[wan_ipv6_request], "getIpWithDhcp "),
            'wan_ipv6_ip': self._extract_value(data_blocks[wan_ipv6_request], "globalIp "),
            'gateway_ipv6': self._extract_value(data_blocks[wan_ipv6_request], "gateway "),
            'dns_1': self._extract_value(data_blocks[wan_ipv6_request], "dns 0 "),
            'dns_2': self._extract_value(data_blocks[wan_ipv6_request], "dns 1 "),
            'site_prefix': self._extract_value(data_blocks[site_ipv6_request], "prefixAddr "),
            'site_prefix_len': self._extract_value(data_blocks[site_ipv6_request], "prefixLen "),
        }

        ipv6status = IPv6Status()
        ipv6status.wan_ipv6_enabled = network_info['wan_ipv6_status'] != '0'
        ipv6status._wan_ipv6_conn_status = RouterConstants.CONNECTION_STATUS_MAP_IPV6.get(
            network_info['wan_ipv6_status'], 'Unknown')
        ipv6status._wan_ipv6_addr_type = RouterConstants.ADDR_TYPE_MAP_IPV6.get(
            network_info['wan_ipv6_getip'], 'Unknown')
        ipv6status._wan_ipv6_addr = get_ipv6(network_info['wan_ipv6_ip'])
        ipv6status._wan_ipv6_gateway = get_ipv6(network_info['gateway_ipv6'])
        ipv6status._wan_ipv6_pridns = get_ipv6(network_info['dns_1'])
        ipv6status._wan_ipv6_snddns = get_ipv6(network_info['dns_2'])
        ipv6status._ipv6_site_prefix = get_ipv6(network_info['site_prefix'])
        ipv6status._ipv6_site_prefix_length = network_info['site_prefix_len']

        return ipv6status

    def get_vpn_status(self) -> VPNStatus:
        data_blocks = self._return_data_block("22|1,0,0")

        vpn_status = VPNStatus()
        vpn_status.pptpvpn_enable = self._extract_value(data_blocks["22|1,0,0"], "linkType ") == '4'

        return vpn_status

    @staticmethod
    def _lte_int(value: str | None) -> int | None:
        if value is None:
            return None
        try:
            return int(Decimal(value))
        except (ValueError, ArithmeticError):
            return None

    @staticmethod
    def _lte_bool(value: str | None) -> bool | None:
        parsed = TplinkC80Router._lte_int(value)
        return bool(parsed) if parsed in (0, 1) else None

    @staticmethod
    def _lte_cell_value(values: dict[str, str], field: str, index: int = 1) -> int | None:
        indexed = values.get(f'{field} {index}')
        if indexed is not None:
            return TplinkC80Router._lte_int(indexed)
        # Some firmware revisions flatten the same indexed field with a prefix.
        for key, value in values.items():
            if key.endswith(f' {field} {index}'):
                return TplinkC80Router._lte_int(value)
        direct = values.get(field)
        return TplinkC80Router._lte_int(direct)

    @staticmethod
    def _lte_field_value(values: dict[str, str], field: str) -> str | None:
        if field in values:
            return values[field]
        return next((value for key, value in values.items()
                     if key.endswith(f' {field}')), None)

    @staticmethod
    def _lte_connect_status(mobile_status: int | None) -> int | None:
        # On MR515, block 153 status uses 2 for connected. Integrations treat
        # connect_status == 1 as online, same as Deco.
        if mobile_status is None:
            return None
        return 1 if mobile_status == 2 else 0

    def get_lte_status(self) -> LTEStatus:
        """Read LTE status from Archer MR515 data blocks.

        C80 / C24 / TL-WR844N have no LTE traffic block. A missing block raises
        ``NotImplementedError`` so callers that probe with ``hasattr`` can skip
        LTE. After a successful read, a later empty block is treated as a
        transient miss and raises ``ClientException``.
        """
        if self._lte_support is False:
            raise NotImplementedError(f'{type(self).__name__} does not support get_lte_status')

        requests = {
            'traffic': RouterConstants.LTE_TRAFFIC_REQUEST,
            'link': RouterConstants.LTE_LINK_REQUEST,
            'wan': RouterConstants.LTE_WAN_REQUEST,
            'profile': RouterConstants.LTE_PROFILE_REQUEST,
            'cell': RouterConstants.LTE_CELL_REQUEST,
            'mobile': RouterConstants.LTE_MOBILE_REQUEST,
        }
        data_blocks = self._return_data_block('#'.join(requests.values()))

        def block(name: str) -> dict[str, str]:
            return self._parse_last_values_from_block(data_blocks.get(requests[name], []))

        traffic = block('traffic')
        if not traffic:
            if self._lte_support is True:
                raise ClientException(f'{type(self).__name__} - LTE traffic block is missing')
            self._lte_support = False
            raise NotImplementedError(f'{type(self).__name__} does not support get_lte_status')
        self._lte_support = True

        link = block('link')
        wan = block('wan')
        profile = block('profile')
        cell = block('cell')
        mobile = block('mobile')

        field = self._lte_field_value
        mobile_status = self._lte_int(field(mobile, 'status'))

        return LTEStatus(
            enable=self._lte_int(field(wan, 'dataSwitchStatus')),
            connect_status=self._lte_connect_status(mobile_status),
            network_type=self._lte_int(field(link, 'networkType')),
            sim_status=self._lte_int(field(link, 'simStatus')),
            total_statistics=self._lte_int(field(traffic, 'totalStatistics')),
            # Live rates are already bytes per second on this firmware.
            cur_rx_speed=self._lte_int(field(traffic, 'curRxSpeed')),
            cur_tx_speed=self._lte_int(field(traffic, 'curTxSpeed')),
            data_limit=self._lte_int(field(traffic, 'limitation')),
            enable_data_limit=self._lte_bool(field(traffic, 'enableDataLimit')),
            warning_percent=self._lte_int(field(traffic, 'warningPercent')),
            enable_payment_day=self._lte_bool(field(traffic, 'enablePaymentDay')),
            payment_day=self._lte_int(field(traffic, 'paymentDay')),
            adjust_statistics=self._lte_int(field(traffic, 'adjustStatistics')),
            sig_level=self._lte_int(field(link, 'signalStrength')),
            rsrp=self._lte_cell_value(cell, 'RSRP', index=1),
            rsrq=self._lte_cell_value(cell, 'RSRQ', index=1),
            # SNR is the firmware integer as reported (no extra scaling).
            snr=self._lte_cell_value(cell, 'SNR', index=1),
            isp_name=field(profile, 'ispName'),
        )

    def get_mesh_nodes(self) -> list[MeshNode]:
        """EasyMesh agents reported by this router (Archer C80 / C24).

        A bare firmware error code (no mesh on this unit) returns ``[]`` and latches
        ``_easymesh`` off so later polls skip the instruction. A successful empty
        agent list still prepends the controller as ``main_router`` (comparable with
        the C6U / SG / AX72 family). Network failures propagate as ``ClientException``.

        The payload has no parent / uplink MAC, so ``parent_macaddr`` stays ``None``.
        """
        if not self._easymesh:
            return []
        try:
            device_list = self._mesh_request_json(RouterConstants.MESH_DEVICE_LIST_REQUEST)
        except ClientException as e:
            if str(e).startswith('Network error'):
                raise
            self._easymesh = False
            return []
        if not isinstance(device_list, list):
            return []
        return self._parse_mesh_nodes(device_list)

    def get_mesh_clients(self) -> list[MeshApClients]:
        """EasyMesh clients grouped by AP (Archer C80 / C24).

        Unlike the C6U / SG family, the device list carries every client inline in
        ``mesh_nclient_list`` per agent, so a single request answers this - no
        per-AP detail round trip. The controller is prepended (LAN MAC from the
        usual data blocks) so the answer matches C6U / MR OneMesh shape; its
        clients are not in this payload, so that entry's ``clients`` stays empty.
        Same latch and network handling as ``get_mesh_nodes()``.
        """
        if not self._easymesh:
            return []
        try:
            device_list = self._mesh_request_json(RouterConstants.MESH_DEVICE_LIST_REQUEST)
        except ClientException as e:
            if str(e).startswith('Network error'):
                raise
            self._easymesh = False
            return []
        if not isinstance(device_list, list):
            return []
        return self._parse_mesh_clients(device_list)

    def _mesh_request_json(self, instruction: str):
        """Read one mesh instruction and parse the JSON behind its status header.

        Data-block reads answer ``id <n>|...`` blocks; the mesh instructions answer
        a bare ``00000\r\n`` status header followed by one raw JSON document.
        Malformed JSON returns ``None`` so callers answer ``[]`` without latching.
        """
        response = self._send_instruction(instruction)
        lines = response.split('\r\n')
        if len(lines) < 2:
            return None
        try:
            return json.loads('\n'.join(lines[1:]))
        except (TypeError, ValueError, json.JSONDecodeError):
            return None

    def _mesh_controller_node(self) -> MeshNode:
        """The router's own ``main_router`` entry, prepended to the agent list."""
        info_request = '0|1,0,0'
        mac_request = '1|1,0,0'
        lan_request = '4|1,0,0'
        blocks = self._return_data_block('#'.join([info_request, mac_request, lan_request]))

        node = MeshNode()
        node.mesh_type = 'easymesh'
        node.role = 'main_router'
        node.status = 'connected'
        model = self._extract_value(blocks.get(info_request) or [], 'modelName ')
        node.model = parse.unquote(model) if model else None
        hardware = self._extract_value(blocks.get(info_request) or [], 'hardVer ')
        node.hardware_version = parse.unquote(hardware) if hardware else None
        mac = self._extract_value(blocks.get(mac_request) or [], 'mac 0 ')
        if mac:
            node._macaddr = get_mac(mac)
        ip = self._extract_value(blocks.get(lan_request) or [], 'ip ')
        if ip:
            node._ipaddr = get_ip(ip)
        return node

    def _parse_mesh_nodes(self, device_list: list) -> list[MeshNode]:
        mesh_nodes: list[MeshNode] = []
        try:
            mesh_nodes.append(self._mesh_controller_node())
        except Exception as e:
            if self._logger:
                self._logger.debug('TplinkRouter - C80 - mesh controller node unavailable: %s', e)
        for item in device_list:
            if not isinstance(item, dict):
                continue
            node = MeshNode()
            node.mesh_type = 'easymesh'
            node.role = 'satellite_router'
            node._macaddr = get_mac(item['mac']) if item.get('mac') else None
            node._ipaddr = get_ip(item['ip']) if item.get('ip') else None
            node.name = parse.unquote(item['name']) if item.get('name') else None
            node.model = item.get('model')
            node.device_type = item.get('device_type')
            node.vendor = item.get('vendor')
            node.location = item.get('location')
            node.status = item.get('status')
            # Firmware vocabulary is bridge_type 'wire' / 'wireless'; the rest of the
            # library speaks connect_type 'wired' / 'wireless'.
            bridge_type = item.get('bridge_type')
            node.connect_type = {'wire': 'wired', 'wireless': 'wireless'}.get(bridge_type, bridge_type)
            # The payload key is signal_strength but the value is a firmware-dependent
            # bar level (observed 1..5), so it lands in signal_level like on the C6U;
            # signal_strength stays reserved for dBm.
            node.signal_level = self._mesh_optional_int(item.get('signal_strength'))
            node.client_num = self._mesh_optional_int(item.get('mesh_nclient_num'))
            # Whether the agent's own web UI is reachable (the C80 web UI uses this to
            # hide the Manage button; observed False on wired Archer C80 satellites).
            web_access = item.get('webAccess')
            node.web_access = None if web_access is None else bool(web_access)
            mesh_nodes.append(node)
        return mesh_nodes

    def _parse_mesh_clients(self, device_list: list) -> list[MeshApClients]:
        aps: list[MeshApClients] = []
        try:
            controller = self._mesh_controller_node()
            ap = MeshApClients()
            # LAN blocks have model, not a UI nickname; use it so the AP has a label.
            ap.name = controller.name or controller.model
            ap._macaddr = controller._macaddr
            aps.append(ap)
        except Exception as e:
            if self._logger:
                self._logger.debug('TplinkRouter - C80 - mesh controller AP unavailable: %s', e)
        for item in device_list:
            if not isinstance(item, dict) or not item.get('mac'):
                continue
            ap = MeshApClients()
            ap.name = parse.unquote(item['name']) if item.get('name') else None
            ap._macaddr = get_mac(item['mac'])
            # Uplink PHY rate as the firmware integer (same field as C6U / MR OneMesh).
            # Wired agents also send link_speed_wire; MeshApClients has no wired field.
            ap.link_speed_24g = self._mesh_optional_int(item.get('link_speed_24g'))
            ap.link_speed_5g = self._mesh_optional_int(item.get('link_speed_5g'))
            for client_item in item.get('mesh_nclient_list') or []:
                if not isinstance(client_item, dict) or not client_item.get('mac'):
                    continue
                client = MeshClient()
                client._macaddr = get_mac(client_item['mac'])
                # Wired agents answer 0.0.0.0 for their own backhaul STA entry.
                if client_item.get('ip') and client_item['ip'] != '0.0.0.0':
                    client._ipaddr = get_ip(client_item['ip'])
                client.hostname = parse.unquote(client_item['name']) if client_item.get('name') else None
                ap.clients.append(client)
            aps.append(ap)
        return aps

    @staticmethod
    def _mesh_optional_int(value) -> int | None:
        try:
            if value is None or (isinstance(value, str) and not value.strip()):
                return None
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
            device_to_add.up_speed = int(device['up'])
            device_to_add.down_speed = int(device['down'])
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
    def _encode_token(encoded_password: str, response: str) -> str:
        response_text = response.text.splitlines()
        auth_info1 = response_text[RouterConstants.AUTH_TOKEN_INDEX1]
        auth_info2 = response_text[RouterConstants.AUTH_TOKEN_INDEX2]

        encoded_token = TplinkC80Router._encrypt_password(encoded_password, auth_info1, auth_info2)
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
        # Error/OK markers (00000, 00006, …) and plaintext data blocks are not ciphertext.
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

    def _extract_value(self, response_list, prefix):
        return next((s.split(prefix, 1)[1] for s in response_list if s.startswith(prefix)), None)

    @staticmethod
    def _ewan_connected_from_status(wan_status: str | None) -> bool | None:
        if wan_status is None:
            return None
        return wan_status == '1'

    @staticmethod
    def _internet_status_from_dns_detect(value: str | None) -> str | None:
        """Map C80 WAN internetDnsDetect ('0'/'1') to Status.internet_status strings."""
        if value == '1':
            return 'connected'
        if value == '0':
            return 'disconnected'
        return None

    def _return_data_block(self, request_text: str) -> dict[str, str]:
        response_text = self._post_data(request_text)
        matches = TplinkC80Router.DATA_REGEX.findall(response_text)
        return {match[0]: match[1].strip().split("\r\n") for match in matches}

    def _parse_last_values_from_block(self, lines: list[str]) -> dict[str, str]:
        values: dict[str, str] = {}
        for line in lines:
            if line == '00000' or line.startswith('id '):
                continue
            key, _, value = line.rpartition(' ')
            key = key.strip()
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

    def request(self, code: int, asyn: int, use_token: bool = False, data: str = None):
        url = f"{self.host}/?code={code}&asyn={asyn}"
        if use_token:
            url += f"&id={self._encryption.token}"
        try:
            response = self._session.post(url, data=data, timeout=self.timeout, verify=self._session.verify)
            # First authorize probe may see a non-2xx challenge; later calls must fail loudly.
            if not (code == 2 and asyn == 1 and use_token is False and data is None):
                response.raise_for_status()
            return response
        except requests.exceptions.RequestException as e:
            self._logger.error(f"Network error: {e}")
            raise ClientException(f"Network error: {str(e)}") from e
