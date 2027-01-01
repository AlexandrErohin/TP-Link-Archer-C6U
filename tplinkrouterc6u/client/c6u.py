from collections import Counter
from hashlib import md5
from macaddress import EUI48
from re import fullmatch, search
from json import loads
from urllib.parse import urlencode
from requests import post, Response
from logging import Logger
from urllib.parse import parse_qsl, quote
from json import dumps
from tplinkrouterc6u.common.helper import get_ip, get_ipv6, get_mac
from tplinkrouterc6u.common.encryption import EncryptionWrapper
from tplinkrouterc6u.common.package_enum import Connection, VPN, VpnClientServerProtocol
from tplinkrouterc6u.common.dataclass import (
    Firmware,
    Status,
    Device,
    MeshNode,
    MeshApClients,
    MeshClient,
    IPv4Reservation,
    IPv4ReservationsInfo,
    IPv4DHCPLease,
    IPv4PortForward,
    IPv4Status,
    IPv6Status,
    VPNStatus,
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
    RebootSchedule,
    AutoUpgrade,
)
from tplinkrouterc6u.common.exception import ClientException, ClientError, SessionExpired
from tplinkrouterc6u.client_abstract import AbstractRouter
from abc import abstractmethod


class TplinkRequest:
    def request(self, path: str, data: str, ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
        if self._logged is False:
            raise Exception('Not authorised')
        url = '{}/cgi-bin/luci/;stok={}/{}'.format(self.host, self._stok, path)

        response = post(
            url,
            data=self._prepare_data(data),
            headers=self._headers_request,
            cookies={'sysauth': self._sysauth},
            timeout=self.timeout,
            verify=self._verify_ssl,
        )

        if ignore_response:
            return None

        data = response.text
        error = ''
        parsed = None
        decrypted = None
        try:
            data = response.json()
            parsed = data
            if 'data' not in data:
                # Plain LuCI error answers (e.g. C5400X) are JSON with success/errorcode
                # and no data block. Report that errorcode instead of "didn't respond with JSON"
                # (issue #159). With ignore_errors, return any other answer as-is: expiry still
                # raises, because callers re-login only on SessionExpired.
                if self._is_session_expired(data):
                    self._raise_session_expired(path, data)
                if ignore_errors:
                    return data
                if isinstance(data, dict) and (
                        data.get('errorcode') not in (None, 0, '0')
                        or data.get('success') is False):
                    pass  # fall through to ClientError with the response below
                else:
                    raise Exception("Router didn't respond with JSON")
            else:
                decrypted = self._decrypt_response(data)
                data = decrypted

                if self._is_valid_response(data):
                    self._remember_envelope(data)
                    return data.get(self._data_block)
                # The raw envelope counts too: an encrypted expiry with "data": "" decrypts to {}.
                elif (self._is_session_expired(data)
                      or self._is_session_expired(parsed)):
                    self._raise_session_expired(path, data if data else parsed)
                elif ignore_errors:
                    # Empty "data" decrypts to {}: for an error envelope return it raw so the
                    # caller still sees its success / errorcode; anything else stays {}.
                    if not data and isinstance(parsed, dict) and (
                            parsed.get('success') is False
                            or parsed.get('errorcode') not in (None, 0, '0')):
                        return parsed
                    return data
        except SessionExpired:
            raise
        except Exception as e:
            error = ('TplinkRouter - {} - An unknown response - {}; Request {} - Response {}'
                     .format(self.__class__.__name__, e, path, data))
            if getattr(self, '_encryption', None):
                try:
                    error += ' Decrypted response - {}'.format(
                        self._encryption.aes_decrypt(response.text))
                except Exception:
                    pass
            # Decrypt can fail on a plaintext expiry envelope that still has no usable data block.
            if (self._is_session_expired(parsed)
                    or self._is_session_expired(decrypted)):
                self._raise_session_expired(path, parsed if parsed is not None else data)
        error = ('TplinkRouter - {} - Response with error; Request {} - Response {}'
                 .format(self.__class__.__name__, path, data)) if not error else error
        if self._logger:
            self._logger.debug(error)
        raise ClientError(error)

    @staticmethod
    def _is_session_expired(payload) -> bool:
        """True when the router reports ``errorcode=timeout`` (session expiry).

        Nested ``data.errorcode`` counts only when the top-level code is absent.
        Callers must use this only after a failed response: a successful envelope
        with a nested timeout field is ordinary data.
        """
        if not isinstance(payload, dict):
            return False
        code = payload.get('errorcode')
        if code is None and isinstance(payload.get('data'), dict):
            code = payload['data'].get('errorcode')
        return code == 'timeout'

    def _raise_session_expired(self, path: str, response) -> None:
        message = ('TplinkRouter - {} - Session expired; Request {} - Response {}'
                   .format(self.__class__.__name__, path, response))
        if self._logger:
            self._logger.debug(message)
        raise SessionExpired(message)

    def _is_valid_response(self, data: dict) -> bool:
        return 'success' in data and data['success'] and self._data_block in data

    def _remember_envelope(self, data: dict) -> None:
        """Keep the ``others`` block of the last valid response.

        ``request()`` returns only the ``data`` block, but some forms put table
        metadata next to it (e.g. ``{"others": {"max_rules": 64}}`` on the DHCP
        reservation load). Methods that need it read ``_last_response_others``
        right after their request.
        """
        others = data.get('others') if isinstance(data, dict) else None
        self._last_response_others = others if isinstance(others, dict) else None

    def _prepare_data(self, data: str):
        return data

    def _decrypt_response(self, data: dict) -> dict:
        return data


class TplinkEncryption(TplinkRequest):
    def __init__(self, host: str, password: str, username: str = 'admin', logger: Logger = None,
                 verify_ssl: bool = True, timeout: int = 30) -> None:
        super().__init__(host, password, username, logger, verify_ssl, timeout)
        self._stok = ''
        self._logged = False
        self._sysauth = None
        self._data_block = 'data'
        # Do not replace headers already set by a cooperative base in the MRO
        # (e.g. TplinkBaseRouter via TplinkRouterJson). Clearing them dropped
        # Referer / Origin / Content-Type and caused HTTP 403 with an empty body
        # on Mercusys MR60X and similar classic LuCI firmwares
        # (HA #460 / #410).
        if not getattr(self, '_headers_request', None):
            self._headers_request = {}
        if not getattr(self, '_headers_login', None):
            self._headers_login = {}
        self.nn = ''
        self.ee = ''
        self._seq = ''
        self._pwdNN = ''
        self._pwdEE = ''
        self._encryption = EncryptionWrapper()

    # Classic LuCI historically retries the login once after a malformed or
    # 403 response. Passive detection (TplinkRouterProvider.get_client_safe)
    # turns this off so a failed login never triggers a second try.
    _retry_login_on_403 = True

    def supports(self) -> bool:
        if len(self.password) > 125:
            return False

        try:
            self._request_pwd()
            return True
        except Exception:
            # Transport failures from login?form=keys, including a malformed
            # status line, mean this LuCI probe did not match.
            return False

    def authorize(self) -> None:
        if self._pwdNN == '':
            self._request_pwd()

        if self._seq == '':
            self._request_seq()

        response = self._try_login()

        is_valid_json = False
        try:
            response.json()
            is_valid_json = True
        except BaseException:
            """Ignore"""

        if is_valid_json is False or response.status_code == 403:
            self._logged = False
            if self._retry_login_on_403:
                self._request_pwd()
                self._request_seq()
                response = self._try_login()

        data = response.text
        try:
            data = response.json()
            data = self._decrypt_response(data)

            self._stok = data[self._data_block]['stok']
            regex_result = search(
                'sysauth=(.*);', response.headers['set-cookie'])
            self._sysauth = regex_result.group(1)
            self._logged = True

        except Exception as e:
            error = ("TplinkRouter - {} - Cannot authorize! Error - {}; Response - {}"
                     .format(self.__class__.__name__, e, data))
            if self._logger:
                self._logger.debug(error)
            raise ClientException(error)

    def _request_pwd(self) -> None:
        url = '{}/cgi-bin/luci/;stok=/login?form=keys'.format(self.host)

        response = post(
            url, params={'operation': 'read'},
            timeout=self.timeout,
            verify=self._verify_ssl,
        )

        try:
            data = response.json()

            args = data[self._data_block]['password']

            self._pwdNN = args[0]
            self._pwdEE = args[1]

        except Exception as e:
            error = ('TplinkRouter - {} - Unknown error for pwd! Error - {}; Response - {}'
                     .format(self.__class__.__name__, e, response.text))
            if self._logger:
                self._logger.debug(error)
            raise ClientException(error)

    def _request_seq(self) -> None:
        url = '{}/cgi-bin/luci/;stok=/login?form=auth'.format(self.host)

        response = post(
            url,
            params={'operation': 'read'},
            timeout=self.timeout,
            verify=self._verify_ssl,
        )

        try:
            data = response.json()

            self._seq = data[self._data_block]['seq']
            args = data[self._data_block]['key']

            self.nn = args[0]
            self.ee = args[1]

        except Exception as e:
            error = ('TplinkRouter - {} - Unknown error for seq! Error - {}; Response - {}'
                     .format(self.__class__.__name__, e, response.text))
            if self._logger:
                self._logger.debug(error)
            raise ClientException(error)

    def _try_login(self) -> Response:
        url = '{}/cgi-bin/luci/;stok=/login?form=login'.format(self.host)

        crypted_pwd = self._encryption.rsa_encrypt(self.password, self._pwdNN, self._pwdEE)

        body = self._prepare_data(self._get_login_data(crypted_pwd))

        return post(
            url,
            data=body,
            headers=self._headers_login,
            timeout=self.timeout,
            verify=self._verify_ssl,
        )

    @staticmethod
    def _get_login_data(crypted_pwd: str) -> str:
        return 'operation=login&password={}&confirm=true'.format(crypted_pwd)

    def _prepare_data(self, data: str) -> dict:
        encrypted_data = self._encryption.aes_encrypt(data)
        data_len = len(encrypted_data)
        hash = md5((self.username + self.password).encode()).hexdigest()

        sign = self._encryption.get_signature(int(self._seq) + data_len,
                                              True if self._logged is False else False,
                                              hash, self.nn, self.ee)

        return {'sign': sign, 'data': encrypted_data}

    def _decrypt_response(self, data: dict) -> dict:
        if not data.get('data'):
            return {}
        return loads(self._encryption.aes_decrypt(data['data']))


class TplinkBaseRouter(AbstractRouter, TplinkRequest):
    def __init__(self, host: str, password: str, username: str = 'admin', logger: Logger = None,
                 verify_ssl: bool = True, timeout: int = 30) -> None:
        super().__init__(host, password, username, logger, verify_ssl, timeout)

        self._stok = ''
        self._logged = False
        self._sysauth = None
        self._data_block = 'data'
        # Sibling metadata from the last valid request() envelope (e.g. others.max_rules).
        # Only meaningful immediately after that request; loaders clear it first.
        self._last_response_others = None
        self._smart_network = True
        self._wan_ipv4_dynamic = True
        self._internet_status = True
        # None until the first probe, then True for supported or False to skip.
        self._easymesh: bool | None = None
        # AXE75 firmware omits get_mesh_device_list_all and lists satellites with
        # mesh_sclient_list_all. None until that fallback is probed.
        self._easymesh_sclient_list: bool | None = None
        self._onemesh: bool | None = None
        # None until a vpn_user_list write succeeds, then 'flat' or 'envelope'.
        # BE550 accepts the flat fields; some firmwares still want the LuCI old/new envelope.
        self._vpn_client_device_format: str | None = None
        self._perf_status = True
        self._url_firmware = 'admin/firmware?form=upgrade&operation=read'
        self._url_ipv4_reservations = 'admin/dhcps?form=reservation&operation=load'
        self._url_ipv4_dhcp_leases = 'admin/dhcps?form=client&operation=load'
        self._url_ipv4_dhcps = 'admin/dhcps?form=setting&operation=read'
        self._url_ipv4_dhcps_write = 'admin/dhcps?form=setting&operation=write'
        self._url_ipv4_port_forwards = 'admin/nat?form=vs&operation=load'
        self._url_wan_ipv4_dynamic = 'admin/network?form=wan_ipv4_dynamic'
        self._url_internet_status = 'admin/status?form=internet'
        self._url_smart_network = 'admin/smart_network?form=game_accelerator&operation=loadDevice'
        self._url_easymesh_device_list = 'admin/easymesh_network?form=get_mesh_device_list_all&operation=read'
        self._url_easymesh_sclient_list = 'admin/easymesh_network?form=mesh_sclient_list_all&operation=read'
        self._url_easymesh_sclient_detail = 'admin/easymesh_network?form=mesh_sclient_detail&operation=read'
        self._url_easymesh_device_manage = 'admin/easymesh_network?form=available_mesh_device_manage'
        self._url_onemesh_topology = 'admin/onemesh_network?form=mesh_topology&operation=read'
        self._url_openvpn = 'admin/openvpn?form=config&operation=read'
        self._url_pptpd = 'admin/pptpd?form=config&operation=read'
        self._url_vpnconn_openvpn = 'admin/vpnconn?form=config&operation=list&vpntype=openvpn'
        self._url_vpnconn_pptpd = 'admin/vpnconn?form=config&operation=list&vpntype=pptp'
        self._url_vpn_client_enable = 'admin/vpn?form=enable'
        self._url_vpn_client_server = 'admin/vpn?form=server'
        self._url_vpn_client_user_list = 'admin/vpn?form=vpn_user_list'
        self._url_access_control_enable = 'admin/access_control?form=enable'
        self._url_access_control_mode = 'admin/access_control?form=mode'
        self._url_access_control_black_list = 'admin/access_control?form=black_list'
        self._url_qos = 'admin/smart_network?form=qos'
        self._url_administration_remote = 'admin/administration?form=remote'
        self._url_administration_https = 'admin/administration?form=https'
        self._url_nat_dmz = 'admin/nat?form=dmz'
        self._url_security_firewall = 'admin/security_settings?form=new_enable'
        self._url_upnp_enable = 'admin/upnp?form=enable'
        self._url_upnp_service = 'admin/upnp?form=service'
        # No ``operation`` in the URL: TplinkRouterJson keeps a URL value over the body one,
        # so a write sent to ``...&operation=read`` would silently become a read.
        self._url_device_isolation_enable = 'admin/iot_security?form=enable'
        self._url_device_isolation_list = 'admin/iot_security?form=isolated_list'
        self._url_led = 'admin/ledgeneral?form=setting'
        self._url_led_night_mode = 'admin/ledpm?form=setting'
        self._url_reboot_schedule = 'admin/reboot?form=set'
        self._url_auto_upgrade = 'admin/firmware?form=auto_upgrade'
        self._url_parental_owner_list = 'admin/smart_network?form=patrol_owner_list'
        self._url_parental_owner_block = 'admin/smart_network?form=patrol_owner_block'
        referer = '{}/webpages/index.html'.format(self.host)
        self._headers_request = {'Referer': referer, 'Origin': self.host}
        self._headers_login = {'Referer': referer, 'Content-Type': 'application/x-www-form-urlencoded'}

    @abstractmethod
    def authorize(self) -> bool:
        pass

    _WIFI_FORM_NAMES = {
        Connection.HOST_2G: 'wireless_2g',
        Connection.HOST_5G: 'wireless_5g',
        Connection.HOST_6G: 'wireless_6g',
        Connection.GUEST_2G: 'guest_2g',
        Connection.GUEST_5G: 'guest_5g',
        Connection.GUEST_6G: 'guest_6g',
        Connection.IOT_2G: 'iot_2g',
        Connection.IOT_5G: 'iot_5g',
        Connection.IOT_6G: 'iot_6g',
    }

    def _wifi_write_prefixed(self) -> bool:
        # Most LuCI firmwares expect wireless_2g_ssid-style keys when writing more than enable.
        # C5400X (and C1200 via inheritance) needs bare keys so enable is not duplicated in URL+body.
        return True

    def set_wifi(self, wifi: Connection, enable: bool = None, ssid: str = None, hidden: str = None,
                 encryption: str = None, psk_version: str = None, psk_cipher: str = None, psk_key: str = None,
                 hwmode: str = None, htmode: str = None, channel: int = None, txpower: str = None,
                 disabled_all: str = None, portal_password: str = None) -> None:
        value = self._WIFI_FORM_NAMES.get(wifi)
        if not value:
            raise ValueError(f"Invalid Wi-Fi connection type: {wifi}")

        if all(v is None for v in [enable, ssid, hidden, encryption, psk_version, psk_cipher, psk_key, hwmode,
                                   htmode, channel, txpower, disabled_all, portal_password]):
            raise ValueError("At least one wireless setting must be provided")

        data = "operation=write"
        enable_only = all(v is None for v in [ssid, hidden, encryption, psk_version, psk_cipher, psk_key, hwmode,
                                              htmode, channel, txpower, disabled_all, portal_password])
        # Backward compatibility: enable-only writes stay unprefixed on base LuCI clients
        use_prefix = self._wifi_write_prefixed() and not enable_only

        def key(name: str) -> str:
            return f'{value}_{name}' if use_prefix else name

        if enable is not None:
            data += f"&{key('enable')}={'on' if enable else 'off'}"
        if ssid is not None:
            data += f"&{key('ssid')}={ssid}"
        if hidden is not None:
            data += f"&{key('hidden')}={hidden}"
        if encryption is not None:
            data += f"&{key('encryption')}={encryption}"
        if psk_version is not None:
            data += f"&{key('psk_version')}={psk_version}"
        if psk_cipher is not None:
            data += f"&{key('psk_cipher')}={psk_cipher}"
        if psk_key is not None:
            data += f"&{key('psk_key')}={psk_key}"
        if hwmode is not None:
            data += f"&{key('hwmode')}={hwmode}"
        if htmode is not None:
            data += f"&{key('htmode')}={htmode}"
        if channel is not None:
            data += f"&{key('channel')}={channel}"
        if txpower is not None:
            data += f"&{key('txpower')}={txpower}"
        if disabled_all is not None:
            data += f"&{key('disabled_all')}={disabled_all}"
        if portal_password is not None:
            data += f"&{key('portal_password')}={portal_password}"

        self.request(f"admin/wireless?form={value}", data)

    def get_wifi(self, wifi: Connection) -> WifiStatus:
        value = self._WIFI_FORM_NAMES.get(wifi)
        if not value:
            raise ValueError(f"Invalid Wi-Fi connection type: {wifi}")

        data = self.request(f'admin/wireless?form={value}', 'operation=read')
        status = WifiStatus()

        def get_v(key):
            return data.get(f'{value}_{key}', data.get(key))

        status.enable = self._str2bool(get_v('enable'))
        status.ssid = get_v('ssid')
        status.hidden = self._str2bool(get_v('hidden'))
        status.encryption = get_v('encryption')
        status.psk_key = get_v('psk_key')
        status.portal_enable = self._str2bool(get_v('portal_enable'))
        status.portal_password = get_v('portal_password')
        try:
            status.channel = int(get_v('channel'))
        except (TypeError, ValueError):
            status.channel = None

        return status

    def reboot(self) -> None:
        self.request('admin/system?form=reboot', 'operation=write', True)

    def reboot_mesh_node(self, mac: str) -> None:
        """Reboot one EasyMesh node through the main router, as the web UI's mesh page does.

        ``mac`` is the node's MAC in any common notation, e.g. ``MeshNode.macaddr`` from
        ``get_mesh_nodes()``. The web UI shows a reboot action when the node reports
        ``support_reboot`` (newer firmware); this method sends the form for any valid MAC.
        Use ``reboot()`` for the main router itself. Raises ``ValueError`` for an invalid MAC.
        """
        self.request(self._url_easymesh_device_manage,
                     urlencode({'operation': 'reboot', 'mac': str(EUI48(mac))}))

    def logout(self) -> None:
        self.request('admin/system?form=logout', 'operation=write', True)
        self._stok = ''
        self._sysauth = ''
        self._logged = False

    def get_firmware(self) -> Firmware:
        data = self.request(self._url_firmware, 'operation=read')
        firmware = Firmware(data.get('hardware_version', ''), data.get('model', ''), data.get('firmware_version', ''))

        return firmware

    def _status_conn_type(self, data: dict) -> str | None:
        return data.get('conn_type')

    def get_status(self) -> Status:
        data = self.request('admin/status?form=all&operation=read', 'operation=read')

        status = Status()
        status._wan_macaddr = get_mac(data['wan_macaddr']) if 'wan_macaddr' in data and data['wan_macaddr'] else None
        status._lan_macaddr = get_mac(data['lan_macaddr'])
        status._wan_ipv4_addr = get_ip(data['wan_ipv4_ipaddr']) if 'wan_ipv4_ipaddr' in data else None
        status._lan_ipv4_addr = get_ip(data['lan_ipv4_ipaddr']) if 'lan_ipv4_ipaddr' in data else None
        status._wan_ipv4_gateway = get_ip(data['wan_ipv4_gateway']) if 'wan_ipv4_gateway' in data else None
        raw = data.get('wan_ipv4_uptime')
        status.wan_ipv4_uptime = int(raw) if raw is not None and str(raw).isdigit() else None
        status.wan_ipv6_enabled = self._str2bool(data.get('wan_ipv6_enable', ''))
        status._wan_ipv6_addr = get_ipv6(data.get('wan_ipv6_ip6addr', '::').split('/')[0])
        status.lan_ipv4_dhcp_enable = self._str2bool(data.get('lan_ipv4_dhcp_enable'))
        status.mem_usage = data.get('mem_usage')
        status.cpu_usage = data.get('cpu_usage')
        status.conn_type = self._status_conn_type(data)
        status.wired_total = len(data.get('access_devices_wired', []))
        status.wifi_clients_total = len(data.get('access_devices_wireless_host', []))
        status.guest_clients_total = len(data.get('access_devices_wireless_guest', []))
        status.guest_2g_enable = self._str2bool(data.get('guest_2g_enable'))
        status.guest_5g_enable = self._str2bool(data.get('guest_5g_enable'))
        status.guest_5g_2_enable = self._str2bool(data.get('guest_5g_2_enable'))
        status.guest_6g_enable = self._str2bool(data.get('guest_6g_enable'))
        status.iot_2g_enable = self._str2bool(data.get('iot_2g_enable'))
        status.iot_5g_enable = self._str2bool(data.get('iot_5g_enable'))
        status.iot_6g_enable = self._str2bool(data.get('iot_6g_enable'))
        status.wifi_2g_enable = self._str2bool(data.get('wireless_2g_enable'))
        status.wifi_5g_enable = self._str2bool(data.get('wireless_5g_enable'))
        status.wifi_5g_2_enable = self._str2bool(data.get('wireless_5g_2_enable'))
        status.wifi_6g_enable = self._str2bool(data.get('wireless_6g_enable'))
        status.wifi_mlo_2g_enable = self._str2bool(data.get('mlo_host_2g_enable'))
        status.wifi_mlo_5g_enable = self._str2bool(data.get('mlo_host_5g_enable'))
        status.wifi_mlo_6g_enable = self._str2bool(data.get('mlo_host_6g_enable'))

        if (status.mem_usage is None or status.cpu_usage is None) and self._perf_status:
            try:
                performance = self.request('admin/status?form=perf&operation=read', 'operation=read')
                status.mem_usage = performance.get('mem_usage')
                status.cpu_usage = performance.get('cpu_usage')
            except BaseException:
                self._perf_status = False

        devices = {}

        def _add_device(conn: Connection, item: dict) -> None:
            mac_key = str(get_mac(item.get('macaddr', '00:00:00:00:00:00')))
            devices[mac_key] = Device(conn, get_mac(item.get('macaddr', '00:00:00:00:00:00')),
                                      get_ip(item['ipaddr']),
                                      item['hostname'])

        for item in data.get('access_devices_wired', []):
            type = self._map_wire_type(item.get('wire_type'))
            _add_device(type, item)

        for item in data.get('access_devices_wireless_host', []):
            type = self._map_wire_type(item.get('wire_type'))
            _add_device(type, item)

        for item in data.get('access_devices_wireless_guest', []):
            type = self._map_wire_type(item.get('wire_type'), False)
            _add_device(type, item)

        smart_network = None
        if self._smart_network:
            try:
                smart_network = self.request(self._url_smart_network, 'operation=loadDevice')
            except Exception:
                self._smart_network = False

        if smart_network:
            for item in smart_network:
                mac = item.get('mac')
                if not mac:
                    continue
                mac_key = str(get_mac(mac))

                if mac_key not in devices:
                    # History-only rows after disconnect often keep onlineTime 0 (AX23 / HA #106 class).
                    # Skip them so get_status().devices does not revive a departed client as active.
                    # A brand-new smart-only client may also briefly report 0 and appear on the next poll.
                    online_time = item.get('onlineTime', item.get('online_time'))
                    if online_time in (0, 0.0, '0', '0.0'):
                        continue
                    conn = self._map_wire_type(item.get('deviceTag'), not item.get('isGuest'))
                    devices[mac_key] = Device(conn, get_mac(mac),
                                              get_ip(item.get('ip', '0.0.0.0')), item.get('deviceName', ''))
                    # Clients only present in game_accelerator (e.g. MLO / 6G on GE800)
                    # are absent from access_devices_*; count them here like IoT.
                    if conn.is_iot():
                        if status.iot_clients_total is None:
                            status.iot_clients_total = 0
                        status.iot_clients_total += 1
                    elif conn.is_host_wifi():
                        status.wifi_clients_total += 1
                    elif conn.is_guest_wifi():
                        status.guest_clients_total += 1

                device = devices[mac_key]
                device.down_speed = item.get('downloadSpeed', item.get('downSpeed'))
                device.up_speed = item.get('uploadSpeed', item.get('upSpeed'))
                device.tx_rate = item.get('txrate', item.get('txRate'))
                device.rx_rate = item.get('rxrate', item.get('rxRate'))
                device.online_time = item.get('onlineTime', item.get('online_time'))
                # Primary-list clients can linger after disconnect (e.g. wired via AP on
                # AX53) while game_accelerator already reports onlineTime 0. Mark them
                # inactive so HA device trackers go not_home (HA #449).
                if device.online_time in (0, 0.0, '0', '0.0'):
                    device.active = False
                device.traffic_usage = item.get('trafficUsage', item.get('trafficUsed'))
                device.signal = int(item.get('signal')) if item.get('signal') else None

        try:
            wireless_stats = self.request('admin/wireless?form=statistics', 'operation=load')
            mlo_active = bool(
                status.wifi_mlo_2g_enable or status.wifi_mlo_5g_enable or status.wifi_mlo_6g_enable
                or any(device.type == Connection.HOST_MLO for device in devices.values()))
            for item in wireless_stats:
                mac_key = str(get_mac(item['mac']))
                if mac_key not in devices:
                    conn = self._map_wire_type(item.get('type'))
                    # BE-series MLO secondary radio links (HA #416): randomized locally administered
                    # MAC, no IP/hostname, unmapped type — skip so they do not inflate
                    # wifi_clients_total or spawn dead device_tracker entities on each reconnect.
                    # Manufacturer-OUI UNKNOWN rows (e.g. a stale IoT lease) are kept.
                    if (conn == Connection.UNKNOWN and mlo_active
                            and self._is_locally_administered_mac(mac_key)):
                        continue
                    status.wifi_clients_total += 1
                    devices[mac_key] = Device(conn, get_mac(item['mac']), get_ip('0.0.0.0'), '')
                devices[mac_key].packets_sent = item.get('txpkts')
                devices[mac_key].packets_received = item.get('rxpkts')
        except Exception:
            # Disabled Wi-Fi makes the statistics form fail; keep the rest of the status.
            pass

        if self._wan_ipv4_dynamic and data.get('wan_ipv4_conntype') == 'dhcp':
            try:
                wan_ipv4_dyn_response = self.request(
                    f'{self._url_wan_ipv4_dynamic}&operation=read', 'operation=read')
                if wan_ipv4_dyn_response:
                    status.ewan_connected = wan_ipv4_dyn_response.get('conn_status') == 'connected'
                else:
                    self._wan_ipv4_dynamic = False
            except Exception:
                self._wan_ipv4_dynamic = False

        # Latch off after the first miss so unsupported firmware is not probed every poll.
        if self._internet_status:
            try:
                internet_response = self.request(self._url_internet_status, 'operation=read')
                if internet_response:
                    status.internet_status = internet_response.get('internet_status')
                else:
                    self._internet_status = False
            except Exception:
                self._internet_status = False

        status.devices = list(devices.values())
        status.clients_total = (status.wired_total + status.wifi_clients_total + status.guest_clients_total
                                + (status.iot_clients_total or 0))

        return status

    def _mesh_topology(self, easy, one):
        # Repeated probes of unsupported forms can freeze some routers. After
        # a successful probe, report errors and let the next scan try again.
        data = self._load_easymesh()
        if data is not None:
            return easy(data)

        if self._onemesh is not False:
            try:
                data = self.request(self._url_onemesh_topology, 'operation=read')
            except SessionExpired:
                raise
            except Exception:
                if self._onemesh:
                    raise
                self._onemesh = False
            else:
                self._onemesh = True
                return one(data) if data else []
        return []

    def _load_easymesh(self):
        """Return EasyMesh device rows, or None when both EasyMesh forms are absent.

        ``get_mesh_device_list_all`` stays the first probe. Some firmware, including
        Archer AXE75, answers that form with ``no such callback`` and lists only
        satellites on ``mesh_sclient_list_all``. A successful empty primary list
        still means EasyMesh and skips the fallback.
        """
        if self._easymesh is False:
            return None

        if self._easymesh_sclient_list is True:
            data = self.request(self._url_easymesh_sclient_list, 'operation=read')
            rows = self._easymesh_rows_from_sclient_list(data)
            # Known support must not fall through to OneMesh on a later odd payload.
            return rows if rows is not None else []

        if self._easymesh is True:
            return self.request(self._url_easymesh_device_list, 'operation=read')

        try:
            data = self.request(self._url_easymesh_device_list, 'operation=read')
        except SessionExpired:
            raise
        except Exception:
            pass
        else:
            self._easymesh = True
            return data

        if self._easymesh_sclient_list is not False:
            try:
                data = self.request(self._url_easymesh_sclient_list, 'operation=read')
            except SessionExpired:
                raise
            except Exception:
                self._easymesh_sclient_list = False
            else:
                rows = self._easymesh_rows_from_sclient_list(data)
                if rows is not None:
                    self._easymesh = True
                    self._easymesh_sclient_list = True
                    return rows
                self._easymesh_sclient_list = False

        self._easymesh = False
        return None

    @staticmethod
    def _mesh_text(value):
        if not isinstance(value, str):
            return value
        value = value.strip()
        return value or None

    def _read_mesh_topology_payload(self):
        data = self.request(self._url_onemesh_topology, 'operation=read')
        return data if isinstance(data, dict) else None

    def _easymesh_rows_from_sclient_list(self, data):
        """Turn a satellite-only EasyMesh list into the device-list shape.

        The fallback form omits the controller, ``role`` and ``parent_mac``.
        Controller identity comes from ``mesh_topology``, which this firmware
        still answers. A topology miss leaves the satellites in the result.
        """
        if not isinstance(data, list):
            return None

        rows = []
        main_mac = None
        try:
            topology = self._read_mesh_topology_payload()
        except SessionExpired:
            raise
        except Exception:
            topology = None
        if topology:
            main_mac = self._mesh_text(topology.get('mac'))
            if main_mac:
                rows.append({
                    'mac': main_mac,
                    'ip': self._mesh_text(topology.get('ip')),
                    'name': self._mesh_text(topology.get('name')),
                    'model': self._mesh_text(topology.get('model')),
                    'role': 'main_router',
                    'device_type': topology.get('device_type'),
                    'client_num': topology.get('mesh_nclient_num'),
                })

        main_key = str(get_mac(main_mac)) if main_mac else None
        for item in data:
            if not isinstance(item, dict):
                continue
            mac = self._mesh_text(item.get('mac'))
            if not mac:
                continue
            if main_key and str(get_mac(mac)) == main_key:
                continue
            row = dict(item)
            row['mac'] = mac
            row['ip'] = self._mesh_text(item.get('ip'))
            row['name'] = self._mesh_text(item.get('name'))
            if not row.get('role'):
                row['role'] = 'satellite_router'
            if not row.get('mesh_type'):
                row['mesh_type'] = 'easymesh'
            rows.append(row)
        return rows

    def get_mesh_nodes(self) -> list[MeshNode]:
        """Return nodes reported by the main EasyMesh or OneMesh router.

        The first failed probe of a form returns ``[]`` and latches that form off
        until a new client is created, so unsupported routers are not re-probed.
        After a successful probe, later scan errors are raised to the caller.
        ``SessionExpired`` never latches support. A successful empty EasyMesh
        list does not fall through to OneMesh. When ``get_mesh_device_list_all``
        is missing, ``mesh_sclient_list_all`` is tried before OneMesh.
        """
        return self._mesh_topology(self._parse_easymesh_nodes, self._parse_onemesh_nodes)

    def get_mesh_clients(self) -> list[MeshApClients]:
        """Return mesh APs with the clients reported by each.

        EasyMesh uses ``mesh_sclient_detail`` per AP; OneMesh returns nodes and
        clients in one ``mesh_topology`` payload. Discovery uses the same latches
        as ``get_mesh_nodes``: the first failed probe disables that form until a
        new client, and after known support scan errors propagate. A failed
        per-AP detail request skips that AP; ``SessionExpired`` is raised.
        A successful empty EasyMesh list does not fall through to OneMesh.
        On the ``mesh_sclient_list_all`` fallback, a missing controller detail
        is filled from ``mesh_topology``.
        """
        return self._mesh_topology(self._parse_easymesh_clients, self._parse_onemesh_clients)

    @staticmethod
    def _mesh_optional_int(value) -> int | None:
        try:
            if value is None or (isinstance(value, str) and not value.strip()):
                return None
            return int(value)
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _mesh_item_list(value) -> list:
        return value if isinstance(value, list) else []

    def _parse_easymesh_nodes(self, data) -> list[MeshNode]:
        mesh_nodes = []
        for item in self._mesh_item_list(data):
            mesh_node = MeshNode()
            mesh_node._macaddr = get_mac(item['mac']) if item.get('mac') else None
            mesh_node._ipaddr = get_ip(item['ip']) if item.get('ip') else None
            mesh_node._parent_macaddr = get_mac(item['parent_mac']) if item.get('parent_mac') else None
            mesh_node.name = item.get('name')
            mesh_node.model = item.get('model')
            mesh_node.role = item.get('role')
            mesh_node.status = item.get('status')
            mesh_node.device_type = item.get('device_type')
            mesh_node.vendor = item.get('vendor')
            mesh_node.location = item.get('location')
            # Firmware may send 'wire'; library vocabulary is 'wired' / 'wireless' (same as C80).
            connect_type = item.get('connect_type')
            mesh_node.connect_type = {'wire': 'wired', 'wireless': 'wireless'}.get(
                connect_type, connect_type)
            mesh_node.mesh_type = item.get('mesh_type')
            mesh_node.client_num = self._mesh_optional_int(item.get('client_num'))
            # The payload key is signal_strength but the value is a firmware-dependent bar
            # level (observed 1..3 on BE, up to 5 on AX), so it lands in signal_level;
            # signal_strength stays reserved for dBm. Absent on the main router, which has
            # no uplink of its own, and on older AX firmware that omits the key.
            mesh_node.signal_level = self._mesh_optional_int(item.get('signal_strength'))
            support_reboot = item.get('support_reboot')
            mesh_node.support_reboot = None if support_reboot is None else bool(support_reboot)
            mesh_nodes.append(mesh_node)
        return mesh_nodes

    def _parse_onemesh_nodes(self, data: dict) -> list[MeshNode]:
        # Only fields also present on EasyMesh device-list rows; richer radio metrics
        # come from get_mesh_clients().
        mesh_nodes = []
        main = MeshNode()
        main._macaddr = get_mac(data['mac']) if data.get('mac') else None
        main._ipaddr = get_ip(data['ip']) if data.get('ip') else None
        main.name = data.get('name')
        main.model = data.get('model')
        main.role = 'main_router'
        main.device_type = data.get('device_type')
        main.mesh_type = 'onemesh'
        main.client_num = self._mesh_optional_int(data.get('mesh_nclient_num'))
        mesh_nodes.append(main)

        for item in self._mesh_item_list(data.get('mesh_sclient_list')):
            if not isinstance(item, dict):
                continue
            mesh_node = MeshNode()
            mesh_node._macaddr = get_mac(item['mac']) if item.get('mac') else None
            mesh_node._ipaddr = get_ip(item['ip']) if item.get('ip') else None
            if main._macaddr is not None:
                mesh_node._parent_macaddr = main._macaddr
            mesh_node.name = item.get('name')
            mesh_node.model = item.get('model')
            mesh_node.role = 'extender'
            mesh_node.status = item.get('status')
            mesh_node.device_type = item.get('device_type')
            mesh_node.mesh_type = 'onemesh'
            mesh_node.client_num = self._mesh_optional_int(item.get('mesh_nclient_num'))
            mesh_node.signal_level = self._mesh_optional_int(item.get('signal_strength'))
            mesh_nodes.append(mesh_node)
        return mesh_nodes

    def _parse_easymesh_clients(self, easymesh_device_list) -> list[MeshApClients]:
        mesh_sclient_data: list[MeshApClients] = []
        for ap in self._mesh_item_list(easymesh_device_list):
            ap_mac = ap.get('mac')
            if not ap_mac:
                continue
            try:
                sclient_detail = self._request_easymesh_sclient_detail(ap_mac)
            except SessionExpired:
                raise
            except Exception:
                sclient_detail = None
            # The satellite list omits the controller. Its detail form was not
            # confirmed on AXE75, while mesh_topology already lists those clients.
            if not sclient_detail and self._easymesh_sclient_list and ap.get('role') == 'main_router':
                sclient_detail = self._controller_clients_from_topology()
            if not sclient_detail:
                continue

            clients: list[MeshClient] = []
            for nclient in self._mesh_item_list(sclient_detail.get('mesh_nclient_list')):
                if not isinstance(nclient, dict) or not nclient.get('mac'):
                    continue
                client = MeshClient()
                client._macaddr = get_mac(nclient['mac'])
                if nclient.get('ip'):
                    client._ipaddr = get_ip(nclient['ip'])
                client.hostname = nclient.get('name')
                client.connection_type = nclient.get('connection_type')
                client.guest = nclient.get('guest')
                client.device_type = nclient.get('device_type')
                client.signal = self._mesh_optional_int(nclient.get('signal_strength'))
                client.rx_rate = self._mesh_optional_int(nclient.get('rxrate'))
                client.tx_rate = self._mesh_optional_int(nclient.get('txrate'))
                if nclient.get('is_wired') is not None:
                    client.is_wired = bool(nclient['is_wired'])
                clients.append(client)

            ap_entry = MeshApClients()
            ap_entry.name = ap.get('name')
            ap_entry._macaddr = get_mac(ap_mac)
            if sclient_detail.get('mac_24g'):
                ap_entry._macaddr_24g = get_mac(sclient_detail['mac_24g'])
            if sclient_detail.get('mac_5g'):
                ap_entry._macaddr_5g = get_mac(sclient_detail['mac_5g'])
            if sclient_detail.get('mac_6g'):
                ap_entry._macaddr_6g = get_mac(sclient_detail['mac_6g'])
            ap_entry.link_speed_24g = self._mesh_optional_int(sclient_detail.get('link_speed_24g'))
            ap_entry.link_speed_5g = self._mesh_optional_int(sclient_detail.get('link_speed_5g'))
            ap_entry.link_speed_6g = self._mesh_optional_int(sclient_detail.get('link_speed_6g'))
            ap_entry.signal_level_24g = self._mesh_optional_int(sclient_detail.get('signal_level_24g'))
            ap_entry.signal_level_5g = self._mesh_optional_int(sclient_detail.get('signal_level_5g'))
            ap_entry.signal_level_6g = self._mesh_optional_int(sclient_detail.get('signal_level_6g'))
            ap_entry.signal_strength_24g = self._mesh_optional_int(
                sclient_detail.get('signal_strength_24g'))
            ap_entry.signal_strength_5g = self._mesh_optional_int(
                sclient_detail.get('signal_strength_5g'))
            ap_entry.signal_strength_6g = self._mesh_optional_int(
                sclient_detail.get('signal_strength_6g'))
            ap_entry.clients = clients
            mesh_sclient_data.append(ap_entry)
        return mesh_sclient_data

    def _parse_onemesh_clients(self, data: dict) -> list[MeshApClients]:
        mesh_sclient_data: list[MeshApClients] = []

        clients: list[MeshClient] = []
        for item in self._mesh_item_list(data.get('mesh_nclient_list')):
            if not isinstance(item, dict) or not item.get('mac'):
                continue
            client = MeshClient()
            client._macaddr = get_mac(item['mac'])
            if item.get('ip'):
                client._ipaddr = get_ip(item['ip'])
            client.hostname = item.get('name')
            # Main-node clients use wire_type; extender clients use connection_type.
            client.connection_type = item.get('wire_type')
            client.guest = item.get('guest')
            client.device_type = item.get('device_type')
            clients.append(client)

        if data.get('mac'):
            ap_entry = MeshApClients()
            ap_entry._macaddr = get_mac(data['mac'])
            ap_entry.name = data.get('name')
            ap_entry.clients = clients
            mesh_sclient_data.append(ap_entry)

        for ap in self._mesh_item_list(data.get('mesh_sclient_list')):
            if not isinstance(ap, dict) or not ap.get('mac'):
                continue
            clients = []
            for nclient in self._mesh_item_list(ap.get('mesh_nclient_list')):
                if not isinstance(nclient, dict) or not nclient.get('mac'):
                    continue
                client = MeshClient()
                client._macaddr = get_mac(nclient['mac'])
                if nclient.get('ip'):
                    client._ipaddr = get_ip(nclient['ip'])
                client.hostname = nclient.get('name')
                client.connection_type = nclient.get('connection_type')
                client.guest = nclient.get('guest')
                client.device_type = nclient.get('device_type')
                clients.append(client)

            ap_entry = MeshApClients()
            ap_entry.name = ap.get('name')
            ap_entry._macaddr = get_mac(ap['mac'])
            if ap.get('mac_24g'):
                ap_entry._macaddr_24g = get_mac(ap['mac_24g'])
            if ap.get('mac_5g'):
                ap_entry._macaddr_5g = get_mac(ap['mac_5g'])
            if ap.get('mac_6g'):
                ap_entry._macaddr_6g = get_mac(ap['mac_6g'])
            ap_entry.link_speed_24g = self._mesh_optional_int(ap.get('link_speed_24g'))
            ap_entry.link_speed_5g = self._mesh_optional_int(ap.get('link_speed_5g'))
            ap_entry.link_speed_6g = self._mesh_optional_int(ap.get('link_speed_6g'))
            ap_entry.clients = clients
            mesh_sclient_data.append(ap_entry)

        return mesh_sclient_data

    def _request_easymesh_sclient_detail(self, mac: str) -> dict | None:
        """Fetch mesh_sclient_detail for one AP MAC.

        Base URLs embed ``operation=read`` and then also put ``mac`` on the query
        string (SG / V1_11 style). Shortened ``TplinkRouter`` URLs leave both in
        the request body; ``TplinkRouterJson.request`` merges them onto the wire
        query when needed.
        """
        form_data = 'operation=read&mac=' + mac
        path = self._url_easymesh_sclient_detail
        if 'operation=read' in path:
            path = path + '&mac=' + mac
        return self.request(path, form_data)

    def _controller_clients_from_topology(self) -> dict | None:
        try:
            topology = self._read_mesh_topology_payload()
        except SessionExpired:
            raise
        except Exception:
            return None
        if not topology:
            return None

        clients = []
        for item in self._mesh_item_list(topology.get('mesh_nclient_list')):
            if not isinstance(item, dict):
                continue
            client = dict(item)
            # Controller rows use wire_type; EasyMesh detail uses connection_type.
            if not client.get('connection_type'):
                client['connection_type'] = client.get('wire_type')
            clients.append(client)
        return {'mesh_nclient_list': clients}

    def get_ipv4_status(self) -> IPv4Status:
        ipv4_status = IPv4Status()
        data = self.request('admin/network?form=status_ipv4&operation=read', 'operation=read')
        ipv4_status._wan_macaddr = get_mac(data.get('wan_macaddr', '00:00:00:00:00:00'))
        ipv4_status._wan_ipv4_ipaddr = get_ip(data.get('wan_ipv4_ipaddr', '0.0.0.0'))
        ipv4_status._wan_ipv4_gateway = get_ip(data.get('wan_ipv4_gateway', '0.0.0.0'))
        ipv4_status._wan_ipv4_conntype = data.get('wan_ipv4_conntype', '')
        ipv4_status._wan_ipv4_netmask = get_ip(data.get('wan_ipv4_netmask', '0.0.0.0'))
        ipv4_status._wan_ipv4_pridns = get_ip(data.get('wan_ipv4_pridns', '0.0.0.0'))
        ipv4_status._wan_ipv4_snddns = get_ip(data.get('wan_ipv4_snddns', '0.0.0.0'))
        ipv4_status._lan_macaddr = get_mac(data.get('lan_macaddr', '00:00:00:00:00:00'))
        ipv4_status._lan_ipv4_ipaddr = get_ip(data.get('lan_ipv4_ipaddr', '0.0.0.0'))
        # Optional bool | None: missing / empty / unknown stay None; do not fail the whole status.
        ipv4_status.lan_ipv4_dhcp_enable = self._status_flag(
            data, 'lan_ipv4_dhcp_enable', required=False)
        ipv4_status._lan_ipv4_netmask = get_ip(data.get('lan_ipv4_netmask', '0.0.0.0'))
        ipv4_status.remote = self._str2bool(data.get('remote', '')) if data.get('remote') else None

        return ipv4_status

    def get_ipv6_status(self) -> IPv6Status:
        ipv6_status = IPv6Status()
        data = self.request('admin/network?form=status_ipv6&operation=read', 'operation=read')
        ipv6_status.wan_ipv6_enabled = self._str2bool(data.get('wan_ipv6_enable', ''))
        ipv6_status._wan_ipv6_conntype = data.get('wan_ipv6_conntype', '')
        ipv6_status._wan_ipv6_addr = get_ipv6(data.get('wan_ipv6_ip6addr', '::').split('/')[0])
        ipv6_status._wan_ipv6_gateway = get_ipv6(data.get('wan_ipv6_gateway', '::'))
        ipv6_status._wan_ipv6_pridns = get_ipv6(data.get('wan_ipv6_pridns', '::'))
        ipv6_status._wan_ipv6_snddns = get_ipv6(data.get('wan_ipv6_snddns', '::'))

        data = self.request('admin/network?form=wan_ipv6_dynamic&operation=read', 'operation=read')
        ipv6_status._wan_ipv6_conn_status = data.get('conn_status', '')
        ipv6_status._ipv6_site_prefix = get_ipv6(data.get('prefix', '::'))

        # The dynamic form reports 'disconnected' while PPPoEv6 is the active WAN type.
        if ipv6_status._wan_ipv6_conntype == 'pppoev6':
            try:
                data = self.request('admin/network?form=wan_ipv6_pppoe&operation=read', 'operation=read')
                ipv6_status._wan_ipv6_conn_status = data.get('conn_status', '')
            except SessionExpired:
                raise
            except ClientError:
                ipv6_status._wan_ipv6_conn_status = ''

        return ipv6_status

    @staticmethod
    def _as_list(data, envelope_key: str, what: str) -> list:
        """Return a list payload whether or not the router wrapped it.

        Some firmware answers these `operation=load` calls with a bare JSON
        array, and some wraps it as ``{"<key>": [...]}``. Observed on an Archer
        BE805 v1.20 running 1.5.1 Build 20260523 rel.11659(5347), where the
        reservation payload arrives as ``{"list": [...]}`` and iterating the
        response directly yields dict *keys*, so the first ``item['mac']``
        raises ``TypeError: string indices must be integers``.

        Both shapes are accepted rather than one being replaced by the other:
        these payloads are model- and firmware-specific, and swapping the
        assumption would simply move the failure to whichever routers answer the
        other way.

        An empty object ``{}`` is also accepted and treated as an empty list:
        Archer AX73 v2.0 fw 1.3.1 answers the reservation load this way when no
        reservations are configured (see issue #216).
        """
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            if not data:
                return []
            value = data.get(envelope_key)
            if isinstance(value, list):
                return value
            raise ClientError(
                '{} response is an object without a list "{}"; got keys {}'
                .format(what, envelope_key, sorted(data.keys())))
        raise ClientError('{} response is neither a list nor an object; got {}'
                          .format(what, type(data).__name__))

    def _load_ipv4_reservation_rows(self) -> tuple[list, int | None]:
        """Load the raw reservation rows and the table capacity (if reported)."""
        self._last_response_others = None
        data = self.request(self._url_ipv4_reservations, 'operation=load')
        rows = self._as_list(data, 'list', 'IPv4 reservation')
        others = self._last_response_others or {}
        max_rules = None
        try:
            if others.get('max_rules') not in (None, ''):
                max_rules = int(others['max_rules'])
        except (TypeError, ValueError):
            max_rules = None
        return rows, max_rules

    @staticmethod
    def _reservation_name(item: dict) -> str:
        # Empty comment must not hide a filled hostname (AX UI stores the name in hostname).
        return item.get('comment') or item.get('hostname') or ''

    def _reservation_from_row(self, item: dict) -> IPv4Reservation:
        return IPv4Reservation(get_mac(item['mac']), get_ip(item['ip']), self._reservation_name(item),
                               self._str2bool(item['enable']))

    def get_ipv4_reservations(self) -> list[IPv4Reservation]:
        rows, _ = self._load_ipv4_reservation_rows()
        return [self._reservation_from_row(item) for item in rows]

    def get_ipv4_reservations_info(self) -> IPv4ReservationsInfo:
        """Get the reservations together with the table capacity.

        ``max_rules`` is read from the ``others`` block of the load response
        (64 on Archer AX1800 v1.20 fw 1.3.6) and is None when not reported.
        """
        rows, max_rules = self._load_ipv4_reservation_rows()
        return IPv4ReservationsInfo([self._reservation_from_row(item) for item in rows], max_rules)

    @staticmethod
    def _find_mac_row(rows: list, macaddr: str) -> tuple[int | None, dict | None]:
        """Find a table row by MAC (DHCP reservation, Access Control blacklist, …)."""
        normalized_mac = str(get_mac(macaddr))
        match = None, None
        for i, item in enumerate(rows):
            if not isinstance(item, dict):
                raise ClientException('Router table contains a non-object row')
            mac = item.get('mac')
            if mac and str(get_mac(mac)) == normalized_mac:
                if match[1] is not None:
                    raise ClientException('Ambiguous MAC in router table')
                match = i, item
        return match

    @staticmethod
    def _readable_macs(rows: list) -> set[str]:
        """Readable MACs from a router table, same filter as ``get_blocked_devices``.

        Skips non-dict rows and empty / unreadable MACs (``00-00-00-00-00-00``
        after ``get_mac``). Used to detect an unexpected change of the other
        rows after an indexed remove.
        """
        result = set()
        for item in rows:
            if not isinstance(item, dict):
                continue
            normalized = str(get_mac(item.get('mac', '')))
            if normalized == '00-00-00-00-00-00':
                continue
            result.add(normalized)
        return result

    @staticmethod
    def _parse_reservation_ip(ipaddr: str) -> str:
        ip_text = str(ipaddr).strip()
        parsed_ip = get_ip(ip_text)
        # get_ip soft-falls back to 0.0.0.0 on garbage input.
        if str(parsed_ip) == '0.0.0.0':
            raise ClientException('Invalid IP address: {}'.format(ipaddr))
        return str(parsed_ip)

    def _check_reservation_conflicts(self, rows: list, mac: str, ip: str, ignore_mac: str | None = None) -> None:
        for item in rows:
            row_mac = str(get_mac(item.get('mac', ''))) if item.get('mac') else ''
            if ignore_mac is not None and row_mac == ignore_mac:
                continue
            if row_mac == mac:
                raise ClientException('A reservation for MAC {} already exists'.format(mac))
            row_ip = str(item.get('ip', '')).strip()
            if row_ip and str(get_ip(row_ip)) == ip:
                raise ClientException('IP {} is already reserved for {}'.format(ip, item.get('mac')))

    def _insert_ipv4_reservation(self, path: str, row: dict) -> None:
        self.request(path, urlencode({'operation': 'insert', 'new': dumps(row)}))

    def add_ipv4_reservation(self, macaddr: str, ipaddr: str, comment: str = '', enable: bool = True,
                             verify: bool = True) -> None:
        """Add an IPv4 DHCP address reservation.

        macaddr may be given in any common format (colon/dash, upper/lower);
        it is normalised to the dash-uppercase form the router stores.

        With ``verify`` (default) the table is loaded first to refuse a
        duplicate MAC/IP or a full table, and reloaded afterwards to make sure
        the row was stored: Archer AX1800 v1.20 answers ``success: true`` to an
        insert into a full table (64 rules) without saving anything.
        Raises ClientException in those cases. ``TplinkRouterSG`` sends one extra read
        before the insert, even without ``verify``, until the router has accepted JSON once.
        """
        mac = str(get_mac(macaddr))
        ip = self._parse_reservation_ip(ipaddr) if verify else ipaddr
        if verify:
            rows, max_rules = self._load_ipv4_reservation_rows()
            if max_rules is not None and len(rows) >= max_rules:
                raise ClientException('IPv4 reservation table is full ({}/{})'.format(len(rows), max_rules))
            self._check_reservation_conflicts(rows, mac, ip)

        path = self._url_ipv4_reservations.split('&operation=')[0]
        # The Archer AX web UI sends the name as ``hostname`` and the router
        # derives ``comment`` from it (AX1800 v1.20 stores an empty name when
        # only ``comment`` is sent); other firmware reads ``comment``.
        self._insert_ipv4_reservation(path, {
            'mac': mac,
            'ip': ip,
            'comment': comment,
            'hostname': comment,
            'enable': 'on' if enable else 'off',
        })

        if verify:
            rows, _ = self._load_ipv4_reservation_rows()
            _, row = self._find_mac_row(rows, mac)
            if row is None or str(get_ip(str(row.get('ip', '')).strip())) != ip:
                raise ClientException(
                    'Router accepted the reservation {} -> {} but did not store it'.format(mac, ip))

    def update_ipv4_reservation(self, old_macaddr: str, macaddr: str | None = None, ipaddr: str | None = None,
                                comment: str | None = None, enable: bool | None = None,
                                verify: bool = True) -> IPv4Reservation:
        """Update an IPv4 DHCP address reservation identified by its current MAC.

        Uses the router's own edit operation (``operation=update`` with
        ``key``/``new``/``old`` JSON rows, the same wire format the web UI
        sends), so the row keeps its place in the table and no free slot is
        needed. Fields left as None keep their current value; extra firmware
        fields on the loaded row (e.g. ``hostname``) are preserved.

        With ``verify`` (default) a MAC/IP already used by another row is
        refused and the table is reloaded afterwards; ClientException is
        raised when MAC, IP, enable or comment/hostname did not persist. A new
        ``comment`` is sent as both ``comment`` and ``hostname`` (Archer AX1800
        v1.20 ignores a rename that only changes ``comment``); the returned
        reservation is the row the router actually stored.
        """
        rows, _ = self._load_ipv4_reservation_rows()
        _, target = self._find_mac_row(rows, old_macaddr)
        if target is None:
            raise ClientException('Reservation not found for MAC: {}'.format(old_macaddr))

        current_mac = str(get_mac(target['mac']))
        new_mac = str(get_mac(macaddr)) if macaddr is not None else current_mac
        if ipaddr is not None:
            new_ip = self._parse_reservation_ip(ipaddr)
        else:
            new_ip = str(get_ip(str(target.get('ip', '')).strip()))
        if verify:
            self._check_reservation_conflicts(rows, new_mac, new_ip, ignore_mac=current_mac)

        old = dict(target)
        new = dict(target)
        new['mac'] = new_mac if macaddr is not None else target['mac']
        new['ip'] = new_ip
        if comment is not None:
            new['comment'] = comment
            new['hostname'] = comment
        if enable is not None:
            new['enable'] = 'on' if enable else 'off'

        path = self._url_ipv4_reservations.split('&operation=')[0]
        self.request(path, urlencode({
            'operation': 'update',
            'key': target['mac'],
            'new': dumps(new),
            'old': dumps(old),
        }))

        if not verify:
            return self._reservation_from_row(new)

        rows, _ = self._load_ipv4_reservation_rows()
        _, row = self._find_mac_row(rows, new_mac)
        if row is None or str(get_ip(str(row.get('ip', '')).strip())) != new_ip or (
                enable is not None and self._str2bool(row.get('enable')) != enable) or (
                comment is not None and self._reservation_name(row) != comment):
            raise ClientException('Router accepted the update of reservation {} but did not store it'
                                  .format(old_macaddr))
        if new_mac != current_mac and self._find_mac_row(rows, current_mac)[1] is not None:
            raise ClientException('Router kept the old reservation {} after the update'.format(current_mac))
        return self._reservation_from_row(row)

    def delete_ipv4_reservation(self, macaddr: str, verify: bool = True) -> None:
        """Delete an IPv4 DHCP address reservation.

        macaddr may be given in any common format (colon/dash, upper/lower);
        matching is done after normalising to dash-uppercase. The remove
        payload uses the MAC string and list index returned by the router
        (LuCI expects both ``key`` and ``index``).

        The list is loaded then removed in two requests; if the reservation
        table changes between them, the wrong row could be targeted.
        With ``verify`` (default) the table is reloaded and ClientException is
        raised if the reservation is still there, or if the set of other
        readable MACs changed (an indexed remove that hit the wrong row).
        Ambiguous duplicate MACs refuse the remove before any write.
        """
        items, _ = self._load_ipv4_reservation_rows()
        target_idx, target = self._find_mac_row(items, macaddr)
        if target is None:
            raise ClientException('Reservation not found for MAC: {}'.format(macaddr))

        expected = self._readable_macs(items[:target_idx] + items[target_idx + 1:])
        path = self._url_ipv4_reservations.split('&operation=')[0]
        self.request(path, urlencode({
            'operation': 'remove',
            'key': target['mac'],
            'index': target_idx,
        }))

        if verify:
            items, _ = self._load_ipv4_reservation_rows()
            if self._find_mac_row(items, macaddr)[1] is not None:
                raise ClientException('Router accepted the removal of reservation {} but kept it'.format(macaddr))
            if self._readable_macs(items) != expected:
                raise ClientException(
                    'Unexpected reservation table change during removal; inspect remaining entries')

    @staticmethod
    def _status_flag(data: dict, field: str, required: bool = True) -> bool | None:
        """Parse an on/off-style firmware flag.

        Accepts ``yes`` / ``true`` / ``on`` / ``1`` / ``enable`` and
        ``no`` / ``false`` / ``off`` / ``0`` / ``disable``. When ``required`` is
        false (optional ``bool | None`` fields), a missing, empty, null or
        unknown value returns ``None`` instead of raising.
        """
        if not isinstance(data, dict) or field not in data:
            if required:
                raise ClientError('Missing or invalid status field: {}'.format(field))
            return None
        raw = data.get(field)
        if raw is None or raw == '':
            if required:
                raise ClientError('Missing or invalid status field: {}'.format(field))
            return None
        value = str(raw).lower()
        if value in ('yes', 'true', 'on', '1', 'enable'):
            return True
        if value in ('no', 'false', 'off', '0', 'disable'):
            return False
        if required:
            raise ClientError('Missing or invalid status field: {}'.format(field))
        return None

    def get_access_control(self) -> AccessControlStatus:
        """Access Control enable flag and blacklist/whitelist mode.

        Raises ``ClientError`` when enable or access_mode is missing or not a
        known on/off / white/black value (C6U / SG family).
        """
        enable = self.request(self._url_access_control_enable, 'operation=read')
        mode = self.request(self._url_access_control_mode, 'operation=read')
        modes = {'white': 'whitelist', 'black': 'blacklist'}
        value = mode.get('access_mode') if isinstance(mode, dict) else None
        if not isinstance(value, str):
            raise ClientError('Missing or invalid access mode')
        key = value.lower()
        if key not in modes:
            raise ClientError('Missing or invalid access mode')
        return AccessControlStatus(self._status_flag(enable, 'enable'), modes[key])

    def set_access_control(self, enable: bool | None = None, mode: str | None = None) -> None:
        """Set Access Control enable and/or mode without touching the blacklist.

        ``mode`` is ``'blacklist'`` or ``'whitelist'``. Pass only the fields you want
        to change. Enabling and switching to blacklist is explicit: ``block_device``
        does not do this for you.
        """
        if enable is None and mode is None:
            raise ClientException('set_access_control requires enable and/or mode')

        access_mode = None
        if mode is not None:
            access_mode = {'blacklist': 'black', 'whitelist': 'white'}.get(str(mode).lower())
            if access_mode is None:
                raise ClientException(
                    "Access Control mode must be 'blacklist' or 'whitelist', got {!r}".format(mode))

        # Enable before mode so a newly turned-on switch lands in the requested list;
        # disable after mode so a restore can put whitelist back before turning off.
        if enable is True:
            self.request(self._url_access_control_enable, urlencode({'operation': 'write', 'enable': 'on'}))
        if access_mode is not None:
            self.request(self._url_access_control_mode,
                         urlencode({'operation': 'write', 'access_mode': access_mode}))
        if enable is False:
            self.request(self._url_access_control_enable, urlencode({'operation': 'write', 'enable': 'off'}))

    def _load_access_control_black_list(self) -> tuple[list, int | None]:
        """Load the raw blacklist rows and the table capacity (if reported).

        An empty blacklist comes back as ``{}`` (Archer C6 v6.0 fw 1.1.0).
        """
        self._last_response_others = None
        data = self.request(self._url_access_control_black_list, 'operation=load')
        rows = self._as_list(data, 'list', 'Access Control blacklist')
        others = self._last_response_others or {}
        max_rules = None
        try:
            if others.get('max_rules') not in (None, ''):
                max_rules = int(others['max_rules'])
        except (TypeError, ValueError):
            max_rules = None
        return rows, max_rules

    @staticmethod
    def _parse_access_control_mac(mac: str) -> str:
        try:
            return str(EUI48(mac))  # AA-BB-CC-DD-EE-FF, the form the web UI stores
        except (ValueError, TypeError) as e:
            raise ClientException('Invalid MAC address: {!r}'.format(mac)) from e

    def get_blocked_devices(self) -> list[BlockedDevice]:
        """Devices on the Access Control blacklist (kept even while Access Control is off or in whitelist mode)."""
        rows, _ = self._load_access_control_black_list()
        devices = []
        for item in rows:
            mac = get_mac(item.get('mac', ''))
            if str(mac) == '00-00-00-00-00-00':  # empty or unreadable MAC, as on C80
                continue
            devices.append(BlockedDevice(mac, item.get('name') or ''))
        return devices

    def block_device(self, mac: str, name: str = '') -> None:
        """Add a device to the Access Control blacklist.

        Does not enable Access Control or change blacklist/whitelist mode; call
        ``set_access_control`` for that. An already listed MAC is left as it is.
        The list is reloaded afterwards and ClientException is raised when the
        router did not store the row, or before sending when the list is full.
        """
        mac = self._parse_access_control_mac(mac)
        rows, max_rules = self._load_access_control_black_list()
        if self._find_mac_row(rows, mac)[1] is not None:
            return
        if max_rules is not None and len(rows) >= max_rules:
            raise ClientException('Access Control blacklist is full ({}/{})'.format(len(rows), max_rules))

        # Same payload as the web UI's "Add manually" form (name up to 64 characters),
        # inserted at the top of the list.
        self.request(self._url_access_control_black_list, urlencode({
            'operation': 'insert',
            'new': dumps({'name': (name or mac)[:64], 'mac': mac}),
            'index': 0,
        }))

        rows, _ = self._load_access_control_black_list()
        if self._find_mac_row(rows, mac)[1] is None:
            raise ClientException('Router accepted blocking {} but did not store it'.format(mac))

    def unblock_device(self, mac: str) -> None:
        """Remove a device from the Access Control blacklist; enable/mode stay as they are.

        A MAC that is not on the list is left alone. The router removes by list
        index (the web UI sends a random ``key``), so the list is loaded first
        and reloaded afterwards; ClientException is raised if the row is still
        there, if the MAC is ambiguous, or if the set of other readable MACs
        changed (an indexed remove that hit the wrong row). Empty / unreadable
        neighbour rows are ignored the same way as ``get_blocked_devices``.
        """
        mac = self._parse_access_control_mac(mac)
        rows, _ = self._load_access_control_black_list()
        index, row = self._find_mac_row(rows, mac)
        if row is None:
            return

        expected = self._readable_macs(rows[:index] + rows[index + 1:])
        self.request(self._url_access_control_black_list, urlencode({
            'operation': 'remove',
            'key': row['mac'],
            'index': index,
        }))

        rows, _ = self._load_access_control_black_list()
        if self._find_mac_row(rows, mac)[1] is not None:
            raise ClientException('Router accepted unblocking {} but kept it'.format(mac))
        if self._readable_macs(rows) != expected:
            raise ClientException('Unexpected blacklist change during removal; inspect remaining entries')

    def _request_form(self, path: str, operation: str, params: dict | None = None):
        """Request a form whose answer may come with or without the success envelope.

        The URL must not embed ``operation``: TplinkRouterJson keeps a URL value over the
        body one, so a write sent to a ``...&operation=read`` URL would silently be a read.
        With ``ignore_errors`` an error answer other than session expiry (which ``request()``
        raises as ``SessionExpired``) is returned as-is, so it is checked here: an ``errorcode``
        (e.g. ``isolated_list`` rejects ``operation=read``) or ``success: false`` without one.
        A bare answer without ``success`` (``{"enable": true}`` on AX55) is data.
        """
        data = self.request(
            path, urlencode({'operation': operation, **(params or {})}), ignore_errors=True)
        if isinstance(data, dict) and (
                data.get('errorcode') not in (None, 0, '0') or data.get('success') is False):
            raise ClientError(
                'TplinkRouter - {} - {} ({}) failed: {}'.format(
                    self.__class__.__name__, path, operation, data.get('errorcode', data)))
        return data

    def get_device_isolation(self) -> DeviceIsolationStatus:
        """Security → Device Isolation (``iot_security``); not guest or AP isolation.

        Verified on Archer AX55 v2.0 (``TplinkRouter``). The enable form answers
        ``{"enable": true}`` without a ``success`` envelope; the list form needs
        ``operation=load`` (``read`` returns ``no such callback``).
        ``SessionExpired`` when the session ran out.
        """
        enable = self._request_form(self._url_device_isolation_enable, 'read')
        rows = self._as_list(
            self._request_form(self._url_device_isolation_list, 'load'),
            'list', 'Device Isolation list')
        devices = []
        for item in rows:
            mac = item.get('mac')
            if not mac:
                continue
            parsed = get_mac(mac)
            if str(parsed) == '00-00-00-00-00-00':
                continue
            devices.append(IsolatedDevice(
                parsed,
                item.get('name') or '',
                self._str2bool(item.get('online')),
                item.get('device_type'),
            ))
        return DeviceIsolationStatus(
            enable=self._status_flag(enable, 'enable', required=False),
            devices=devices,
        )

    def set_device_isolation(self, enable: bool) -> None:
        """Turn Security → Device Isolation on or off.

        The form takes ``true`` / ``false``: ``enable=on`` is answered with success but
        stored as false (Archer AX55 v2.0). The value is re-read afterwards;
        ``ClientError`` when the readback flag is missing or unreadable,
        ``ClientException`` when a valid flag was stored but does not match the request,
        and ``SessionExpired`` when the session ran out on the write or the readback.
        """
        self._request_form(
            self._url_device_isolation_enable, 'write',
            {'enable': 'true' if enable else 'false'})
        stored = self._request_form(self._url_device_isolation_enable, 'read')
        if self._status_flag(stored, 'enable') != enable:
            raise ClientException(
                'Router accepted Device Isolation={} but did not store it'.format(enable))

    _QOS_UNIT_TO_MBIT = {'gbps': 1000.0, 'mbps': 1.0, 'kbps': 0.001}

    def get_qos(self) -> QoSSettings:
        """QoS on/off and the total up/download bandwidth it shares out, in Mbit/s.

        Reads ``smart_network?form=qos`` (C6U / SG / AX72 / V1_11). Bandwidths are
        converted from the form's own unit (``up_unit`` / ``down_unit``) to Mbit/s.
        A missing or unknown unit, or an unparseable value, leaves that bandwidth
        ``None``. This form has no QoS-mode fields, so ``mode`` and ``bandwidth_mode``
        stay ``None``. Missing optional flags stay ``None``.
        ``ClientError`` when the firmware has no QoS form or the reply is not a dict.
        ``SessionExpired`` when the session ran out.
        Verified on Archer AX23 v2.0; C6U / AX72 / V1_11 were not confirmed on hardware.
        C5400X / C1200 keep their own forms.
        """
        data = self._request_form(self._url_qos, 'read')
        if not isinstance(data, dict):
            raise ClientError(
                '{} - QoS form returned an unreadable payload'.format(self.__class__.__name__))
        return QoSSettings(
            enabled=self._status_flag(data, 'enable', required=False),
            download_bandwidth=self._qos_bandwidth(data.get('down_band'), data.get('down_unit')),
            upload_bandwidth=self._qos_bandwidth(data.get('up_band'), data.get('up_unit')),
        )

    @classmethod
    def _qos_bandwidth(cls, value, unit) -> float | None:
        factor = cls._QOS_UNIT_TO_MBIT.get(str(unit).lower())
        if factor is None:
            return None
        try:
            return float(value) * factor
        except (TypeError, ValueError):
            return None

    def led_status(self) -> bool | None:
        """Whether the router LEDs are switched on; ``None`` when the flag is unreadable.

        ``ClientError`` when the firmware has no LED form.
        ``SessionExpired`` when the session ran out.
        """
        return self._status_flag(
            self._request_form(self._url_led, 'read'), 'enable', required=False)

    def set_led(self, enable: bool) -> None:
        """Turn the router LEDs on or off, then re-read the setting.

        Some firmwares answer a successful write with ``{"success": true}`` and no
        ``data`` block. Encrypted SG raises ``ClientError`` for that plaintext
        answer even with ``ignore_errors``, so the write answer is not trusted and
        the flag is re-read. ``ClientError`` when the readback flag is missing or
        unreadable, ``ClientException`` when a valid stored flag does not match,
        ``SessionExpired`` when the session ran out on the write or the readback.
        """
        # Plain request() rejects a successful write with no data block. Encrypted SG
        # raises ClientError for that plaintext answer even with ignore_errors.
        # SessionExpired is a ClientError subclass and must not be swallowed: a later
        # readback that already shows the new flag would otherwise report success.
        try:
            answer = self.request(
                self._url_led,
                urlencode({'operation': 'write', 'enable': 'on' if enable else 'off'}),
                ignore_errors=True)
        except SessionExpired:
            raise
        except ClientError as error:
            answer = error
        if isinstance(answer, dict) and (
                answer.get('errorcode') not in (None, 0, '0')
                or answer.get('success') is False):
            raise ClientError(
                'TplinkRouter - {} - LED write failed: {}'.format(
                    self.__class__.__name__, answer.get('errorcode', answer)))
        stored = self._request_form(self._url_led, 'read')
        if self._status_flag(stored, 'enable') != enable:
            raise ClientException(
                'Router accepted LED={} but did not store it'.format(enable))

    def get_reboot_schedule(self) -> RebootSchedule:
        """System → Reboot → Reboot Schedule: on/off, time, every day / week / month and which day.

        The form and its values were checked in the Archer AX72 v2 web UI (firmware 1.11.0):
        ``enable`` on/off, ``time`` HH:MM, ``cycle`` day/week/month, ``day`` Mon, Tues, Wed,
        Thur, Fri, Sat, Sun or 1-28. Missing fields stay ``None``.
        A non-object reply is treated as missing optional fields.
        ``SessionExpired`` when the session ran out.
        """
        data = self._request_form(self._url_reboot_schedule, 'read')
        data = data if isinstance(data, dict) else {}
        return RebootSchedule(
            enable=self._status_flag(data, 'enable', required=False),
            time=data.get('time') or None,
            cycle=data.get('cycle') or None,
            day=data.get('day') or None,
        )

    def set_reboot_schedule(self, enable: bool, time: str = None, cycle: str = None, day: str = None) -> None:
        """Turn the Reboot Schedule on or off or change it, then re-read it.

        What is not given keeps its current value, because the web page sends the whole form.
        The router applies the schedule only when its time comes from the internet.
        ``ClientError`` when the write fails or the readback flag, or a field that was asked for,
        is missing or unreadable; ``ClientException`` when a valid stored value does not match;
        ``SessionExpired`` when the session ran out.
        """
        current = self._request_form(self._url_reboot_schedule, 'read')
        current = current if isinstance(current, dict) else {}
        values = {'operation': 'write', 'enable': 'on' if enable else 'off'}
        for key, value in (('time', time), ('cycle', cycle), ('day', day)):
            value = current.get(key) if value is None else value
            if value is not None:
                values[key] = value
        # Same write handling as set_led(): a successful write may come without a data
        # block, so the answer is not trusted and the form is re-read.
        try:
            answer = self.request(self._url_reboot_schedule, urlencode(values), ignore_errors=True)
        except SessionExpired:
            raise
        except ClientError as error:
            answer = error
        if isinstance(answer, dict) and (
                answer.get('errorcode') not in (None, 0, '0')
                or answer.get('success') is False):
            raise ClientError(
                'TplinkRouter - {} - Reboot schedule write failed: {}'.format(
                    self.__class__.__name__, answer.get('errorcode', answer)))
        stored = self._request_form(self._url_reboot_schedule, 'read')
        stored = stored if isinstance(stored, dict) else {}
        if self._status_flag(stored, 'enable') != enable:
            raise ClientException(
                'Router accepted reboot schedule enable={} but did not store it'.format(enable))
        requested = {'time': time, 'cycle': cycle, 'day': day}
        for key in ('time', 'cycle', 'day'):
            if key not in values:
                continue
            if stored.get(key) in (None, ''):
                # A field the caller asked for must read back; one kept from the old form may be
                # dropped by the router (``day`` with a daily cycle), so only that one is skipped.
                if requested[key] is not None:
                    raise ClientError(
                        'Reboot schedule {} missing or unreadable after the write'.format(key))
                continue
            if stored.get(key) != values[key]:
                raise ClientException('Router accepted reboot schedule {}={} but stored {}'.format(
                    key, values[key], stored.get(key)))

    def get_auto_upgrade(self) -> AutoUpgrade:
        """System → Firmware Update → Auto Update: on/off and the hour it runs (0-23, router time).

        The form was checked in the Archer AX72 v2 web UI (firmware 1.11.0): ``enable`` on/off and
        ``time`` as the hour. The page shows it only in router mode, when the router reports
        support for it. Missing fields stay ``None``. A non-object reply is treated as
        missing optional fields. ``SessionExpired`` when the session ran out.
        """
        data = self._request_form(self._url_auto_upgrade, 'read')
        data = data if isinstance(data, dict) else {}
        return AutoUpgrade(
            enable=self._status_flag(data, 'enable', required=False),
            time=self._auto_upgrade_hour(data.get('time')),
        )

    def set_auto_upgrade(self, enable: bool, time: int = None) -> None:
        """Turn firmware Auto Update on or off, and set its hour (0-23) when given, then re-read it.

        The router updates only when its time comes from the internet; the web UI notes that it
        moves the update to the next day when someone is using the internet at that hour.
        ``ValueError`` for an hour outside 0-23, ``ClientError`` when the write fails or the
        readback flag, or the hour when one was given, is missing or unreadable,
        ``ClientException`` when a valid stored value does not match, ``SessionExpired`` when the
        session ran out.
        """
        values = {'operation': 'write', 'enable': 'on' if enable else 'off'}
        if time is not None:
            if isinstance(time, bool) or not isinstance(time, int) or not 0 <= time <= 23:
                raise ValueError('Auto update hour must be 0-23, got {!r}'.format(time))
            values['time'] = time
        # Same write handling as set_led(): the write answer is not trusted, the form is re-read.
        try:
            answer = self.request(self._url_auto_upgrade, urlencode(values), ignore_errors=True)
        except SessionExpired:
            raise
        except ClientError as error:
            answer = error
        if isinstance(answer, dict) and (
                answer.get('errorcode') not in (None, 0, '0')
                or answer.get('success') is False):
            raise ClientError(
                'TplinkRouter - {} - Auto update write failed: {}'.format(
                    self.__class__.__name__, answer.get('errorcode', answer)))
        stored = self._request_form(self._url_auto_upgrade, 'read')
        stored = stored if isinstance(stored, dict) else {}
        if self._status_flag(stored, 'enable') != enable:
            raise ClientException(
                'Router accepted auto update enable={} but did not store it'.format(enable))
        stored_hour = self._auto_upgrade_hour(stored.get('time'))
        if time is not None and stored_hour is None:
            raise ClientError('Auto update time missing or unreadable after the write')
        if time is not None and stored_hour != time:
            raise ClientException(
                'Router accepted auto update time={} but stored {}'.format(time, stored_hour))

    @staticmethod
    def _auto_upgrade_hour(value) -> int | None:
        # int() would accept True as 1 and 3.9 as 3, so a requested hour could
        # appear stored when the firmware sent a boolean or a fraction.
        if isinstance(value, bool) or value is None:
            return None
        if isinstance(value, int):
            hour = value
        elif isinstance(value, str):
            text = value.strip()
            if not text.isdigit():
                return None
            hour = int(text)
        else:
            return None
        return hour if 0 <= hour <= 23 else None

    def led_night_mode_status(self) -> bool | None:
        """Whether the LED night schedule is on; ``None`` when the flag is unreadable.

        ``ClientError`` when the firmware has no LED night-mode form.
        ``SessionExpired`` when the session ran out.
        """
        return self._status_flag(
            self._request_form(self._url_led_night_mode, 'read'), 'enable', required=False)

    def _security_read(self, path: str, operation: str = 'read'):
        """Read one security/settings form, or ``None`` when the firmware lacks it.

        ``_request_form`` turns a missing or rejected form into ``ClientError``
        (``no such callback`` and the same ``failed:`` envelope). Only that case
        maps to ``None``. ``SessionExpired`` and other ``ClientError`` from
        ``request()`` (decrypt failure, invalid JSON) propagate, so they are
        never read as "feature absent".
        """
        try:
            return self._request_form(path, operation)
        except SessionExpired:
            raise
        except ClientError as error:
            text = str(error)
            if 'no such callback' in text.lower() or ' failed: ' in text:
                return None
            raise

    def get_security_settings(self) -> SecuritySettings:
        """Remote management, DMZ, UPnP, port forwards, SPI firewall and Access Control.

        Read-only overview of the Security, NAT and Administration pages. Counts
        only: no client names, MACs or the WAN address. A page the firmware lacks
        leaves its own fields ``None`` instead of failing the whole call.
        Verified on Archer AX23 v2.0 (``TplinkRouterSG``); C6U / AX72 / V1_11 were
        not confirmed on hardware. ``SessionExpired`` when the session ran out.
        Other ``ClientError`` values besides a missing form are raised.
        """
        remote = self._security_read(self._url_administration_remote)
        https = self._security_read(self._url_administration_https)
        dmz = self._security_read(self._url_nat_dmz)
        firewall = self._security_read(self._url_security_firewall)
        upnp = self._security_read(self._url_upnp_enable)
        access_control = self._security_read(self._url_access_control_enable)
        forwards = self._security_port_forwards(
            self._security_read(self._url_ipv4_port_forwards, 'load'))
        mappings = self._security_rows(self._security_read(self._url_upnp_service, 'load'))
        mode = self._security_read(self._url_access_control_mode)

        def flag(data, key):
            return self._status_flag(data, key, required=False) if isinstance(data, dict) else None

        settings = SecuritySettings(
            remote_management=flag(remote, 'enable'),
            local_https=flag(https, 'https_enable'),
            dmz=flag(dmz, 'enable'),
            upnp=flag(upnp, 'enable'),
            spi_firewall=flag(firewall, 'enable'),
            ping_from_wan=flag(firewall, 'wan_ping'),
            ping_from_lan=flag(firewall, 'lan_ping'),
            access_control=flag(access_control, 'enable'),
        )
        if isinstance(remote, dict):
            settings.remote_management_any_address = {
                'all': True, 'specified': False}.get(remote.get('managers'))
            settings.remote_management_http_port = self._security_int(remote.get('http_port'))
            settings.remote_management_https_port = self._security_int(remote.get('https_port'))
        if settings.dmz:
            settings.dmz_host = dmz.get('ipaddr') or None
        if mappings is not None:
            settings.upnp_mappings = len(mappings)
            settings.upnp_mappings_by_protocol = dict(Counter(
                str(row['protocol']).upper() for row in mappings
                if isinstance(row, dict) and row.get('protocol')))
        if forwards is not None:
            settings.port_forwards = len(forwards)
            settings.port_forwards_enabled = sum(
                1 for row in forwards
                if isinstance(row, dict) and self._status_flag(row, 'enable', required=False))
        if isinstance(mode, dict):
            value = mode.get('access_mode')
            if isinstance(value, str):
                # Same case-insensitive white/black mapping as get_access_control().
                settings.access_control_mode = {
                    'black': 'blacklist', 'white': 'whitelist'}.get(value.lower())
        if settings.access_control_mode == 'blacklist':
            blocked = self._security_rows(
                self._security_read(self._url_access_control_black_list, 'load'))
            settings.access_control_blocked = None if blocked is None else len(blocked)
        return settings

    @classmethod
    def _security_port_forwards(cls, data) -> list | None:
        """Port-forward rows, or ``None`` when the load is missing or unreadable.

        ``get_ipv4_port_forwards()`` already accepts a bare list and the
        ``data`` / ``list`` envelopes. An unknown object must stay ``None``
        here: counting it as zero would hide rules that ``get_ipv4_port_forwards``
        still returns.
        """
        if data is None:
            return None
        try:
            return cls._as_port_forward_list(data)
        except ClientError:
            return None

    @staticmethod
    def _security_rows(data) -> list | None:
        """A bare list, a ``{"list": [...]}`` envelope, or ``{}`` as empty.

        ``None`` when the read failed or the object is not a known table, so an
        unreadable UPnP or blacklist answer is not counted as zero rows.
        """
        if data is None:
            return None
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            if not data:
                return []
            value = data.get('list')
            return value if isinstance(value, list) else None
        return None

    @staticmethod
    def _security_int(value) -> int | None:
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    def _load_parental_profile_rows(self) -> list:
        # These forms answer with the success envelope, so a plain request() is enough.
        rows = self._as_list(
            self.request(self._url_parental_owner_list, 'operation=load'),
            'list', 'Parental Controls profile list')
        for item in rows:
            if not isinstance(item, dict) or item.get('owner_id') in (None, ''):
                raise ClientError('Parental Controls profile without owner_id: {!r}'.format(item))
        return rows

    @staticmethod
    def _find_parental_profile(rows: list, owner_id: str) -> dict | None:
        for item in rows:
            if str(item['owner_id']) == owner_id:
                return item
        return None

    def get_parental_controls(self) -> list[ParentalControlProfile]:
        """Basic → Parental Controls profiles with their devices and time limits.

        Verified on Archer C6 v2.0 fw 1.3.7, which sends ``owner_id`` and the minute
        values as strings and the flags as JSON bools. Bedtime fields follow that
        C6 workday/weekend shape; Archer AX ``mon_time``…``sun_time`` hour masks
        are not mapped and stay ``None``.
        """
        profiles = []
        for item in self._load_parental_profile_rows():
            devices = []
            for client in self._mesh_item_list(item.get('client_list')):
                if not isinstance(client, dict) or not client.get('mac'):
                    continue
                mac = get_mac(client['mac'])
                if str(mac) == '00-00-00-00-00-00':
                    continue
                devices.append(ParentalControlDevice(
                    mac, client.get('name') or '', client.get('client_type') or None))

            def flag(field: str) -> bool | None:
                return self._status_flag(item, field, required=False)

            def minutes(field: str) -> int | None:
                return self._mesh_optional_int(item.get(field))

            profiles.append(ParentalControlProfile(
                owner_id=str(item['owner_id']),
                name=item.get('name') or '',
                internet_blocked=flag('internet_blocked'),
                devices=devices,
                workday_time_limit_enable=flag('enable_workday_time_limit'),
                workday_daily_time=minutes('workday_daily_time'),
                weekend_time_limit_enable=flag('enable_weekend_time_limit'),
                weekend_daily_time=minutes('weekend_daily_time'),
                workday_bed_time_enable=flag('enable_workday_bed_time'),
                workday_bed_time_begin=minutes('workday_bed_time_begin'),
                workday_bed_time_end=minutes('workday_bed_time_end'),
                weekend_bed_time_enable=flag('enable_weekend_bed_time'),
                weekend_bed_time_begin=minutes('weekend_bed_time_begin'),
                weekend_bed_time_end=minutes('weekend_bed_time_end'),
            ))
        return profiles

    def set_parental_control_internet_blocked(self, owner_id: str, blocked: bool) -> None:
        """Pause (``blocked=True``) or resume Internet access of a Parental Controls profile.

        Same request as the web UI's Internet Access button. The profile list is read
        before and after: ``ClientException`` for an unknown ``owner_id`` or when the
        router did not store the value, ``ClientError`` when the readback flag is unreadable,
        ``SessionExpired`` when the session ran out, including when the write itself
        reports an expired session.

        Transport errors (e.g. a read timeout on the write) propagate unmasked, as in the other
        setters, and leave the outcome unconfirmed: the router may already have applied it. The
        write sets an absolute value, so retrying the same call (after re-login if needed) is safe.
        """
        owner_id = str(owner_id)
        if self._find_parental_profile(self._load_parental_profile_rows(), owner_id) is None:
            raise ClientException('Unknown Parental Controls profile {!r}'.format(owner_id))

        # Archer C6 v2.0 answers the write with {"success": true} and no data block, which
        # plain request() rejects. The readback below decides, and as a plain request it
        # raises SessionExpired if the session ran out around the write. A ClientError from
        # the write is kept for the same reason: TplinkRouterSG.request() raises one even
        # with ignore_errors when the answer has no encrypted data block.
        # SessionExpired is a ClientError subclass; swallowing it would let a later
        # readback that already shows the new flag report success on an expired session.
        try:
            answer = self.request(self._url_parental_owner_block, urlencode({
                'operation': 'write',
                'owner_id': owner_id,
                'internet_blocked': 'true' if blocked else 'false',
            }), ignore_errors=True)
        except SessionExpired:
            raise
        except ClientError as error:
            answer = error

        stored = self._find_parental_profile(self._load_parental_profile_rows(), owner_id)
        if stored is None:
            raise ClientException('Parental Controls profile {!r} disappeared after the write'.format(owner_id))
        if self._status_flag(stored, 'internet_blocked') != blocked:
            raise ClientException(
                'Router did not store internet_blocked={} for profile {!r}; write answer {!r}'.format(
                    blocked, owner_id, answer))

    def update_parental_control_profile(
        self,
        owner_id: str,
        *,
        name: str | None = None,
        internet_blocked: bool | None = None,
        workday_time_limit_enable: bool | None = None,
        workday_daily_time: int | None = None,
        weekend_time_limit_enable: bool | None = None,
        weekend_daily_time: int | None = None,
        workday_bed_time_enable: bool | None = None,
        workday_bed_time_begin: int | None = None,
        workday_bed_time_end: int | None = None,
        weekend_bed_time_enable: bool | None = None,
        weekend_bed_time_begin: int | None = None,
        weekend_bed_time_end: int | None = None,
    ) -> None:
        """Update settings of a Parental Controls profile via ``operation=update``.

        Uses the LuCI ``old`` / ``new`` JSON envelope on ``admin/smart_network?form=patrol_owner_list``.
        Only keyword arguments that are not ``None`` are changed. Verified on Archer BE800.
        """
        owner_id = str(owner_id)
        rows = self._load_parental_profile_rows()
        old_row = None
        index = 0
        for idx, row in enumerate(rows):
            if isinstance(row, dict) and str(row.get('owner_id')) == owner_id:
                old_row = row
                index = idx
                break
        if old_row is None:
            raise ClientException('Unknown Parental Controls profile {!r}'.format(owner_id))

        requested_fields: list[str] = []
        new_row = dict(old_row)
        if name is not None:
            new_row['name'] = name
            requested_fields.append('name')
        bool_updates = {
            'internet_blocked': internet_blocked,
            'enable_workday_time_limit': workday_time_limit_enable,
            'enable_weekend_time_limit': weekend_time_limit_enable,
            'enable_workday_bed_time': workday_bed_time_enable,
            'enable_weekend_bed_time': weekend_bed_time_enable,
        }
        for field, value in bool_updates.items():
            if value is not None:
                new_row[field] = bool(value)
                requested_fields.append(field)
        int_updates = {
            'workday_daily_time': workday_daily_time,
            'weekend_daily_time': weekend_daily_time,
            'workday_bed_time_begin': workday_bed_time_begin,
            'workday_bed_time_end': workday_bed_time_end,
            'weekend_bed_time_begin': weekend_bed_time_begin,
            'weekend_bed_time_end': weekend_bed_time_end,
        }
        for field, value in int_updates.items():
            if value is not None:
                new_row[field] = str(int(value))
                requested_fields.append(field)

        import json

        payload = urlencode({
            'operation': 'update',
            'key': str(old_row.get('key', owner_id)),
            'index': str(index),
            'old': json.dumps(old_row),
            'new': json.dumps(new_row),
        })
        try:
            answer = self.request(self._url_parental_owner_list, payload, ignore_errors=True)
        except SessionExpired:
            raise
        except ClientError as error:
            answer = error

        if isinstance(answer, dict):
            errorcode = answer.get('errorcode')
            if answer.get('success') is False or (errorcode not in (None, 0, '0', '')):
                raise ClientError(
                    'Router rejected parental control update for profile {!r}: {!r}'.format(
                        owner_id, answer))
        elif isinstance(answer, ClientError):
            stored = self._find_parental_profile(self._load_parental_profile_rows(), owner_id)
            if stored is None:
                raise ClientException(
                    'Parental Controls profile {!r} disappeared after the write'.format(owner_id))
            for field in requested_fields:
                if str(stored.get(field)) != str(new_row[field]):
                    raise ClientError(
                        'Router did not store {}={!r} for profile {!r}; write answer {!r}'.format(
                            field, new_row[field], owner_id, answer))

    def get_port_status(self) -> list[RouterPortStatus]:
        """Link state of the Internet and LAN ports (Network Map).

        Verified on Archer BE230 v1.2 (``TplinkRouterV1_11``), which answers
        ``admin/status?form=router`` with a list of ``{name, status, speed, duplex}``
        rows (``wan``, ``lan1``, …). Port 0 is the Internet port, then LAN 1–N —
        the same numbering as C5400X ``RouterPortStatus``.

        ``unconnected`` / ``unplugged`` mean no link even when the firmware fills
        in a placeholder speed (BE230 reports ``speed: 10`` on an empty LAN). A
        positive speed with ``disconnected`` still means the cable is linked
        (WAN up, no internet), matching the C5400X Network Map.
        """
        data = self.request('admin/status?form=router', 'operation=read')
        if data is None or data == {}:
            return []
        rows = data if isinstance(data, list) else [data]

        fields: dict[int, dict] = {}
        for row in rows:
            if not isinstance(row, dict):
                continue
            name = str(row.get('name') or '').lower()
            wan = fullmatch(r'wan(\d*)', name)
            lan = fullmatch(r'lan(\d+)', name)
            if wan or lan:
                port = int((wan or lan).group(1) or 0)
                entry = fields.setdefault(port, {})
                for key in ('status', 'speed', 'duplex'):
                    if key in row:
                        entry[key] = row[key]
                continue
            # Some firmwares flatten the port table into wan_* / lanN_* keys instead of rows.
            for key, value in row.items():
                match = fullmatch(r'(wan|lan(\d+))_(status|speed|duplex)', str(key))
                if match:
                    fields.setdefault(int(match.group(2) or 0), {})[match.group(3)] = value

        ports = []
        for port in sorted(fields):
            item = fields[port]
            status = str(item.get('status') or '').lower()
            try:
                speed = int(item.get('speed'))
            except (TypeError, ValueError):
                speed = None
            if not speed or speed <= 0:
                speed = None
            duplex = str(item.get('duplex') or '').lower()
            duplex = duplex if duplex in ('full', 'half') else None

            if status in ('unconnected', 'unplugged'):
                # Drop placeholder speed/duplex some firmwares leave on empty ports.
                link_up = False
                speed = None
                duplex = None
            elif speed is not None:
                link_up = True
            else:
                link_up = {'connected': True, 'disconnected': False}.get(status)

            ports.append(RouterPortStatus(
                port=port,
                link_up=link_up,
                negotiated_speed=speed,
                negotiated_duplex=duplex,
            ))
        return ports

    @classmethod
    def _as_port_forward_list(cls, data) -> list:
        """Normalize port-forward load payloads across router firmware.

        AX23 v2 sends a bare list; other firmware uses {"data": [...]} or
        {"list": [...]}. Leave invalid non-empty objects to _as_list so they
        still raise ClientError rather than silently hiding malformed data.
        """
        if isinstance(data, dict):
            for key in ('data', 'list'):
                if isinstance(data.get(key), list):
                    return cls._as_list(data, key, 'IPv4 port forward')
        return cls._as_list(data, 'data', 'IPv4 port forward')

    def get_ipv4_port_forwards(self) -> [IPv4PortForward]:
        """Get the IPv4 virtual-server (port forwarding) rules.

        Verified on SG-class routers (Archer AX23 v2 fw 1.1.2, AX53-era UI);
        the response is a bare list of rows on that firmware, while some
        models wrap rows in a ``data``/``list`` envelope and an empty table
        is ``{}``.
        """
        ipv4_port_forwards = []
        data = self.request(self._url_ipv4_port_forwards, 'operation=load')

        for item in self._as_port_forward_list(data):
            ipv4_port_forwards.append(
                IPv4PortForward(item['name'], get_ip(item['ipaddr']),
                                str(item['external_port']), str(item['internal_port']),
                                str(item['protocol']).upper(),
                                self._str2bool(item['enable'])))

        return ipv4_port_forwards

    @staticmethod
    def _normalize_port_forward(name: str, external_port, internal_port,
                                ipaddr: str, protocol: str) -> dict:
        """Validate and build one virtual-server row payload.

        ``external_port`` accepts a single port ("443") or a range
        ("8000-9000", spaces around ``-`` allowed); ``internal_port`` is a
        single port. ``protocol`` is one of TCP/UDP/ALL (case-insensitive),
        matching the web UI.
        """
        if not name or not str(name).strip():
            raise ClientException('Port forward name must not be empty')

        def port(v, allow_range: bool) -> str:
            text = str(v).strip()
            if allow_range and '-' in text:
                parts = [p.strip() for p in text.split('-')]
            else:
                parts = [text]
            if not 1 <= len(parts) <= (2 if allow_range else 1):
                raise ClientException('Invalid port format: {}'.format(v))
            for part in parts:
                if not part.isdigit() or not 1 <= int(part) <= 65535:
                    raise ClientException('Invalid port: {}'.format(v))
            if len(parts) == 2 and int(parts[0]) > int(parts[1]):
                raise ClientException('Invalid descending port range: {}'.format(v))
            return '{}-{}'.format(parts[0], parts[1]) if len(parts) == 2 else parts[0]

        protocol = str(protocol).upper()
        if protocol not in ('TCP', 'UDP', 'ALL'):
            raise ClientException(
                'protocol must be one of TCP/UDP/ALL, got: {}'.format(protocol))

        ip_text = str(ipaddr).strip()
        parsed_ip = get_ip(ip_text)
        # get_ip soft-falls back to 0.0.0.0; reject that unless the caller
        # explicitly asked for the zero address.
        if str(parsed_ip) == '0.0.0.0' and ip_text != '0.0.0.0':
            raise ClientException('Invalid IP address: {}'.format(ipaddr))

        return {
            'name': str(name).strip(),
            'ipaddr': str(parsed_ip),
            'external_port': port(external_port, allow_range=True),
            'internal_port': port(internal_port, allow_range=False),
            'protocol': protocol,
        }

    def add_ipv4_port_forward(self, name: str, external_port, internal_port,
                              ipaddr: str, protocol: str = 'TCP',
                              enable: bool = True) -> None:
        """Add an IPv4 port forwarding (virtual server) rule.

        ``external_port`` accepts a single port or a "start-end" range;
        ``protocol`` is TCP, UDP or ALL (case-insensitive).
        """
        row = self._normalize_port_forward(name, external_port, internal_port,
                                           ipaddr, protocol)
        row['enable'] = 'on' if enable else 'off'
        path = self._url_ipv4_port_forwards.split('&operation=')[0]
        self.request(path, urlencode({'operation': 'insert', 'new': dumps(row)}))

    def update_ipv4_port_forward(self, name: str, new_name: str | None = None,
                                 external_port=None, internal_port=None,
                                 ipaddr: str | None = None,
                                 protocol: str | None = None,
                                 enable: bool | None = None) -> None:
        """Update an IPv4 port forwarding rule identified by its name.

        The router matches the row by the ``old`` payload, so both the
        previous and the new row contents are sent (same wire format the
        web UI uses). Extra firmware fields on the loaded row are preserved
        in ``old``/``new`` (same approach as ``set_vpn_client_server``).
        Raises ClientException when no rule with ``name`` exists.
        """
        raw = self.request(self._url_ipv4_port_forwards, 'operation=load')
        items = self._as_port_forward_list(raw)
        target = None
        for item in items:
            if item.get('name') == name:
                target = item
                break
        if target is None:
            raise ClientException('Port forward not found: {}'.format(name))

        merged = self._normalize_port_forward(
            new_name if new_name is not None else name,
            external_port if external_port is not None else target['external_port'],
            internal_port if internal_port is not None else target['internal_port'],
            ipaddr if ipaddr is not None else target['ipaddr'],
            protocol if protocol is not None else target['protocol'])
        old = dict(target)
        new = {**target, **merged}
        if enable is not None:
            new['enable'] = 'on' if enable else 'off'
        elif 'enable' in target:
            new['enable'] = target['enable']
        else:
            new['enable'] = 'on'

        path = self._url_ipv4_port_forwards.split('&operation=')[0]
        self.request(path, urlencode({
            'operation': 'update',
            'key': name,
            'new': dumps(new),
            'old': dumps(old),
        }))

    def delete_ipv4_port_forward(self, name: str) -> None:
        """Delete an IPv4 port forwarding rule by name.

        The list is loaded then removed in two requests; if the table
        changes between them, the wrong row could be targeted.
        Duplicate names are not possible in the web UI; when they exist on
        the router the first match is removed.
        """
        raw = self.request(self._url_ipv4_port_forwards, 'operation=load')
        items = self._as_port_forward_list(raw)
        target_idx = None
        for i, item in enumerate(items):
            if item.get('name') == name:
                target_idx = i
                break
        if target_idx is None:
            raise ClientException('Port forward not found: {}'.format(name))

        path = self._url_ipv4_port_forwards.split('&operation=')[0]
        self.request(path, urlencode({
            'operation': 'remove',
            'key': name,
            'index': target_idx,
        }))

    def get_ipv4_dhcp_leases(self) -> [IPv4DHCPLease]:
        dhcp_leases = []
        data = self.request(self._url_ipv4_dhcp_leases, 'operation=load')

        for item in self._as_list(data, 'dhcp_clients', 'DHCP lease'):
            dhcp_leases.append(
                IPv4DHCPLease(get_mac(item['macaddr']), get_ip(item['ipaddr']), item['name'],
                              item['leasetime']))

        return dhcp_leases

    def get_vpn_status(self) -> VPNStatus:
        status = VPNStatus()

        values = [
            self.request(self._url_openvpn, "operation=read"),
            self.request(self._url_pptpd, "operation=read"),
            self.request(self._url_vpnconn_openvpn, "operation=list&vpntype=openvpn"),
            self.request(self._url_vpnconn_pptpd, "operation=list&vpntype=pptp"),
        ]

        status.openvpn_enable = self._status_flag(values[0], 'enabled')
        status.pptpvpn_enable = self._status_flag(values[1], 'enabled')

        status.openvpn_clients_total = len(self._as_list(values[2], 'list', 'OpenVPN clients'))
        status.pptpvpn_clients_total = len(self._as_list(values[3], 'list', 'PPTP clients'))

        return status

    def set_vpn(self, vpn: VPN, enable: bool) -> None:
        path = self._url_openvpn if VPN.OPEN_VPN == vpn else self._url_pptpd
        current_config = self.request(path, "operation=read")
        current_config['enabled'] = "on" if enable else "off"
        data = urlencode(current_config)
        data = "operation=write&{}".format(data)
        self.request(path, data)

    def get_vpn_client_status(self) -> VpnClientStatus:
        """VPN client enable flag, server profiles and device whitelist.

        Accepts bare lists and ``{"list": [...]}`` envelopes (same as reservation
        loads). Raises ``ClientError`` when a required flag, MAC or row shape is
        missing or invalid; unknown protocol still raises ``ClientException``.
        """
        enable_data = self.request(self._url_vpn_client_enable, 'operation=read')
        server_data = self.request(self._url_vpn_client_server, 'operation=load')
        device_data = self.request(self._url_vpn_client_user_list, 'operation=load')

        servers = []
        for item in self._as_list(server_data, 'list', 'VPN profiles'):
            if not isinstance(item, dict):
                raise ClientError('VPN profiles response contains a non-object row')
            try:
                protocol = VpnClientServerProtocol(item.get('type', ''))
            except ValueError:
                raise ClientException('Unknown VPN server protocol: {}'.format(item.get('type')))
            servers.append(VpnClientServer(
                id=item.get('key', ''),
                name=item.get('des', ''),
                protocol=protocol,
                active=self._status_flag(item, 'enable'),
                status=item.get('status'),
            ))

        devices = []
        for item in self._as_list(device_data, 'list', 'VPN devices'):
            if not isinstance(item, dict):
                raise ClientError('VPN devices response contains a non-object row')
            try:
                mac = EUI48(item['mac'])
            except (KeyError, TypeError, ValueError) as exc:
                raise ClientError('Missing or invalid VPN device MAC') from exc
            devices.append(VpnClientDevice(
                _macaddr=mac,
                name=item.get('name', ''),
                enabled=self._status_flag(item, 'access'),
            ))

        return VpnClientStatus(
            enabled=self._status_flag(enable_data, 'enable'),
            servers=servers,
            devices=devices,
        )

    def set_vpn_client(self, enable: bool) -> None:
        self.request(
            self._url_vpn_client_enable,
            urlencode({'operation': 'write', 'enable': 'on' if enable else 'off'}),
        )

    def set_vpn_client_server(self, server_id: str, enable: bool) -> None:
        """Toggle a VPN server on or off by ID.

        When enable=True, the router automatically deactivates all other active servers;
        only one server can be active at a time.
        When enable=False and the server is already inactive, this is a no-op.
        """
        rows = self._as_list(
            self.request(self._url_vpn_client_server, 'operation=load'),
            'list', 'VPN profiles')
        for item in rows:
            if not isinstance(item, dict):
                raise ClientError('VPN profiles response contains a non-object row')
        target = next((item for item in rows if item.get('key') == server_id), None)
        if target is None:
            raise ClientException('VPN server not found: {}'.format(server_id))
        desired = 'on' if enable else 'off'
        if target.get('enable') == desired:
            return
        old = dict(target)
        new = dict(target)
        new['enable'] = desired
        payload = urlencode({
            'operation': 'update',
            'key': target['key'],
            'new': dumps(new),
            'old': dumps(old),
        })
        self.request(self._url_vpn_client_server, payload)

    def set_vpn_client_device(self, mac: str, enable: bool) -> None:
        rows = self._as_list(
            self.request(self._url_vpn_client_user_list, 'operation=load'),
            'list', 'VPN devices')
        for item in rows:
            if not isinstance(item, dict):
                raise ClientError('VPN devices response contains a non-object row')
        normalized = get_mac(mac)
        target = next(
            (item for item in rows if get_mac(item.get('mac', '')) == normalized),
            None)
        if target is None:
            raise ClientException('Device not found in VPN whitelist: {}'.format(mac))
        desired = 'on' if enable else 'off'
        # Try the known format only. Until one write succeeds, send the flat fields
        # first: BE550 rejects the old/new envelope, while AX73 V2 rejects the flat write.
        formats = (self._vpn_client_device_format,) if self._vpn_client_device_format else (
            'flat', 'envelope')
        last_error = None
        for fmt in formats:
            payload = (self._vpn_client_device_flat_payload(target, desired)
                       if fmt == 'flat' else self._vpn_client_device_envelope_payload(target, desired))
            try:
                self.request(self._url_vpn_client_user_list, payload)
            except SessionExpired:
                raise
            except ClientError as error:
                last_error = error
                continue
            self._vpn_client_device_format = fmt
            return
        raise last_error

    @staticmethod
    def _vpn_client_device_flat_payload(target: dict, access: str) -> str:
        # urlencode turns a firmware null into the literal "None".
        return urlencode({
            'operation': 'update',
            'key': target['mac'],
            'name': '' if target.get('name') is None else target.get('name'),
            'mac': target['mac'],
            'access': access,
            'client_type': '' if target.get('client_type') is None else target.get('client_type'),
            'server_des': '' if target.get('server_des') is None else target.get('server_des'),
            'server_key': '' if target.get('server_key') is None else target.get('server_key'),
        })

    @staticmethod
    def _vpn_client_device_envelope_payload(target: dict, access: str) -> str:
        old = dict(target)
        new = dict(target)
        new['access'] = access
        return urlencode({
            'operation': 'update',
            'key': target['mac'],
            'new': dumps(new),
            'old': dumps(old),
        })

    def set_ipv4_dhcps(self, enable: bool) -> None:
        """Turn the LAN IPv4 DHCP server on or off.

        The write must repeat the current pool: a form without ``ipaddr_start``
        or ``ipaddr_end`` raises ``ClientError`` and is not written. Empty DNS
        and domain fields stay omitted, as on the AX55 capture. Some firmwares
        answer a successful write with ``{"success": true}`` and no ``data``
        block, so the flag is re-read afterwards. ``ClientError`` if that flag
        is missing or unreadable, ``ClientException`` if a valid stored flag
        does not match, ``SessionExpired`` if the session ran out.
        """
        data = self.request(self._url_ipv4_dhcps, 'operation=read')
        if not isinstance(data, dict):
            raise ClientError('DHCP server settings response is not an object')
        for key in ('ipaddr_start', 'ipaddr_end'):
            if data.get(key) in (None, ''):
                raise ClientError('DHCP server settings response is missing {}'.format(key))
        payload = {
            'operation': 'write',
            'enable': 'on' if enable else 'off',
        }
        for key in ('leasetime', 'pri_dns', 'snd_dns', 'gateway', 'ipaddr_start', 'ipaddr_end', 'domain'):
            value = data.get(key, '')
            if value != '':
                payload[key] = value

        # Plain request() rejects a successful write with no data block. Encrypted SG
        # raises ClientError for that plaintext answer even with ignore_errors.
        # SessionExpired is a ClientError subclass and must not be swallowed: a later
        # readback that already shows the new flag would otherwise report success.
        try:
            answer = self.request(
                self._url_ipv4_dhcps_write, urlencode(payload), ignore_errors=True)
        except SessionExpired:
            raise
        except ClientError as error:
            answer = error
        if isinstance(answer, dict) and (
                answer.get('errorcode') not in (None, 0, '0')
                or answer.get('success') is False):
            raise ClientError(
                'TplinkRouter - {} - DHCP server write failed: {}'.format(
                    self.__class__.__name__, answer.get('errorcode', answer)))

        stored = self.request(self._url_ipv4_dhcps, 'operation=read')
        if self._status_flag(stored, 'enable') != enable:
            raise ClientException(
                'Router accepted DHCP server enable={} but did not store it'.format(enable))

    def set_ewan_connect(self, enable: bool) -> None:
        """Renew (`True`) or release (`False`) Ethernet WAN DHCP lease. WAN must be DHCP."""
        op = 'renew' if enable else 'release'
        self.request(f'{self._url_wan_ipv4_dynamic}&operation={op}', f'operation={op}')

    @staticmethod
    def _str2bool(v) -> bool | None:
        return str(v).lower() in ("yes", "true", "on", "1") if v is not None else None

    @staticmethod
    def _is_locally_administered_mac(mac) -> bool:
        """True when the U/L bit is set (randomized / MLO link MACs, private Wi-Fi addresses)."""
        try:
            return bool(int(str(mac).replace('-', ':').split(':')[0], 16) & 0x02)
        except (ValueError, TypeError, IndexError):
            return False

    @staticmethod
    def _map_wire_type(data: str | None, host: bool = True) -> Connection:
        result = Connection.UNKNOWN
        if data is None:
            return result
        if data == 'wired':
            result = Connection.WIRED
        elif data.startswith('2.4'):
            result = Connection.HOST_2G if host else Connection.GUEST_2G
        elif data.startswith('5'):
            result = Connection.HOST_5G if host else Connection.GUEST_5G
        elif data.startswith('6'):
            result = Connection.HOST_6G if host else Connection.GUEST_6G
        elif data.startswith('iot_2'):
            result = Connection.IOT_2G
        elif data.startswith('iot_5'):
            result = Connection.IOT_5G
        elif data.startswith('iot_6'):
            result = Connection.IOT_6G
        elif data == 'mlo':
            # game_accelerator deviceTag on BE/GE firmwares (e.g. Archer GE800); #233
            result = Connection.HOST_MLO
        return result


class TplinkRouterJson(TplinkBaseRouter):
    def __init__(self, host: str, password: str, username: str = 'admin', logger: Logger = None,
                 verify_ssl: bool = True, timeout: int = 30) -> None:
        super().__init__(host, password, username, logger, verify_ssl, timeout)
        self._headers_request['Content-Type'] = 'application/json'

    def request(self, path: str, data: str, ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
        # BE805 wants a JSON body, not form-urlencoded, and `operation` in the query
        # for firmware/dhcp/vpn. Other keys stay in the body if already on the path.
        if isinstance(data, str) and '=' in data:
            try:
                # content is like "operation=read&form=..."
                # vpn_user_list updates send explicit empty metadata. Other JSON
                # writes, including set_vpn() read-back, historically omitted blanks.
                parsed = dict(parse_qsl(
                    data, keep_blank_values='form=vpn_user_list' in path))

                for key, value in parsed.items():
                    if f'{key}=' not in path:
                        path += f"&{key}={quote(value, safe='')}"

                data = dumps(parsed)
            except Exception:
                pass
        return super().request(path, data, ignore_response, ignore_errors)


class TplinkRouter(TplinkEncryption, TplinkRouterJson):
    def __init__(self, host: str, password: str, username: str = 'admin', logger: Logger = None,
                 verify_ssl: bool = True, timeout: int = 30) -> None:
        super().__init__(host, password, username, logger, verify_ssl, timeout)

        self._url_firmware = 'admin/firmware?form=upgrade'
        self._url_ipv4_reservations = 'admin/dhcps?form=reservation'
        self._url_ipv4_dhcp_leases = 'admin/dhcps?form=client'
        self._url_ipv4_port_forwards = 'admin/nat?form=vs'
        self._url_smart_network = 'admin/smart_network?form=game_accelerator'
        self._url_easymesh_device_list = 'admin/easymesh_network?form=get_mesh_device_list_all'
        self._url_easymesh_sclient_list = 'admin/easymesh_network?form=mesh_sclient_list_all'
        self._url_easymesh_sclient_detail = 'admin/easymesh_network?form=mesh_sclient_detail'
        self._url_onemesh_topology = 'admin/onemesh_network?form=mesh_topology'
        self._url_openvpn = 'admin/openvpn?form=config'
        self._url_pptpd = 'admin/pptpd?form=config'
        self._url_vpnconn_openvpn = 'admin/vpnconn?form=config'
        self._url_vpnconn_pptpd = 'admin/vpnconn?form=config'
        self._url_ipv4_dhcps = 'admin/dhcps?form=setting'
        self._url_ipv4_dhcps_write = 'admin/dhcps?form=setting'


class TplinkRouterV1_11(TplinkRouterJson):
    """
    Router client for newer TP-Link firmware (1.11.0+) that uses simplified
    RSA-only authentication without AES encryption wrapper.

    Based on fix from: https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/90
    """

    def __init__(self, host: str, password: str, username: str = 'admin', logger: Logger = None,
                 verify_ssl: bool = True, timeout: int = 30) -> None:
        super().__init__(host, password, username, logger, verify_ssl, timeout)
        self._pwdNN = ''
        self._pwdEE = ''
        # None until a VPN client form answers, then True for JSON or False for a form body.
        # AX73 V2 firmware 1.3.1 rejects the JSON transport on admin/vpn client forms.
        self._vpn_client_json: bool | None = None

    def request(self, path: str, data: str, ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
        if not self._is_vpn_client_form(path):
            return super().request(path, data, ignore_response, ignore_errors)
        if self._vpn_client_json is False:
            return self._request_vpn_form_body(path, data, ignore_response, ignore_errors)
        try:
            result = super().request(path, data, ignore_response, ignore_errors)
        except SessionExpired:
            raise
        except ClientError:
            # After JSON has worked once, a later failure is retried by the caller.
            if self._vpn_client_json is True:
                raise
            result = self._request_vpn_form_body(path, data, ignore_response, ignore_errors)
            self._vpn_client_json = False
            return result
        self._vpn_client_json = True
        return result

    def _request_vpn_form_body(self, path: str, data: str, ignore_response: bool = False,
                               ignore_errors: bool = False) -> dict | None:
        headers = self._headers_request
        # Copy so the JSON Content-Type on this client is unchanged after the form call.
        self._headers_request = {**headers, 'Content-Type': 'application/x-www-form-urlencoded'}
        try:
            # Skip the JSON rewrite: this firmware wants operation in the form body.
            return TplinkBaseRouter.request(self, path, data, ignore_response, ignore_errors)
        finally:
            self._headers_request = headers

    @staticmethod
    def _is_vpn_client_form(path: str) -> bool:
        return (path.startswith('admin/vpn?form=enable')
                or path.startswith('admin/vpn?form=server')
                or path.startswith('admin/vpn?form=vpn_user_list'))

    def supports(self) -> bool:
        """Check if this client can handle the router (new firmware with RSA-only auth)."""
        if len(self.password) > 125:
            return False

        try:
            self._request_pwd()
            # V1_11 uses 2048-bit RSA = 512 hex chars, older firmware uses 1024-bit = 256 chars
            if len(self._pwdNN) >= 512:
                self.authorize()
                self.logout()
                return True
        except Exception:
            pass

        return False

    def _request_pwd(self) -> None:
        """Get RSA public key for password encryption."""
        url = '{}/cgi-bin/luci/;stok=/login?form=keys'.format(self.host)

        response = post(
            url,
            params={'operation': 'read'},
            timeout=self.timeout,
            verify=self._verify_ssl,
        )

        try:
            data = response.json()
            self._pwdNN = data[self._data_block]['password'][0]
            self._pwdEE = data[self._data_block]['password'][1]
        except Exception as e:
            error = ('TplinkRouterV1_11 - {} - Failed to get encryption keys! Error - {}; Response - {}'
                     .format(self.__class__.__name__, e, response.text))
            if self._logger:
                self._logger.debug(error)
            raise ClientException(error)

    def authorize(self) -> None:
        """Authorize using simplified RSA-only authentication (no AES encryption)."""
        # These firmwares generate a new RSA key pair on every boot. A key cached
        # from the previous session makes every login fail after a reboot, and each
        # failed login counts toward the web UI lockout. login?form=keys is
        # unauthenticated, so refresh it on every authorize (same as SG / C5400X).
        self._request_pwd()

        encrypted_pwd = EncryptionWrapper.rsa_encrypt(self.password, self._pwdNN, self._pwdEE)

        url = '{}/cgi-bin/luci/;stok=/login?form=login'.format(self.host)
        response = post(
            url,
            data='operation=login&password={}'.format(encrypted_pwd),
            headers=self._headers_login,
            timeout=self.timeout,
            verify=self._verify_ssl,
        )

        try:
            data = response.json()
            if isinstance(data, dict) and not data.get('success'):
                error_info = data.get(self._data_block) or {}
                if not isinstance(error_info, dict):
                    error_info = {}
                # Some firmwares put errorcode at the top level and the lockout
                # counters in data (same shape as TplinkRouterSG / #262).
                errorcode = (data.get('errorcode')
                             or error_info.get('errorcode')
                             or 'unknown error')
                parts = ['{}={}'.format(key, error_info[key])
                         for key in ('failureCount', 'attemptsAllowed', 'remainTime')
                         if key in error_info]
                detail = ' ({})'.format(', '.join(parts)) if parts else ''
                raise ClientException(
                    '{} - Login failed: {}{}'.format(self.__class__.__name__, errorcode, detail)
                )

            self._stok = data[self._data_block]['stok']

            if 'set-cookie' in response.headers:
                regex_result = search(r'sysauth=([^;]+)', response.headers['set-cookie'])
                if regex_result:
                    self._sysauth = regex_result.group(1)

            self._logged = True

        except ClientException:
            raise
        except Exception as e:
            error = ('TplinkRouterV1_11 - {} - Cannot authorize! Error - {}; Response - {}'
                     .format(self.__class__.__name__, e, response.text))
            if self._logger:
                self._logger.debug(error)
            raise ClientException(error)
