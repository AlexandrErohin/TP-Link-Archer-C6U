from base64 import b64decode
from json import dumps
from time import sleep
from requests.exceptions import ConnectionError, Timeout
from collections.abc import Callable
from logging import Logger
from tplinkrouterc6u.common.helper import get_ip, get_mac, get_value
from tplinkrouterc6u.common.package_enum import Connection
from tplinkrouterc6u.common.dataclass import (
    Firmware, Status, Device, IPv4Status, LTEStatus, MeshNode, MeshApClients, MeshClient,
)
from tplinkrouterc6u.client_abstract import AbstractRouter
from tplinkrouterc6u.client.c6u import TplinkEncryption
from tplinkrouterc6u.common.exception import ClientException, ClientError


class TPLinkDecoClient(TplinkEncryption, AbstractRouter):
    # Deco meshes with many clients routinely need >30s for a full get_status()
    # poll when one endpoint (often client_list) is slow; 60s keeps that survivable.
    _DEFAULT_TIMEOUT = 60
    # Total attempts = _RETRY_MAX + 1 (initial try plus this many retries).
    _RETRY_MAX = 2

    def __init__(self, host: str, password: str, username: str = 'admin', logger: Logger = None,
                 verify_ssl: bool = True, timeout: int = _DEFAULT_TIMEOUT) -> None:
        super().__init__(host, password, username, logger, verify_ssl, timeout)

        self._headers_request = {'Content-Type': 'application/json'}
        self._headers_login = {'Content-Type': 'application/json'}
        self._data_block = 'result'

    # supports() stays the cheap TplinkEncryption keys probe. SG-stack Halo units
    # are claimed earlier by TplinkDecoSGRouter in TplinkRouterProvider.get_clients().

    def logout(self) -> None:
        self.request('admin/system?form=logout', dumps({'operation': 'logout'}), True)
        self._reset_session()

    def set_wifi(self, wifi: Connection, enable: bool) -> None:
        bands = {
            Connection.HOST_2G: ('band2_4', 'host'),
            Connection.GUEST_2G: ('band2_4', 'guest'),
            Connection.HOST_5G: ('band5_1', 'host'),
            Connection.GUEST_5G: ('band5_1', 'guest'),
            Connection.HOST_6G: ('band6', 'host'),
            Connection.GUEST_6G: ('band6', 'guest'),
        }
        if wifi not in bands:
            # Only host/guest × 2.4/5/6 GHz are mapped; anything else would
            # previously fall through and silently toggle the 2.4 GHz guest network.
            raise ClientException(f'Unsupported wifi connection for Deco set_wifi: {wifi}')
        band, network = bands[wifi]
        params = {band: {network: {'enable': enable}}}

        self.request('admin/wireless?form=wlan', dumps({'operation': 'write', 'params': params}))

    def reboot(self) -> None:
        devices = self._fetch_devices()
        self.request('admin/device?form=system', dumps({
            'operation': 'reboot',
            'params': {'mac_list': [{"mac": item['mac']} for item in devices]}}))

    def get_firmware(self) -> Firmware:
        devices = self._fetch_devices()

        for item in devices:
            if item.get('role') != 'master' and len(devices) != 1:
                continue
            firmware = Firmware(item.get('hardware_ver', ''),
                                item.get('device_model', ''),
                                item.get('software_ver', ''))

        return firmware

    def get_mesh_nodes(self) -> list[MeshNode]:
        """Return every unit of the mesh, master included, as the router reports it now."""
        devices = self._fetch_devices()

        nodes = []
        for item in devices:
            signal = item.get('signal_strength') or {}
            rx = item.get('rx_rate_list') or {}
            tx = item.get('tx_rate_list') or {}
            ip = item.get('device_ip')
            parent = item.get('previous')

            nodes.append(MeshNode(
                _macaddr=get_mac(item.get('mac')),
                name=item.get('nickname', ''),
                role=item.get('role', ''),
                # The shared connection state; Deco reports it as group_status, in EasyMesh's vocabulary.
                status=item.get('group_status'),
                model=item.get('device_model', ''),
                _ipaddr=get_ip(ip) if ip else None,
                hardware_version=item.get('hardware_ver'),
                firmware_version=item.get('software_ver'),
                internet_status=item.get('inet_status'),
                group_status=item.get('group_status'),
                signal_2g=self._to_int(signal.get('band2_4')),
                signal_5g=self._to_int(signal.get('band5')),
                rx_rate_2g=self._to_int(rx.get('band2_4')),
                rx_rate_5g=self._to_int(rx.get('band5')),
                tx_rate_2g=self._to_int(tx.get('band2_4')),
                tx_rate_5g=self._to_int(tx.get('band5')),
                # A master reports an empty 'previous'; only slaves have a parent.
                _parent_macaddr=get_mac(parent) if parent else None,
                wired_ports=self._to_int(item.get('port_count')),
            ))

        return nodes

    def get_mesh_clients(self) -> list[MeshApClients]:
        """Return mesh APs with the clients associated to each unit.

        ``get_status()`` reads one ``client_list`` with ``device_mac=default``,
        which carries no node identity. Each unit MAC returns only that unit's
        clients, so callers can merge ``ap_name`` onto status devices by MAC.
        Per-node queries stay here: ``client_list`` is already a slow Deco
        endpoint, and a status poll must not become one extra request per unit.
        Deco client rows have no RSSI, so ``MeshClient.signal`` stays ``None``.
        A failed per-node ``client_list`` skips that AP.
        """
        aps = []
        for item in self._fetch_devices():
            if not isinstance(item, dict) or not item.get('mac'):
                continue
            ap_mac = item['mac']
            try:
                data = self.request(
                    'admin/client?form=client_list',
                    dumps({"operation": "read", "params": {"device_mac": ap_mac}}),
                ) or {}
            except Exception:
                # One satellite must not drop attribution for the rest of the mesh.
                continue
            clients = []
            client_list = data.get('client_list')
            if not isinstance(client_list, list):
                client_list = []
            for nclient in client_list:
                if not isinstance(nclient, dict) or not nclient.get('mac') or not nclient.get('online'):
                    continue
                client = MeshClient()
                client._macaddr = get_mac(nclient['mac'])
                if nclient.get('ip'):
                    client._ipaddr = get_ip(nclient['ip'])
                name = nclient.get('name')
                client.hostname = self._decode_name(name) if name is not None else None
                client.connection_type = nclient.get('connection_type')
                # Deco marks guest/main/iot on ``interface``; there is no EasyMesh guest flag.
                client.guest = nclient.get('interface')
                client.device_type = nclient.get('client_type')
                wire_type = nclient.get('wire_type')
                if wire_type == 'wired':
                    client.is_wired = True
                elif wire_type == 'wireless':
                    client.is_wired = False
                clients.append(client)
            ap_entry = MeshApClients()
            ap_entry.name = item.get('nickname', '')
            ap_entry._macaddr = get_mac(ap_mac)
            ap_entry.clients = clients
            aps.append(ap_entry)
        return aps

    @staticmethod
    def _to_int(value) -> int | None:
        """The firmware mixes ints and numeric strings across these fields."""
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    def _fetch_devices(self) -> list:
        return self.request('admin/device?form=device_list', dumps({"operation": "read"})).get(
            'device_list', [])

    def get_status(self) -> Status:
        data = self.request('admin/network?form=wan_ipv4', dumps({'operation': 'read'}))

        status = Status()
        wan_info = get_value(data, ['wan', 'ip_info']) or get_value(data, ['wan', 'mobile_cpe']) or {}
        element = wan_info.get('mac')
        status._wan_macaddr = get_mac(element) if element else None
        status._lan_macaddr = get_mac(get_value(data, ['lan', 'ip_info', 'mac']))
        element = wan_info.get('ip')
        status._wan_ipv4_addr = get_ip(element) if element else None
        element = get_value(data, ['lan', 'ip_info', 'ip'])
        status._lan_ipv4_addr = get_ip(element) if element else None
        element = wan_info.get('gateway')
        status._wan_ipv4_gateway = get_ip(element) if element else None
        status.conn_type = get_value(data, ['wan', 'dial_type'])

        try:
            data = self.request('admin/network?form=performance', dumps({"operation": "read"}))
            status.mem_usage = data.get('mem_usage')
            status.cpu_usage = data.get('cpu_usage')
        except (ClientError, ConnectionError, Timeout) as e:
            if self._logger:
                self._logger.warning(
                    'TplinkRouter - %s - optional performance read failed; continuing without '
                    'CPU/mem metrics. Error - %s',
                    self.__class__.__name__, e)

        try:
            data = self.request('admin/wireless?form=wlan', dumps({'operation': 'read'}))
            status.wifi_2g_enable = get_value(data, ['band2_4', 'host', 'enable'])
            status.guest_2g_enable = get_value(data, ['band2_4', 'guest', 'enable'])
            status.wifi_5g_enable = get_value(data, ['band5_1', 'host', 'enable'])
            status.guest_5g_enable = get_value(data, ['band5_1', 'guest', 'enable'])
            status.wifi_6g_enable = get_value(data, ['band6', 'host', 'enable'])
            status.guest_6g_enable = get_value(data, ['band6', 'guest', 'enable'])
        except (ClientError, ConnectionError, Timeout) as e:
            # Intermittent X50-5G Lua dispatcher faults / connection resets (HA #458)
            # must not fail the whole poll — clients and mesh stay available.
            if self._logger:
                self._logger.warning(
                    'TplinkRouter - %s - optional wlan read failed; continuing without Wi-Fi '
                    'enable flags. Error - %s',
                    self.__class__.__name__, e)

        devices = []
        data = self.request('admin/client?form=client_list', dumps(
            {"operation": "read", "params": {"device_mac": "default"}})).get('client_list', [])

        for item in data:
            if not item.get('online'):
                continue
            conn = self._map_wire_type(item)
            if conn == Connection.WIRED:
                status.wired_total += 1
            elif conn.is_host_wifi():
                status.wifi_clients_total += 1
            elif conn.is_guest_wifi():
                status.guest_clients_total += 1
            elif conn.is_iot():
                if status.iot_clients_total is None:
                    status.iot_clients_total = 0
                status.iot_clients_total += 1

            device = Device(conn,
                            get_mac(item.get('mac', '00:00:00:00:00:00')),
                            get_ip(item.get('ip', '0.0.0.0')),
                            self._decode_name(item['name']))
            device.down_speed = item.get('down_speed')
            device.up_speed = item.get('up_speed')
            devices.append(device)

        status.clients_total = (status.wired_total + status.wifi_clients_total + status.guest_clients_total
                                + (0 if status.iot_clients_total is None else status.iot_clients_total))
        status.devices = devices

        return status

    def get_ipv4_status(self) -> IPv4Status:
        ipv4_status = IPv4Status()
        data = self.request('admin/network?form=wan_ipv4', dumps({'operation': 'read'}))
        wan_info = get_value(data, ['wan', 'ip_info']) or get_value(data, ['wan', 'mobile_cpe']) or {}
        element = wan_info.get('mac')
        ipv4_status._wan_macaddr = get_mac(element if element else '00:00:00:00:00:00')
        element = wan_info.get('ip')
        ipv4_status._wan_ipv4_ipaddr = get_ip(element) if element else None
        element = wan_info.get('gateway')
        ipv4_status._wan_ipv4_gateway = get_ip(element) if element else None
        element = get_value(data, ['wan', 'dial_type'])
        ipv4_status._wan_ipv4_conntype = element if element else ''
        element = wan_info.get('mask')
        ipv4_status._wan_ipv4_netmask = get_ip(element) if element else None
        element = wan_info.get('dns1')
        ipv4_status._wan_ipv4_pridns = get_ip(element if element else '0.0.0.0')
        element = wan_info.get('dns2')
        ipv4_status._wan_ipv4_snddns = get_ip(element if element else '0.0.0.0')
        element = get_value(data, ['lan', 'ip_info', 'mac'])
        ipv4_status._lan_macaddr = get_mac(element if element else '00:00:00:00:00:00')
        element = get_value(data, ['lan', 'ip_info', 'ip'])
        ipv4_status._lan_ipv4_ipaddr = get_ip(element if element else '0.0.0.0')
        ipv4_status.lan_ipv4_dhcp_enable = False
        element = get_value(data, ['lan', 'ip_info', 'mask'])
        ipv4_status._lan_ipv4_netmask = get_ip(element if element else '0.0.0.0')

        return ipv4_status

    def get_lte_status(self) -> LTEStatus:
        data = self.request('admin/network?form=internet', dumps({"operation": "read"}))
        status = LTEStatus()
        cpe = data.get('mobile_cpe', {})

        status.enable = 1 if cpe.get('dial_status') == 'connected' else 0
        status.connect_status = 1 if cpe.get('dial_status') == 'connected' else 0

        network_type_map = {
            'lte': 3,
            'lte_plus': 7,
            '5g_nr': 8,
            '5g_nsa': 8,
            '5g_sa': 8,
            'wcdma': 2,
            'gsm': 1,
        }
        status.network_type = network_type_map.get(cpe.get('network_type', ''), 0)

        sim_status_map = {
            'ready': 3,
            'locked': 4,
            'absent': 1,
            'error': 2,
        }
        status.sim_status = sim_status_map.get(cpe.get('sim_status', ''), 0)

        status.total_statistics = cpe.get('data_usage')
        status.cur_rx_speed = cpe.get('downlink_rate')
        status.cur_tx_speed = cpe.get('uplink_rate')

        sig = cpe.get('signal_strength')
        status.sig_level = round(sig / 25) if sig is not None else None

        status.rsrp = cpe.get('rsrp')
        status.rsrq = cpe.get('rsrq')

        snr = cpe.get('snr')
        status.snr = round(snr * 10) if snr is not None else None

        profile = cpe.get('profile_name')
        if profile:
            status.isp_name = self._decode_name(profile)

        return status

    def authorize(self) -> None:
        try:
            self._retry_request(self._authorize_fresh)
        except Timeout as err:
            # A hung login POST while keys/auth still answer is a known Deco
            # firmware stall; retries will not un-stick it — reboot the main node.
            raise ClientException(
                'TplinkRouter - {} - authorize timed out after retries. '
                'If the Deco web UI still works, reboot the main node '
                '(power-cycle or Tether "Restart network").'
                .format(self.__class__.__name__)
            ) from err

    def _authorize_fresh(self) -> None:
        """Clear session/RSA material so each attempt starts a clean handshake."""
        self._reset_session()
        super().authorize()

    def _reset_session(self) -> None:
        self._logged = False
        self._stok = ''
        self._sysauth = ''
        self._pwdNN = ''
        self._seq = ''

    def request(self, path: str, data: str, ignore_response: bool = False, ignore_errors: bool = False) -> dict | None:
        return self._retry_request(self._request_with_reauth, path, data, ignore_response, ignore_errors)

    def _request_with_reauth(self, path: str, data: str, ignore_response: bool = False,
                             ignore_errors: bool = False) -> dict | None:
        try:
            return super().request(path, data, ignore_response, ignore_errors)
        except ClientError:
            # Deco allows only one admin session; another login (app/UI/script)
            # evicts ours and subsequent calls fail quickly with ClientError.
            self.authorize()
            return super().request(path, data, ignore_response, ignore_errors)

    def _retry_request(self, callback: Callable, *args):
        retries = 0
        while True:
            try:
                return callback(*args)
            except Timeout as err:
                if retries >= self._RETRY_MAX:
                    raise err
                retries += 1
                # Back off so a wedged login endpoint is not hammered immediately.
                sleep(min(2 ** retries, 8))

    def _map_wire_type(self, data: dict) -> Connection:
        if data.get('wire_type') == 'wired':
            return Connection.WIRED
        mapping = {'band2_4': {'main': Connection.HOST_2G, 'guest': Connection.GUEST_2G, 'iot': Connection.IOT_2G},
                   'band5': {'main': Connection.HOST_5G, 'guest': Connection.GUEST_5G, 'iot': Connection.IOT_5G},
                   'band6': {'main': Connection.HOST_6G, 'guest': Connection.GUEST_6G, 'iot': Connection.IOT_6G}
                   }
        result = get_value(mapping, [data.get('connection_type'), data.get('interface')])

        return result if result else Connection.UNKNOWN

    @staticmethod
    def _get_login_data(crypted_pwd: str) -> str:
        data = {
            "params": {"password": crypted_pwd},
            "operation": "login",
        }

        return dumps(data)

    def _is_valid_response(self, data: dict) -> bool:
        return 'error_code' in data and data['error_code'] == 0

    def _decode_name(self, data: str) -> str:
        try:
            return b64decode(data).decode()
        except Exception:
            return data
