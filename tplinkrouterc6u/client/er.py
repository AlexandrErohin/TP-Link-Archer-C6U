from json import dumps
from logging import Logger
from re import match
from requests import Session
from tplinkrouterc6u.client_abstract import AbstractRouter
from tplinkrouterc6u.common.dataclass import (Device, Firmware, IPv4DHCPLease, IPv4Reservation, IPv4Status,
                                              RouterPortStatus, Status)
from tplinkrouterc6u.common.encryption import EncryptionWrapperNoPadding
from tplinkrouterc6u.common.exception import AuthorizeError, ClientError, ClientException, SessionExpired
from tplinkrouterc6u.common.helper import get_ip, get_mac
from tplinkrouterc6u.common.package_enum import Connection


class TPLinkERClient(AbstractRouter):
    """Omada gateways (ER605) in standalone mode, without an Omada controller.

    The URLs look like the Archer LuCI ones, but the body is a JSON object in the ``data`` form field, the
    answer has a string ``error_code`` instead of ``success``, and only the password is encrypted.
    """

    _WRONG_CREDENTIALS = ('700', '701', '702')
    _LOCKED = '709'
    _ANOTHER_USER = '710'
    _SESSION_LOST = ('703', '704', '710', '711')

    def __init__(self, host: str, password: str, username: str = 'admin', logger: Logger = None,
                 verify_ssl: bool = True, timeout: int = 30) -> None:
        super().__init__(host, password, username, logger, verify_ssl, timeout)
        self._session = Session()
        self._stok = ''

    def supports(self) -> bool:
        try:
            self._get_rsa_key()
            return True
        except Exception:
            return False

    def authorize(self) -> None:
        self._stok = ''
        self._session.cookies.clear()

        nn, ee = self._get_rsa_key()
        # The page encrypts '<password>_<uptime>'. The router counts a wrong uptime as a failed login,
        # so it is read right before every login and never guessed.
        locale = self._post('locale?form=lang', {'operation': 'read'}).get('result')
        uptime = locale.get('uptime') if isinstance(locale, dict) else None
        if uptime is None:
            raise ClientException('TplinkRouter - ER - Cannot authorize! The router did not return its uptime')

        response = self._call('login?form=login', 'login', {
            'username': self.username,
            'password': EncryptionWrapperNoPadding.rsa_encrypt_no_padding(
                '{}_{}'.format(self.password, uptime), nn, ee),
        })
        code = self._error_code(response)
        if code in self._WRONG_CREDENTIALS:
            raise AuthorizeError('TplinkRouter - ER - Cannot authorize! Wrong username or password')
        if code == self._LOCKED:
            raise AuthorizeError('TplinkRouter - ER - Cannot authorize! Login is locked after too many failed attempts')
        if code == self._ANOTHER_USER:
            raise ClientException('TplinkRouter - ER - Cannot authorize! Another user is logged in')
        result = response.get('result')
        if code != '0' or not isinstance(result, dict) or not result.get('stok'):
            raise ClientException('TplinkRouter - ER - Cannot authorize! Error code - {}'.format(code))
        self._stok = result['stok']

    def logout(self) -> None:
        if not self._stok:
            return
        try:
            self._request('admin/system?form=logout', 'set')
        except SessionExpired:
            pass
        self._stok = ''

    def get_firmware(self) -> Firmware:
        data = self._read_dict('admin/firmware?form=upgrade')
        return Firmware(data.get('hardware_version', ''), data.get('model', ''), data.get('firmware_version', ''))

    def get_status(self) -> Status:
        lan, wan = self._get_interfaces()
        usage = self._read_dict('admin/sys_status?form=all_usage')

        status = Status()
        status._lan_macaddr = get_mac(lan.get('macaddr'))
        status._lan_ipv4_addr = get_ip(lan.get('ipaddr'))
        if wan is not None:
            status._wan_macaddr = get_mac(wan.get('macaddr'))
            status._wan_ipv4_addr = get_ip(wan.get('ipaddr'))
            status._wan_ipv4_gateway = get_ip(wan.get('gateway'))
            status.conn_type = wan.get('t_proto')
            status.internet_status = {True: 'connected', False: 'disconnected'}.get(wan.get('t_isup'))
        status.cpu_usage = self._usage(usage.get('cpu_usage'))
        status.mem_usage = self._usage(usage.get('mem_usage'))

        status.devices = self._get_devices()
        # The gateway cannot tell a wired client from one behind an access point.
        status.wired_total = status.clients_total = len(status.devices)
        return status

    def get_ipv4_status(self) -> IPv4Status:
        lan, wan = self._get_interfaces()

        status = IPv4Status()
        status._lan_macaddr = get_mac(lan.get('macaddr'))
        status._lan_ipv4_ipaddr = get_ip(lan.get('ipaddr'))
        status._lan_ipv4_netmask = get_ip(lan.get('netmask'))
        if wan is not None:
            status._wan_macaddr = get_mac(wan.get('macaddr'))
            status._wan_ipv4_ipaddr = get_ip(wan.get('ipaddr'))
            status._wan_ipv4_gateway = get_ip(wan.get('gateway'))
            status._wan_ipv4_conntype = wan.get('t_proto') or ''
            status._wan_ipv4_netmask = get_ip(wan.get('netmask'))
            status._wan_ipv4_pridns = get_ip(wan.get('dns1'))
            status._wan_ipv4_snddns = get_ip(wan.get('dns2'))
        return status

    def get_ipv4_dhcp_leases(self) -> list[IPv4DHCPLease]:
        return [IPv4DHCPLease(get_mac(item.get('macaddr')), get_ip(item.get('ipaddr')), item.get('name') or '',
                              str(item.get('leasetime') or ''))
                for item in self._read_list('admin/dhcps?form=client')]

    def get_ipv4_reservations(self) -> list[IPv4Reservation]:
        return [IPv4Reservation(get_mac(item.get('mac')), get_ip(item.get('ip')), item.get('note') or '',
                                item.get('enable') == 'on')
                for item in self._read_list('admin/dhcps?form=reservation')]

    def get_port_status(self) -> list[RouterPortStatus]:
        # Ports keep the numbers printed on the case. There is no port 0: which ports are WAN is configurable.
        ports = []
        for item in self._read_list('admin/switch?form=state'):
            try:
                port = int(item['port'])
            except (KeyError, TypeError, ValueError):
                raise ClientError('TplinkRouter - ER - The router did not return a port number')
            # '1000M', or '---' without a link
            speed = match(r'\d+', str(item.get('speed') or ''))
            duplex = str(item.get('duplex') or '').lower()
            ports.append(RouterPortStatus(
                port=port,
                link_up={'connected': True, 'disconnected': False}.get(item.get('state')),
                negotiated_speed=int(speed.group()) if speed else None,
                negotiated_duplex=duplex if duplex in ('full', 'half') else None,
            ))
        return ports

    def reboot(self) -> None:
        self._request('admin/firmware?form=config', 'reboot')

    def set_wifi(self, wifi: Connection, enable: bool) -> None:
        raise NotImplementedError('{} does not support set_wifi'.format(type(self).__name__))

    def _get_interfaces(self) -> tuple[dict, dict | None]:
        """Return the first LAN and the WAN in use: the first one that is up, else the first one."""
        rows = self._as_list(self._read_dict('admin/interface?form=status2').get('normal'), 'interface')
        lans = [row for row in rows if str(row.get('t_name')).startswith('LAN')]
        wans = [row for row in rows if str(row.get('t_name')).startswith('WAN')]
        if not lans:
            raise ClientError('TplinkRouter - ER - The router did not return its LAN interface')
        return lans[0], next((row for row in wans if row.get('t_isup')), wans[0] if wans else None)

    def _get_devices(self) -> list[Device]:
        try:
            hostnames = {lease.macaddress: lease.hostname for lease in self.get_ipv4_dhcp_leases()}
        except SessionExpired:
            raise
        except ClientError:
            # Only names come from here. The ARP table also has clients with a static address.
            hostnames = {}

        devices = {}
        for item in self._read_list('admin/arplist?form=getlist'):
            mac = get_mac(item.get('mac'))
            # The WAN side of the table holds the provider's gateway, and an unanswered request has no MAC.
            if str(item.get('interface')).startswith('WAN') or not int(mac) or mac in devices:
                continue
            devices[mac] = Device(Connection.WIRED, mac, get_ip(item.get('ipaddr')), hostnames.get(mac, ''))
        return list(devices.values())

    def _get_rsa_key(self) -> tuple[str, str]:
        response = self._call('login?form=login', 'get')
        try:
            nn, ee = response['result']['password']
            int(nn, 16), int(ee, 16)
        except (KeyError, TypeError, ValueError):
            raise ClientException('TplinkRouter - ER - Cannot authorize! The router did not return its RSA key')
        return nn, ee

    def _read_dict(self, path: str) -> dict:
        data = self._request(path, 'get')
        if not isinstance(data, dict):
            raise ClientError('TplinkRouter - ER - Unexpected answer to {}'.format(path))
        return data

    def _read_list(self, path: str) -> list[dict]:
        return self._as_list(self._request(path, 'get'), path)

    def _request(self, path: str, method: str) -> dict | list | None:
        if not self._stok:
            raise ClientException('Not authorised')
        response = self._call(path, method)
        code = self._error_code(response)
        if code in self._SESSION_LOST:
            raise SessionExpired('TplinkRouter - ER - Session expired, {} answered {}'.format(path, code))
        if code != '0':
            raise ClientError('TplinkRouter - ER - {} failed, error code - {}'.format(path, code))
        return response.get('result')

    def _call(self, path: str, method: str, params: dict | None = None) -> dict:
        data = {'method': method}
        if params is not None:
            data['params'] = params
        return self._post(path, {'data': dumps(data, separators=(',', ':'))})

    def _post(self, path: str, body: dict) -> dict:
        response = self._session.post(
            '{}/cgi-bin/luci/;stok={}/{}'.format(self.host, self._stok, path),
            data=body,
            headers={'Referer': '{}/webpages/login.html'.format(self.host)},
            timeout=self.timeout,
            verify=self._verify_ssl,
        )
        try:
            data = response.json()
        except ValueError:
            data = None
        if not isinstance(data, dict):
            # A form that the firmware lacks, or that misses a parameter, answers with the text of a Lua error.
            raise ClientError('TplinkRouter - ER - {} did not return JSON, HTTP status - {}'.format(
                path, response.status_code))
        return data

    @staticmethod
    def _error_code(response: dict) -> str:
        return str(response.get('error_code'))

    @staticmethod
    def _as_list(data: dict | list | None, name: str) -> list[dict]:
        # An empty table is {} or missing
        if not data:
            return []
        if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
            raise ClientError('TplinkRouter - ER - Unexpected list in {}'.format(name))
        return data

    @staticmethod
    def _usage(data: dict | None) -> float | None:
        """Average of the percentages: one per CPU core, or the only one for memory."""
        try:
            values = [float(value) for value in data.values()]
        except (AttributeError, TypeError, ValueError):
            return None
        if not values or not all(0 <= value <= 100 for value in values):
            return None
        return round(sum(values) / len(values) / 100, 4)
