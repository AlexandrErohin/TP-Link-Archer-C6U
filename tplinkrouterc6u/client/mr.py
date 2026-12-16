from hashlib import md5, sha256
from re import search
from time import time, sleep
from urllib.parse import quote
from requests import Session, Response
from datetime import timedelta, datetime
from logging import Logger
from tplinkrouterc6u.common.helper import (
    get_ip, get_ipv6, get_mac, get_value, escape_act_attr_value, unescape_act_attr_value,
)
from tplinkrouterc6u.common.encryption import EncryptionWrapperMR, EncryptionWrapperMRGCM, EncryptionWrapperMRECC
from json import loads as json_loads
from types import MappingProxyType
from tplinkrouterc6u.common.package_enum import Connection, VPN
from tplinkrouterc6u.common.dataclass import (
    Firmware,
    Status,
    Device,
    MeshNode,
    MeshApClients,
    MeshClient,
    IPv4Reservation,
    IPv4DHCPLease,
    IPv4Status,
    IPv6Status,
    SMS,
    LTEStatus,
    ServingCell,
    VPNStatus,
    DSLStatus,
)
from tplinkrouterc6u.common.exception import ClientException, ClientError
from tplinkrouterc6u.client_abstract import AbstractRouter
from typing import List


class TPLinkMRClientBase(AbstractRouter):
    REQUEST_RETRIES = 3

    HEADERS = {
        'Accept': '*/*',
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:90.0) Gecko/20100101 Firefox/90.0',
        'Referer': 'http://192.168.1.1/'  # updated on the fly
    }

    HTTP_RET_OK = 0
    HTTP_ERR_CGI_INVALID_ANSI = 71017
    HTTP_ERR_USER_PWD_NOT_CORRECT = 71233
    HTTP_ERR_USER_BAD_REQUEST = 71234

    CLIENT_TYPES = {
        0: Connection.WIRED,
        1: Connection.HOST_2G,
        3: Connection.HOST_5G,
        2: Connection.GUEST_2G,
        4: Connection.GUEST_5G,
    }

    WIFI_SET = {
        Connection.HOST_2G: '1,1,0,0,0,0',
        Connection.HOST_5G: '1,2,0,0,0,0',
        Connection.GUEST_2G: '1,1,1,0,0,0',
        Connection.GUEST_5G: '1,2,1,0,0,0',
    }

    HOST_TYPE_MAP = {
        '2.4g': Connection.HOST_2G,
        '5g': Connection.HOST_5G,
        'wired': Connection.WIRED,
    }

    # Router name to be included in logs for example,
    # or to be redefined by subclasses.
    ROUTER_NAME = "TP Link Router MR"

    class ActItem:
        GET = 1
        SET = 2
        ADD = 3
        DEL = 4
        GL = 5
        GS = 6
        OP = 7
        CGI = 8

        def __init__(self, type: int, oid: str, stack: str = '0,0,0,0,0,0', pstack: str = '0,0,0,0,0,0',
                     attrs=None):
            if attrs is None:
                attrs = []
            self.type = type
            self.oid = oid
            self.stack = stack
            self.pstack = pstack
            self.attrs = attrs

    def __init__(self, host: str, password: str, username: str = 'admin', logger: Logger = None,
                 verify_ssl: bool = True, timeout: int = 30) -> None:
        super().__init__(host, password, username, logger, verify_ssl, timeout)

        self.req = Session()
        if self._verify_ssl is False:
            self.req.verify = False
        self._token = None
        self._authorized_at = None
        self._hash = md5(f"{self.username}{self.password}".encode()).hexdigest()
        self._nn = None
        self._ee = None
        self._seq = None
        self._ipv6_support = True
        self._usage_support = True
        self._onemesh = True
        self._onemesh_probe = True
        self._url_rsa_key = 'cgi/getParm'

        self._encryption = EncryptionWrapperMR()

    def supports(self) -> bool:
        try:
            self._req_rsa_key()
            return True
        except ClientException:
            return False

    def authorize(self) -> None:
        if self._token is not None and self._authorized_at >= (datetime.now() - timedelta(seconds=3)):
            return
        self._token = None

        # request the RSA public key from the host
        self._nn, self._ee, self._seq = self._req_rsa_key()

        # authenticate
        self._req_login()

        # request TokenID
        self._token = self._req_token()
        self._authorized_at = datetime.now()

    # Fake implementation of all abstract methods
    def logout(self) -> None:
        pass

    def reboot(self) -> None:
        acts = [
            self.ActItem(self.ActItem.OP, 'ACT_REBOOT')
        ]
        self.req_act(acts)

    def get_firmware(self) -> Firmware:
        acts = [
            self.ActItem(self.ActItem.GET, 'IGD_DEV_INFO', attrs=[
                'hardwareVersion',
                'modelName',
                'softwareVersion'
            ])
        ]
        _, values = self.req_act(acts)

        firmware = Firmware(values.get('hardwareVersion', ''), values.get('modelName', ''),
                            values.get('softwareVersion', ''))

        return firmware

    def get_status(self) -> Status:
        status = Status()
        acts = [
            self.ActItem(self.ActItem.GS, 'LAN_IP_INTF', attrs=['X_TP_MACAddress', 'IPInterfaceIPAddress']),
            self.ActItem(self.ActItem.GS, 'WAN_IP_CONN',
                         attrs=['enable', 'MACAddress', 'externalIPAddress', 'defaultGateway', 'name',
                                'connectionStatus', 'X_TP_IfName']),
            self.ActItem(self.ActItem.GL, 'LAN_WLAN', attrs=['enable', 'X_TP_Band']),
            self.ActItem(self.ActItem.GL, 'LAN_WLAN_GUESTNET', attrs=['enable', 'name']),
            self.ActItem(self.ActItem.GL, 'LAN_HOST_ENTRY', attrs=[
                'IPAddress',
                'MACAddress',
                'hostName',
                'X_TP_ConnType',
                'active',
            ]),
            self.ActItem(self.ActItem.GS, 'LAN_WLAN_ASSOC_DEV', attrs=[
                'associatedDeviceMACAddress',
                'X_TP_TotalPacketsSent',
                'X_TP_TotalPacketsReceived',
            ]),
        ]
        _, values = self.req_act(acts)

        if values['0'].__class__ == list:
            values['0'] = values['0'][0]

        status._lan_macaddr = get_mac(values['0']['X_TP_MACAddress'])
        status._lan_ipv4_addr = get_ip(values['0']['IPInterfaceIPAddress'])

        for item in self._to_list(values.get('1')):
            if int(item['enable']) == 0 and values.get('1').__class__ == list:
                continue
            status._wan_macaddr = get_mac(item['MACAddress']) if item.get('MACAddress') else None
            status._wan_ipv4_addr = get_ip(item['externalIPAddress'])
            status._wan_ipv4_gateway = get_ip(item['defaultGateway'])
            status.conn_type = item.get('name', '')
            conn_status = item.get('connectionStatus')
            status.internet_status = conn_status.lower() if conn_status else None
            if 'eth' in item.get('X_TP_IfName', ''):
                status.ewan_connected = (conn_status or '').lower() == 'connected'

        if values['2'].__class__ != list:
            status.wifi_2g_enable = bool(int(values['2']['enable']))
        else:
            status.wifi_2g_enable = bool(int(values['2'][0]['enable']))
            status.wifi_5g_enable = bool(int(values['2'][1]['enable']))

        if values['3'].__class__ != list:
            status.guest_2g_enable = bool(int(values['3']['enable']))
        else:
            status.guest_2g_enable = bool(int(values['3'][0]['enable']))
            status.guest_5g_enable = bool(int(values['3'][1]['enable']))

        devices = {}
        for val in self._to_list(values.get('4')):
            if int(val['active']) == 0:
                continue
            conn = self.CLIENT_TYPES.get(int(val['X_TP_ConnType']))
            if conn is None:
                continue
            elif conn == Connection.WIRED:
                status.wired_total += 1
            elif conn.is_guest_wifi():
                status.guest_clients_total += 1
            elif conn.is_host_wifi():
                status.wifi_clients_total += 1
            devices[val['MACAddress']] = Device(conn,
                                                get_mac(val['MACAddress']),
                                                get_ip(val['IPAddress']),
                                                val['hostName'])

        for val in self._to_list(values.get('5')):
            if val['associatedDeviceMACAddress'] not in devices:
                status.wifi_clients_total += 1
                devices[val['associatedDeviceMACAddress']] = Device(
                    Connection.HOST_2G,
                    get_mac(val['associatedDeviceMACAddress']),
                    get_ip('0.0.0.0'),
                    '')
            devices[val['associatedDeviceMACAddress']].packets_sent = int(val['X_TP_TotalPacketsSent'])
            devices[val['associatedDeviceMACAddress']].packets_received = int(val['X_TP_TotalPacketsReceived'])

        try:
            stat_acts = [self.ActItem(self.ActItem.GL, 'STAT_ENTRY')]
            _, stat_values = self.req_act(stat_acts)
            for item in self._to_list(stat_values):
                mac = item.get('macAddress')
                if mac and mac in devices:
                    devices[mac].down_speed = int(item.get('currBytesRx', 0))
                    devices[mac].up_speed = int(item.get('currBytesTx', 0))
                    devices[mac].traffic_usage = (int(item.get('totalBytesRx', 0)) +
                                                  int(item.get('totalBytesTx', 0)))
        except Exception:
            pass

        # CPU and memory. The MR/VR family exposes these through the DAILY_*
        # objects rather than the DEV2_* ones used by TPLinkEXClient, and older
        # firmwares omit them entirely, so probe once and stop asking on
        # failure, as the IPv6 block below does.
        # CPUUsage is a comma separated list with a trailing separator; the
        # first value is the one the router's own status page displays.
        if self._usage_support:
            try:
                usage_acts = [
                    self.ActItem(self.ActItem.GET, 'DAILY_PROC_STAT', attrs=['CPUUsage']),
                    self.ActItem(self.ActItem.GET, 'DAILY_MEM_STAT', attrs=['total', 'free']),
                ]
                _, usage_values = self.req_act(usage_acts)
                # req_act unwraps a single-slot reply to the bare attribute dict
                # (no '0'/'1' keys). Re-wrap so .get('0') / .get('1') stay
                # consistent when only one of the DAILY_* objects is present.
                if not usage_values:
                    self._usage_support = False
                    usage_values = {}
                elif not isinstance(usage_values, dict):
                    usage_values = {'0': usage_values}
                elif '0' not in usage_values and '1' not in usage_values:
                    usage_values = {'0': usage_values}

                cpu = self._to_list(usage_values.get('0'))
                cpu = cpu[0] if cpu else {}
                cores = str(cpu.get('CPUUsage', '')).split(',')
                if cores and cores[0] != '':
                    try:
                        status.cpu_usage = int(cores[0]) / 100
                    except ValueError:
                        pass

                mem = self._to_list(usage_values.get('1'))
                mem = mem[0] if mem else {}
                try:
                    total = int(mem.get('total', 0))
                    if total:
                        status.mem_usage = (total - int(mem.get('free', 0))) / total
                except ValueError:
                    pass
            except Exception:
                self._usage_support = False

        # Separate WAN_IP_CONN request for IPv6 attrs: asking for them in the
        # main status batch breaks some firmwares that lack IPv6 support, so we
        # probe once and permanently disable further attempts on failure.
        if self._ipv6_support:
            try:
                wan_aux_acts = [
                    self.ActItem(
                        self.ActItem.GS,
                        'WAN_IP_CONN',
                        attrs=['enable', 'X_TP_IPv6Enabled', 'X_TP_ExternalIPv6Address'],
                    ),
                ]
                _, wan_aux_values = self.req_act(wan_aux_acts)
                if wan_aux_values:
                    for item in self._to_list(wan_aux_values):
                        if int(item.get('enable', '0')) == 0 and wan_aux_values.__class__ == list:
                            continue
                        status.wan_ipv6_enabled = bool(int(item.get('X_TP_IPv6Enabled', '0')))
                        status._wan_ipv6_addr = get_ipv6(item.get('X_TP_ExternalIPv6Address', '::'))
                else:
                    self._ipv6_support = False
            except Exception:
                self._ipv6_support = False

        status.devices = list(devices.values())
        status.clients_total = status.wired_total + status.wifi_clients_total + status.guest_clients_total

        return status

    def get_mesh_nodes(self) -> list[MeshNode]:
        """Return nodes reported by the main OneMesh router.

        Returns an empty list on routers that do not run OneMesh: they answer
        the OID with an error, which latches ``_onemesh`` off so later
        ``get_mesh_nodes`` / ``get_mesh_clients`` calls skip the probe.
        """
        data = self._load_onemesh_topo()
        if not data:
            return []
        return self._parse_onemesh_nodes(data)

    def get_mesh_clients(self) -> list[MeshApClients]:
        """Return mesh APs with the clients reported by each.

        OneMesh returns nodes and clients in one ``ONEMESH_TOPO`` payload.
        Returns an empty list on routers without OneMesh
        (same latch as ``get_mesh_nodes``).
        """
        data = self._load_onemesh_topo()
        if not data:
            return []
        return self._parse_onemesh_clients(data)

    def _load_onemesh_topo(self) -> dict | None:
        """Probe OneMesh, refresh topology, return the parsed JSON dict.

        A successful empty topology is ``{}`` (callers treat it as no nodes).
        Unsupported OIDs or request/parse errors latch ``_onemesh`` off and
        return ``None``. The read-only ``GET ONEMESH`` probe always runs before
        ``SET ONEMESH_RT``, including when ``get_mesh_clients`` is called first.
        """
        if not self._onemesh:
            return None

        if self._onemesh_probe:
            self._onemesh_probe = False
            try:
                acts = [self.ActItem(self.ActItem.GET, 'ONEMESH')]
                _, values = self.req_act(acts)
            except Exception:
                self._onemesh = False
                return None
            if not values:
                self._onemesh = False
                return None

        try:
            # Firmware needs SET ONEMESH_RT before GL ONEMESH_TOPO returns data.
            acts = [self.ActItem(self.ActItem.SET, 'ONEMESH_RT', attrs=['action=1'])]
            self.req_act(acts)

            acts = [self.ActItem(self.ActItem.GL, 'ONEMESH_TOPO')]
            _, topo_values = self.req_act(acts)

            if not topo_values:
                return {}

            chunks = []
            for item in self._to_list(topo_values):
                if isinstance(item, dict) and item.get('topo') is not None:
                    chunks.append(unescape_act_attr_value(item['topo']))
            if not chunks:
                return {}
            return json_loads(''.join(chunks))
        except Exception:
            self._onemesh = False
            return None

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

    def _parse_onemesh_nodes(self, data: dict) -> list[MeshNode]:
        # Same MeshNode fields as C6U OneMesh; MR/VR act payloads use short keys
        # (sclis / ncli_num / signal). Richer radio metrics come from get_mesh_clients().
        mesh_nodes = []
        main = MeshNode()
        main._macaddr = get_mac(data['mac']) if data.get('mac') else None
        main._ipaddr = get_ip(data['ip']) if data.get('ip') else None
        main.name = data.get('name')
        main.model = data.get('model')
        main.role = 'main_router'
        main.device_type = data.get('device_type')
        main.mesh_type = 'onemesh'
        main.client_num = self._mesh_optional_int(data.get('ncli_num'))
        mesh_nodes.append(main)

        for item in self._mesh_item_list(data.get('sclis')):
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
            mesh_node.location = item.get('location')
            mesh_node.client_num = self._mesh_optional_int(item.get('ncli_num'))
            # VR400 OneMesh reports a bar-style level in ``signal`` (same field
            # family as C6U OneMesh signal_strength), so it lands in signal_level.
            mesh_node.signal_level = self._mesh_optional_int(item.get('signal'))
            mesh_nodes.append(mesh_node)

        return mesh_nodes

    def _parse_onemesh_clients(self, data: dict) -> list[MeshApClients]:
        mesh_sclient_data: list[MeshApClients] = []

        clients: list[MeshClient] = []
        for item in self._mesh_item_list(data.get('nclis')):
            if not isinstance(item, dict) or not item.get('mac'):
                continue
            client = MeshClient()
            client._macaddr = get_mac(item['mac'])
            if item.get('ip'):
                client._ipaddr = get_ip(item['ip'])
            client.hostname = item.get('name')
            # Main-node clients may use wire_type; fall back to connection_type.
            client.connection_type = item.get('wire_type') or item.get('connection_type')
            client.guest = item.get('guest')
            client.device_type = item.get('device_type')
            clients.append(client)

        if data.get('mac'):
            ap_entry = MeshApClients()
            ap_entry._macaddr = get_mac(data['mac'])
            ap_entry.name = data.get('name')
            ap_entry.clients = clients
            mesh_sclient_data.append(ap_entry)

        for ap in self._mesh_item_list(data.get('sclis')):
            if not isinstance(ap, dict) or not ap.get('mac'):
                continue
            clients = []
            for nclient in self._mesh_item_list(ap.get('nclis')):
                if not isinstance(nclient, dict) or not nclient.get('mac'):
                    continue
                client = MeshClient()
                client._macaddr = get_mac(nclient['mac'])
                if nclient.get('ip'):
                    client._ipaddr = get_ip(nclient['ip'])
                client.hostname = nclient.get('name')
                client.connection_type = nclient.get('connection_type') or nclient.get('wire_type')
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

    def get_ipv4_reservations(self) -> List[IPv4Reservation]:
        acts = [
            self.ActItem(self.ActItem.GL, 'LAN_DHCP_STATIC_ADDR'),
        ]
        _, values = self.req_act(acts)

        ipv4_reservations = []
        for item in self._to_list(values):
            ipv4_reservations.append(
                IPv4Reservation(
                    get_mac(item['chaddr']),
                    get_ip(item['yiaddr']),
                    item.get('description', ''),
                    bool(int(item['enable']))
                ))

        return ipv4_reservations

    def get_ipv4_dhcp_leases(self) -> List[IPv4DHCPLease]:
        acts = [
            self.ActItem(self.ActItem.GL, 'LAN_HOST_ENTRY', attrs=['IPAddress', 'MACAddress', 'hostName',
                                                                   'leaseTimeRemaining']),
        ]
        _, values = self.req_act(acts)

        dhcp_leases = []
        for item in self._to_list(values):
            lease_time = item['leaseTimeRemaining']
            dhcp_leases.append(
                IPv4DHCPLease(
                    get_mac(item['MACAddress']),
                    get_ip(item['IPAddress']),
                    item['hostName'],
                    str(timedelta(seconds=int(lease_time))) if lease_time.isdigit() else 'Permanent',
                ))

        return dhcp_leases

    def get_ipv4_status(self) -> IPv4Status:
        acts = [
            self.ActItem(self.ActItem.GS, 'LAN_IP_INTF',
                         attrs=['X_TP_MACAddress', 'IPInterfaceIPAddress', 'IPInterfaceSubnetMask']),
            self.ActItem(self.ActItem.GET, 'LAN_HOST_CFG', '1,0,0,0,0,0', attrs=['DHCPServerEnable']),
            self.ActItem(self.ActItem.GS, 'WAN_IP_CONN',
                         attrs=['enable', 'MACAddress', 'externalIPAddress', 'defaultGateway', 'name', 'subnetMask',
                                'DNSServers']),
        ]
        _, values = self.req_act(acts)

        ipv4_status = IPv4Status()
        ipv4_status._lan_macaddr = get_mac(get_value(values, ['0', 'X_TP_MACAddress'], '00:00:00:00:00:00'))
        ipv4_status._lan_ipv4_ipaddr = get_ip(get_value(values, ['0', 'IPInterfaceIPAddress'], '0.0.0.0'))
        ipv4_status._lan_ipv4_netmask = get_ip(get_value(values, ['0', 'IPInterfaceSubnetMask'], '0.0.0.0'))
        ipv4_status.lan_ipv4_dhcp_enable = bool(int(get_value(values, ['1', 'DHCPServerEnable'], '0')))

        for item in self._to_list(values.get('2')):
            if int(item.get('enable', '0')) == 0 and values.get('2').__class__ == list:
                continue
            ipv4_status._wan_macaddr = get_mac(item.get('MACAddress', '00:00:00:00:00:00'))
            ipv4_status._wan_ipv4_ipaddr = get_ip(item.get('externalIPAddress', '0.0.0.0'))
            ipv4_status._wan_ipv4_gateway = get_ip(item.get('defaultGateway', '0.0.0.0'))
            ipv4_status._wan_ipv4_conntype = item.get('name', '')
            ipv4_status._wan_ipv4_netmask = get_ip(item.get('subnetMask', '0.0.0.0'))
            dns = item.get('DNSServers', '').split(',')
            ipv4_status._wan_ipv4_pridns = get_ip(dns[0] if len(dns) > 0 else '0.0.0.0')
            ipv4_status._wan_ipv4_snddns = get_ip(dns[1] if len(dns) > 1 else '0.0.0.0')

        return ipv4_status

    def get_ipv6_status(self) -> IPv6Status:
        acts = [
           self.ActItem(self.ActItem.GS, 'WAN_IP_CONN')
        ]
        _, values = self.req_act(acts)

        ipv6_status = IPv6Status()

        for item in self._to_list(values):
            if int(item.get('enable', '0')) == 0:
                continue
            ipv6_status.wan_ipv6_enabled = bool(int(item.get('X_TP_IPv6Enabled', '0')))
            ipv6_status._wan_ipv6_conn_status = item.get('X_TP_IPv6ConnStatus', '')
            ipv6_status._wan_ipv6_addr_type = item.get('X_TP_IPv6AddressingType', '')
            ipv6_status._wan_ipv6_conntype = item.get('connectionType', '')
            ipv6_status._wan_ipv6_addr = get_ipv6(item.get('X_TP_ExternalIPv6Address', '::'))
            ipv6_status._wan_ipv6_gateway = get_ipv6(item.get('X_TP_DefaultIPv6Gateway', '::'))
            ipv6_dns = item.get('X_TP_IPv6DNSServers', '').split(',')
            ipv6_status._wan_ipv6_pridns = get_ipv6(ipv6_dns[0] if len(ipv6_dns) > 0 else '::')
            ipv6_status._wan_ipv6_snddns = get_ipv6(ipv6_dns[1] if len(ipv6_dns) > 1 else '::')
            ipv6_status._ipv6_site_prefix = get_ipv6(item.get('X_TP_SitePrefix', '::'))
            ipv6_status._ipv6_site_prefix_length = item.get('X_TP_SitePrefixLength', '')

        return ipv6_status

    def get_dsl_status(self) -> DSLStatus:
        """Physical layer status of the DSL line.

        Only meaningful on the DSL capable models in this family (the VR series
        and TD-W variants). Cellular-only and Ethernet-WAN models return an
        empty DSLStatus. Inherited by EX / VR1200v via the same base class; the
        EX JSON transport path is covered by the slot flatten below but has not
        been verified on DSL-capable EX hardware.

        WAN_DSL_INTF_CFG must be read as a list: these devices expose one entry
        per WAN interface slot (DSL, Ethernet, USB) and only the DSL one carries
        data, so this returns the first entry that is not Disabled.
        """
        dsl_status = DSLStatus()

        acts = [self.ActItem(self.ActItem.GL, 'WAN_DSL_INTF_CFG', attrs=[
            'status', 'modulationType', 'X_TP_AnnexType',
            'upstreamCurrRate', 'downstreamCurrRate',
            'upstreamMaxRate', 'downstreamMaxRate',
            'upstreamNoiseMargin', 'downstreamNoiseMargin',
            'upstreamAttenuation', 'downstreamAttenuation',
            'X_TP_UpTime',
        ])]
        _, values = self.req_act(acts)

        line = {}
        # MR req_act yields a dict for one slot, a list for several, [] for none;
        # the EX transport wraps that in a per-act list. Scan every slot.
        slots = []
        for value in self._to_list(values):
            slots.extend(value if isinstance(value, list) else [value])
        for item in slots:
            if isinstance(item, dict) and item.get('status') not in (None, '', 'Disabled'):
                line = item
                break

        if not line:
            return dsl_status

        def as_int(key):
            value = line.get(key)
            if value in (None, ''):
                return None
            try:
                return int(value)
            except (TypeError, ValueError):
                return None

        def as_tenths(key):
            value = as_int(key)
            return value / 10 if value is not None else None

        dsl_status.status = line.get('status')
        dsl_status.modulation = line.get('modulationType') or None
        dsl_status.annex = line.get('X_TP_AnnexType') or None
        dsl_status.upstream_curr_rate = as_int('upstreamCurrRate')
        dsl_status.downstream_curr_rate = as_int('downstreamCurrRate')
        dsl_status.upstream_max_rate = as_int('upstreamMaxRate')
        dsl_status.downstream_max_rate = as_int('downstreamMaxRate')
        dsl_status.upstream_noise_margin = as_tenths('upstreamNoiseMargin')
        dsl_status.downstream_noise_margin = as_tenths('downstreamNoiseMargin')
        dsl_status.upstream_attenuation = as_tenths('upstreamAttenuation')
        dsl_status.downstream_attenuation = as_tenths('downstreamAttenuation')
        dsl_status.uptime = as_int('X_TP_UpTime')

        return dsl_status

    def set_wifi(self, wifi: Connection, enable: bool) -> None:
        acts = [
            self.ActItem(
                self.ActItem.SET,
                'LAN_WLAN' if wifi in [Connection.HOST_2G, Connection.HOST_5G] else 'LAN_WLAN_MSSIDENTRY',
                self.WIFI_SET[wifi],
                attrs=['enable={}'.format(int(enable))]),
        ]
        self.req_act(acts)

    def get_vpn_status(self) -> VPNStatus:
        status = VPNStatus()
        acts = [
            self.ActItem(self.ActItem.GET, 'OPENVPN', attrs=['enable']),
            self.ActItem(self.ActItem.GET, 'PPTPVPN', attrs=['enable']),
            self.ActItem(self.ActItem.GL, 'OVPN_CLIENT', attrs=['connAct']),
            self.ActItem(self.ActItem.GL, 'PVPN_CLIENT', attrs=['connAct']),
        ]
        _, values = self.req_act(acts)

        status.openvpn_enable = values['0']['enable'] == '1'
        status.pptpvpn_enable = values['1']['enable'] == '1'

        for item in values['2']:
            if item['connAct'] == '1':
                status.openvpn_clients_total += 1

        for item in values['3']:
            if item['connAct'] == '1':
                status.pptpvpn_clients_total += 1

        return status

    def set_vpn(self, vpn: VPN, enable: bool) -> None:
        acts = [
            self.ActItem(self.ActItem.SET, vpn.value, attrs=['enable={}'.format(int(enable))])
        ]

        self.req_act(acts)

    def set_ewan_connect(self, enable: bool) -> None:
        # Find interface number of Ethernet uplink
        acts = [
            self.ActItem(self.ActItem.GL, 'WAN_COMMON_INTF_CFG', attrs=['WANAccessType'])
        ]
        _, values = self.req_act(acts)
        i = 0
        for intf in self._to_list(values):
            i += 1
            if intf.get('WANAccessType').lower() == 'ethernet':
                break
        dhcp_command = 'ACT_DHCP_RENEW' if enable else 'ACT_DHCP_RELEASE'
        acts = [
            self.ActItem(self.ActItem.OP, dhcp_command, '{},1,1,0,0,0'.format(i))
        ]
        self.req_act(acts)

    @staticmethod
    def _fill_acts(acts: list) -> tuple[List[str], List[str]]:
        # Fill the act lists, to refactor for other subclasses.
        act_types: List[str] = []
        act_data: List[str] = []

        for act in acts:
            act_types.append(str(act.type))
            act_data.append('[{}#{}#{}]{},{}\r\n{}\r\n'.format(
                act.oid,
                act.stack,
                act.pstack,
                len(act_types) - 1,  # index, starts at 0
                len(act.attrs),
                '\r\n'.join(act.attrs)
            ))

        return act_types, act_data

    def req_act(self, acts: list):
        act_types, act_data = self._fill_acts(acts)

        data = '&'.join(act_types) + '\r\n' + ''.join(act_data)

        url = self._get_url('cgi_gdpr')
        (code, response) = self._request(url, data_str=data, encrypt=True)

        if code != 200:
            error = self.ROUTER_NAME + ' -  Response with error; Request {} - Response {}'.format(data, response)
            if self._logger:
                self._logger.debug(error)
            raise ClientError(error)

        result = self._merge_response(response)

        return response, result.get('0') if len(result) == 1 and result.get('0') else result

    @staticmethod
    def _to_list(response: dict | list | None) -> list:
        if response is None:
            return []

        return [response] if response.__class__ != list else response

    @staticmethod
    def _merge_response(response: str) -> dict:
        result = {}
        obj = {}
        lines = response.split('\n')
        for line in lines:
            if line.startswith('['):
                regexp = search(r'\[\d+,\d+,\d+,\d+,\d+,\d+](\d+)', line)
                if regexp is not None:
                    obj = {}
                    index = regexp.group(1)
                    item = result.get(index)
                    if item is not None:
                        if item.__class__ != list:
                            result[index] = [item]
                        result[index].append(obj)
                    else:
                        result[index] = obj
                continue
            if '=' in line:
                key, value = line.split('=', 1)
                obj[key] = value

        return result if result else []

    def _get_url(self, endpoint: str, params: dict = None, include_ts: bool = True) -> str:
        # check if there is any param
        if params is None:
            params = {}

        # add timestamp param
        if include_ts:
            params['_'] = str(round(time() * 1000))

        # format params into a string
        params_arr = []
        for attr, value in params.items():
            params_arr.append('{}={}'.format(attr, value))

        # format url
        return '{}/{}{}{}'.format(
            self.host,
            endpoint,
            '?' if len(params_arr) > 0 else '',
            '&'.join(params_arr)
        )

    def _req_token(self):
        """
        Requests the TokenID, used for CGI authentication (together with cookies)
            - token is inlined as JS var in the index (/) html page
              e.g.: <script type="text/javascript">var token="086724f57013f16e042e012becf825";</script>

        Return value:
            TokenID string
        """
        url = self._get_url('')
        (code, response) = self._request(url, method='GET')
        assert code == 200

        result = search('var token="(.*)";', response)

        assert result is not None
        assert result.group(1) != ''

        return result.group(1)

    def _req_rsa_key(self):
        """
        Requests the RSA public key from the host

        Return value:
            ((n, e), seq) tuple
        """
        response = ''
        try:
            url = self._get_url(self._url_rsa_key)
            (code, response) = self._request(url)
            assert code == 200

            # assert return code
            assert self._parse_ret_val(response) == self.HTTP_RET_OK

            # parse public key - classic firmwares return inline JS vars
            # (var ee="..."; var nn="..."; var seq="...";), newer ones
            # (e.g. Archer MR600 v5 fw 1.7.0) return the same RSA key as JSON:
            # {"ee":"010001","nn":"...","userSetting":1,"seq":"...","ret":0}
            ee = search('var ee="(.*)";', response)
            nn = search('var nn="(.*)";', response)
            seq = search('var seq="(.*)";', response)

            if ee and nn and seq:
                ee = ee.group(1)
                nn = nn.group(1)
                seq = seq.group(1)
            else:
                # Plain JSON, or JSON embedded in an act-style wrapper.
                parsed = self._loads_json_payload(response)
                ee = parsed['ee']
                nn = parsed['nn']
                seq = str(parsed['seq'])
            assert len(ee) == 6
            assert len(nn) == 128
            assert seq.isnumeric()

        except Exception as e:
            error = (self.ROUTER_NAME + '- {} - Unknown error rsa_key! Error - {}; Response - {}'
                     .format(self.__class__.__name__, e, response))
            if self._logger:
                self._logger.debug(error)
            raise ClientException(error)

        return nn, ee, int(seq)

    @staticmethod
    def _loads_json_payload(response_text: str) -> dict:
        """Parse a JSON object, including when it sits inside an act wrapper."""
        try:
            return json_loads(response_text)
        except Exception:
            start = response_text.find('{')
            end = response_text.rfind('}')
            if start < 0 or end <= start:
                raise
            return json_loads(response_text[start:end + 1])

    def _req_login(self) -> None:
        """
        Authenticates to the host
            - sets the session token after successful login
            - data/signature is passed as a GET parameter, NOT as a raw request data
              (unlike for regular encrypted requests to the /cgi_gdpr endpoint)

        Example session token (set as a cookie):
            {'JSESSIONID': '4d786fede0164d7613411c7b6ec61e'}
        """
        # encrypt username + password

        sign, data = self._prepare_data(self.username + '\n' + self.password, True)
        assert len(sign) == 256

        data = {
            'data': quote(data, safe='~()*!.\''),
            'sign': sign,
            'Action': 1,
            'LoginStatus': 0,
            'isMobile': 0
        }

        url = self._get_url('cgi/login', data)
        (code, response) = self._request(url)
        assert code == 200

        # parse and match return code
        ret_code = self._parse_ret_val(response)
        error = ''
        if ret_code == self.HTTP_ERR_USER_PWD_NOT_CORRECT:
            # Classic firmwares include auth-times JS vars; JSON firmwares (MR600 v5
            # 1.7.0) may only return {"ret":71233} — still raise a clear ClientException.
            info = search('var currAuthTimes=(.*);\nvar currForbidTime=(.*);', response)
            if info is not None:
                error = (self.ROUTER_NAME
                         + ' - Login failed, wrong password. Auth times: {}/5, Forbid time: {}'
                         .format(info.group(1), info.group(2)))
            else:
                error = self.ROUTER_NAME + ' - Login failed, wrong password'
        elif ret_code == self.HTTP_ERR_USER_BAD_REQUEST:
            error = self.ROUTER_NAME + ' - Login failed. Generic error code: {}'.format(ret_code)
        elif ret_code != self.HTTP_RET_OK:
            error = self.ROUTER_NAME + ' - Login failed. Unknown error code: {}'.format(ret_code)

        if error:
            if self._logger:
                self._logger.debug(error)
            raise ClientException(error)

    def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
        """
        Prepares and sends an HTTP request to the host
            - sets up the headers, handles token auth
            - encrypts/decrypts the data, if needed

        Return value:
            (status_code, response_text) tuple
        """
        headers = self.HEADERS

        # add referer to request headers,
        # otherwise we get 403 Forbidden
        headers['Referer'] = f"{self.host}/"

        # add token to request headers,
        # used for CGI auth (together with JSESSIONID cookie)
        if self._token is not None:
            headers['TokenID'] = self._token

        # encrypt request data if needed (for the /cgi_gdpr endpoint)
        if encrypt:
            sign, data = self._prepare_data(data_str, is_login)
            data = 'sign={}\r\ndata={}\r\n'.format(sign, data)
        else:
            data = data_str

        retry = 0
        r = Response()

        while retry < self.REQUEST_RETRIES:
            # send the request
            if method == 'POST':
                r = self.req.post(url, data=data, headers=headers, timeout=self.timeout, verify=self._verify_ssl)
            elif method == 'GET':
                r = self.req.get(url, data=data, headers=headers, timeout=self.timeout, verify=self._verify_ssl)
            else:
                raise Exception('Unsupported method ' + str(method))

            # sometimes we get 500 here, not sure why... just retry the request
            if (r.status_code not in [500, 406]
                    and '<title>500 Internal Server Error</title>' not in r.text
                    and '<title>406 Not Acceptable</title>' not in r.text):
                break

            sleep(0.1)
            retry += 1

        # decrypt the response, if needed
        if encrypt and (r.status_code == 200) and (r.text != ''):
            return r.status_code, self._encryption.aes_decrypt(r.text)
        else:
            return r.status_code, r.text

    def _parse_ret_val(self, response_text):
        """
        Parses $.ret value from the response text

        Return value:
            return code (int)
        """
        result = search(r'\$\.ret=(.*);', response_text)
        if result is None:
            # some firmwares (e.g. Archer MR600 v5 fw 1.7.0) answer with JSON instead,
            # either plain ('{"ret":0}', the JSON RSA key) or embedded in an act
            # response ('[cgi]0\n{"ret":0}[error]0\n' for /cgi/logout)
            result = search(r'"ret"\s*:\s*"?(\d+)"?', response_text)
        assert result is not None
        assert result.group(1).isnumeric()

        return int(result.group(1))

    def _prepare_data(self, data: str, is_login: bool) -> tuple[str, str]:
        encrypted_data = self._encryption.aes_encrypt(data)
        data_len = len(encrypted_data)
        # get encrypted signature
        signature = self._encryption.get_signature(int(self._seq) + data_len, is_login, self._hash, self._nn, self._ee)

        # format expected raw request data
        return signature, encrypted_data


class TPLinkMRClientBaseGCM(TPLinkMRClientBase):
    def __init__(self, host: str, password: str, username: str = 'admin', logger: Logger = None,
                 verify_ssl: bool = True, timeout: int = 30) -> None:
        super().__init__(host, password, username, logger, verify_ssl, timeout)

        self._encryption = EncryptionWrapperMRGCM()

    def supports(self) -> bool:
        try:
            self.authorize()
            return True
        except Exception:
            pass

        return False

    def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
        headers = self.HEADERS
        headers['Referer'] = self.host

        if self._token is not None:
            headers['TokenID'] = self._token

        if encrypt:
            sign, data, tag = self._prepare_data(data_str, is_login)
            data = 'sign={}\r\ndata={}\r\ntag={}\r\n'.format(sign, data, tag)
        else:
            data = data_str

        retry = 0
        r = Response()

        while retry < self.REQUEST_RETRIES:
            # send the request
            if method == 'POST':
                r = self.req.post(url, data=data, headers=headers, timeout=self.timeout, verify=self._verify_ssl)
            elif method == 'GET':
                r = self.req.get(url, data=data, headers=headers, timeout=self.timeout, verify=self._verify_ssl)
            else:
                raise Exception('Unsupported method ' + str(method))

            # sometimes we get 500 here, not sure why... just retry the request
            if (r.status_code not in [500, 406]
                    and '<title>500 Internal Server Error</title>' not in r.text
                    and '<title>406 Not Acceptable</title>' not in r.text):
                break

            sleep(0.1)
            retry += 1

        # decrypt the response, if needed
        if encrypt and (r.status_code == 200) and (r.text != ''):
            return r.status_code, self._encryption.aes_decrypt(r.text)
        else:
            return r.status_code, r.text

    def _prepare_data(self, data: str, is_login: bool) -> tuple[str, str, str]:
        encrypted_data, tag = self._encryption.aes_encrypt(data)
        data_len = len(encrypted_data)
        # get encrypted signature
        signature = self._encryption.get_signature(int(self._seq) + data_len, is_login, self._hash, self._nn, self._ee)

        # format expected raw request data
        return signature, encrypted_data, tag


# Class for MR series routers which supports old firmwares with AES cipher CBC mode
class TPLinkMRClient(TPLinkMRClientBase):

    def logout(self) -> None:
        """
        Logs out from the host
        """
        if self._token is None:
            return

        acts = [
            # 8\r\n[/cgi/logout#0,0,0,0,0,0#0,0,0,0,0,0]0,0\r\n
            self.ActItem(self.ActItem.CGI, '/cgi/logout')
        ]

        response, _ = self.req_act(acts)
        ret_code = self._parse_ret_val(response)

        if ret_code == self.HTTP_RET_OK:
            self._token = None

    def send_sms(self, phone_number: str, message: str) -> None:
        if '\r' in phone_number or '\n' in phone_number:
            raise ClientException('phone_number must not contain newline characters')

        acts = [
            self.ActItem(
                self.ActItem.SET, 'LTE_SMS_SENDNEWMSG', attrs=[
                    'index=1',
                    'to={}'.format(phone_number),
                    'textContent={}'.format(escape_act_attr_value(message)),
                ]),
        ]
        self.req_act(acts)

    def get_sms(self) -> List[SMS]:
        acts = [
            self.ActItem(
                self.ActItem.SET, 'LTE_SMS_RECVMSGBOX', attrs=['PageNumber=1']),
            self.ActItem(
                self.ActItem.GL, 'LTE_SMS_RECVMSGENTRY', attrs=['index', 'from', 'content', 'receivedTime',
                                                                'unread']),
        ]
        _, values = self.req_act(acts)

        messages = []
        if values:
            i = 1
            for item in self._to_list(values.get('1')):
                messages.append(
                    SMS(
                        i, item['from'], unescape_act_attr_value(item['content']),
                        datetime.fromisoformat(item['receivedTime']),
                        item['unread'] == '1'
                    )
                )
                i += 1

        return messages

    def set_sms_read(self, sms: SMS) -> None:
        acts = [
            self.ActItem(
                self.ActItem.SET, 'LTE_SMS_RECVMSGENTRY', f'{sms.id},0,0,0,0,0', attrs=['unread=0']),
        ]
        self.req_act(acts)

    def delete_sms(self, sms: SMS) -> None:
        acts = [
            self.ActItem(
                self.ActItem.DEL, 'LTE_SMS_RECVMSGENTRY', f'{sms.id},0,0,0,0,0'),
        ]
        self.req_act(acts)

    def send_ussd(self, command: str) -> str:
        acts = [
            self.ActItem(
                self.ActItem.SET, 'LTE_USSD', attrs=[
                    'action=1',
                    f"reqContent={escape_act_attr_value(command)}",
                ]),
        ]
        self.req_act(acts)

        status = '0'
        while status == '0':
            sleep(1)
            acts = [
                self.ActItem(
                    self.ActItem.GET, 'LTE_USSD', attrs=['sessionStatus', 'sendResult', 'response', 'ussdStatus']),
            ]
            _, values = self.req_act(acts)

            status = values.get('ussdStatus', '2')

            if status == '1':
                return unescape_act_attr_value(values.get('response'))
            elif status == '2':
                raise ClientError('Cannot send USSD!')

    def get_lte_status(self) -> LTEStatus:
        status = LTEStatus()
        acts = [
            self.ActItem(self.ActItem.GET, 'WAN_LTE_LINK_CFG', '2,1,0,0,0,0',
                         attrs=['enable', 'connectStatus', 'networkType', 'roamingStatus', 'simStatus']),
            self.ActItem(self.ActItem.GET, 'WAN_LTE_INTF_CFG', '2,0,0,0,0,0',
                         attrs=['dataLimit', 'enablePaymentDay', 'curStatistics', 'totalStatistics', 'enableDataLimit',
                                'limitation',
                                'curRxSpeed', 'curTxSpeed']),
            self.ActItem(self.ActItem.GET, 'LTE_NET_STATUS', '2,1,0,0,0,0',
                         attrs=['smsUnreadCount', 'ussdStatus', 'smsSendResult', 'sigLevel', 'rfInfoRsrp',
                                'rfInfoRsrq', 'rfInfoSnr']),
            self.ActItem(self.ActItem.GET, 'LTE_PROF_STAT', '2,1,0,0,0,0', attrs=['spn', 'ispName']),
        ]
        _, values = self.req_act(acts)

        status.enable = int(values['0']['enable'])
        status.connect_status = int(values['0']['connectStatus'])
        status.network_type = int(values['0']['networkType'])
        status.sim_status = int(values['0']['simStatus'])

        status.total_statistics = int(float(values['1']['totalStatistics']))
        status.cur_rx_speed = int(values['1']['curRxSpeed'])
        status.cur_tx_speed = int(values['1']['curTxSpeed'])

        status.sms_unread_count = int(values['2']['smsUnreadCount'])
        status.sig_level = int(values['2']['sigLevel'])
        status.rsrp = int(values['2']['rfInfoRsrp'])
        status.rsrq = int(values['2']['rfInfoRsrq'])
        status.snr = int(values['2']['rfInfoSnr'])

        status.isp_name = values['3']['ispName']

        return status

    # LTE_NET_STATUS.rfInfoBand is the modem's "active band" value as defined by QMI NAS
    # (libqmi QmiNasActiveBand, E-UTRAN entries), not the 3GPP band number: 122 is B3.
    _LTE_ACTIVE_BANDS = MappingProxyType({
        120: 1, 121: 2, 122: 3, 123: 4, 124: 5, 125: 6, 126: 7, 127: 8, 128: 9, 129: 10,
        130: 11, 131: 12, 132: 13, 133: 14, 134: 17, 135: 33, 136: 34, 137: 35, 138: 36,
        139: 37, 140: 38, 141: 39, 142: 40, 143: 18, 144: 19, 145: 20, 146: 21, 147: 24,
        148: 25, 149: 41, 150: 42, 151: 43, 152: 23, 153: 26, 154: 32, 155: 125, 156: 126,
        157: 127, 158: 28, 159: 29, 160: 30, 161: 66, 162: 250, 163: 46, 164: 27, 165: 31,
        166: 47, 167: 48, 168: 71,
    })
    _lte_cell_lock_support = True

    @staticmethod
    def _lte_optional_int(raw: str | None, base: int = 10) -> int | None:
        try:
            return int(raw, base)
        except (TypeError, ValueError):
            return None

    @classmethod
    def _lte_level(cls, raw: str | None) -> int | None:
        # these firmwares report 0 for a reading they do not have (e.g. rfInfoRssi on TL-MR110)
        value = cls._lte_optional_int(raw)
        return None if value == 0 else value

    def get_lte_serving_cells(self) -> List[ServingCell]:
        """Serving LTE cell: band, EARFCN, RSRP, RSRQ and RSSI from LTE_NET_STATUS.

        PCI and cell ID come from LTE_CELL_LOCK on firmwares that have a cell lock, and only
        while the lock is off: with the lock on, that object holds the lock target, which is not
        necessarily the cell the modem is camped on.
        """
        acts = [
            self.ActItem(self.ActItem.GET, 'WAN_LTE_LINK_CFG', '2,1,0,0,0,0', attrs=['networkType']),
            self.ActItem(self.ActItem.GET, 'LTE_NET_STATUS', '2,1,0,0,0,0',
                         attrs=['rfInfoBand', 'rfInfoChannel', 'rfInfoRssi', 'rfInfoRsrp', 'rfInfoRsrq']),
        ]
        _, values = self.req_act(acts)
        # two acts → dict keyed '0'/'1'; bare [error] / empty → [] from _merge_response
        if not isinstance(values, dict):
            return []
        link = values.get('0') or {}
        net = values.get('1') or {}

        band = self._LTE_ACTIVE_BANDS.get(self._lte_optional_int(net.get('rfInfoBand')))
        arfcn = self._lte_optional_int(net.get('rfInfoChannel'))
        if self._lte_optional_int(link.get('networkType')) not in (3, 7) or band is None or not arfcn:
            return []

        cell = ServingCell(
            network_type=3,
            band=band,
            arfcn=arfcn,
            rsrp=self._lte_level(net.get('rfInfoRsrp')),
            rsrq=self._lte_level(net.get('rfInfoRsrq')),
            rssi=self._lte_level(net.get('rfInfoRssi')),
        )
        self._fill_lte_cell_identity(cell)

        return [cell]

    def _fill_lte_cell_identity(self, cell: ServingCell) -> None:
        if not self._lte_cell_lock_support:
            return
        try:
            _, lock = self.req_act([
                self.ActItem(self.ActItem.GET, 'LTE_CELL_LOCK', '0,0,0,0,0,0',
                             attrs=['rfInfoCellIDLock', 'rfInfoEARFCN', 'rfInfoPCI', 'rfInfoCellID']),
            ])
        except ClientError:
            # HTTP != 200 (incl. 500): same permanent latch as a missing object
            lock = None
        # req_act unwraps a single object to the inner dict; a wrapped {'0': {...}} is
        # still usable — only [] / non-dict / missing rfInfoPCI means no cell lock here
        if isinstance(lock, dict) and 'rfInfoPCI' not in lock and isinstance(lock.get('0'), dict):
            lock = lock['0']
        if not isinstance(lock, dict) or 'rfInfoPCI' not in lock:
            # no cell lock on this firmware (or HTTP error): do not ask again
            self._lte_cell_lock_support = False
            return
        if lock.get('rfInfoCellIDLock') == '1' or self._lte_optional_int(lock.get('rfInfoEARFCN')) != cell.arfcn:
            return

        cell.pci = self._lte_optional_int(lock.get('rfInfoPCI'))
        # while the lock is off the firmware gives the cell identity in hex, as its status page shows it
        cell.cell_id = self._lte_optional_int(lock.get('rfInfoCellID'), 16)


# Class for MR series routers which supports AES cipher GCM mode
class TPLinkMRClientGCM(TPLinkMRClientBaseGCM, TPLinkMRClient):
    pass


# Class for MR600 v2 (and likely other MR-series units) on firmware generations
# that replaced the RSA key exchange with ECIES over NIST P-224. Confirmed via
# live protocol capture against an Archer MR600 v2 on firmware
# "1.10.0 0.9.1 v0001.0 Build 260618 RC.40417n" (see issue #361). The act/OID
# request format itself is unchanged - only the crypto/transport layer differs
# from TPLinkMRClient/TPLinkMRClientGCM, so this subclasses TPLinkMRClient to
# reuse get_firmware/get_status/get_lte_status/SMS/etc. unmodified.
class TPLinkMR600Client(TPLinkMRClient):
    ROUTER_NAME = "TP Link Router MR600"

    def __init__(self, host: str, password: str, username: str = 'admin', logger: Logger = None,
                 verify_ssl: bool = True, timeout: int = 30) -> None:
        super().__init__(host, password, username, logger, verify_ssl, timeout)

        # this firmware generation hashes with SHA256, not MD5
        self._hash = sha256(f"{self.username}{self.password}".encode()).hexdigest()
        self._encryption = EncryptionWrapperMRECC()
        self._ecc_pub_hex = None

    def supports(self) -> bool:
        try:
            self._req_ecc_key()
            return True
        except ClientException:
            return False

    def authorize(self) -> None:
        if self._token is not None and self._authorized_at >= (datetime.now() - timedelta(seconds=3)):
            return
        self._token = None

        # request the ECC public key from the host
        self._ecc_pub_hex, self._seq = self._req_ecc_key()

        # authenticate
        self._req_login()

        # request TokenID
        self._token = self._req_token()
        self._authorized_at = datetime.now()

    def logout(self) -> None:
        # The logout act's decrypted response on this firmware does not carry
        # a `$.ret=` code (unlike other MR clients) - treat the request as
        # best-effort and always clear the local token afterwards.
        if self._token is None:
            return

        acts = [
            self.ActItem(self.ActItem.CGI, '/cgi/logout')
        ]
        try:
            self.req_act(acts)
        finally:
            self._token = None

    def _req_ecc_key(self):
        """
        Requests the ECC public key from the host. Unlike the RSA-based
        MR clients (where /cgi/getParm returns inline JS `var nn=...;`), this
        firmware generation returns JSON:
            {"eccPubKey_X_HEX": "...", "eccPubKey_Y_HEX": "...",
             "userSetting": 1, "seq": "266656725", "ret": 0}

        Return value:
            (ecc_pub_hex, seq) tuple, where ecc_pub_hex = '224' + X_HEX + Y_HEX
        """
        response = ''
        try:
            url = self._get_url(self._url_rsa_key)
            (code, response) = self._request(url)
            assert code == 200

            parsed = json_loads(response)
            assert parsed.get('ret') == self.HTTP_RET_OK

            x_hex = parsed['eccPubKey_X_HEX']
            y_hex = parsed['eccPubKey_Y_HEX']
            seq = parsed['seq']

            assert len(x_hex) == 56
            assert len(y_hex) == 56
            assert str(seq).isnumeric()
        except Exception as e:
            error = (self.ROUTER_NAME + '- {} - Unknown error ecc_key! Error - {}; Response - {}'
                     .format(self.__class__.__name__, e, response))
            if self._logger:
                self._logger.debug(error)
            raise ClientException(error)

        return '224' + x_hex + y_hex, int(seq)

    def _parse_ret_val(self, response_text):
        # login (and some error) responses on this firmware are plain JSON
        # (e.g. '{"ret":0}') rather than the '$.ret=0;' JS-var format used
        # elsewhere - fall back to the base implementation for anything else.
        try:
            return int(json_loads(response_text)['ret'])
        except Exception:
            return super()._parse_ret_val(response_text)

    def _req_login(self) -> None:
        # Same as the base implementation, except the base's
        # `assert len(sign) == 256` only holds for the fixed-length RSA-hex
        # signature format - our ECIES signature is a variable-length JSON
        # string, so that assertion does not apply here.
        sign, data = self._prepare_data(self.username + '\n' + self.password, True)

        data = {
            'data': quote(data, safe='~()*!.\''),
            'sign': sign,
            'Action': 1,
            'LoginStatus': 0,
            'isMobile': 0
        }

        url = self._get_url('cgi/login', data)
        (code, response) = self._request(url)
        assert code == 200

        ret_code = self._parse_ret_val(response)
        if ret_code != self.HTTP_RET_OK:
            error = self.ROUTER_NAME + ' - Login failed. Error code: {}'.format(ret_code)
            if self._logger:
                self._logger.debug(error)
            raise ClientException(error)

    def _prepare_data(self, data: str, is_login: bool) -> tuple[str, str]:
        encrypted_data = self._encryption.aes_encrypt(data)
        data_len = len(encrypted_data)
        hmac_hex = self._encryption.compute_hmac(data)
        signature = self._encryption.get_signature(
            int(self._seq) + data_len, is_login, self._hash, self._ecc_pub_hex, hmac_hex
        )

        return signature, encrypted_data
