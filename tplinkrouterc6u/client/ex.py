from base64 import b64encode
from json import loads, dumps
from datetime import timedelta, datetime
from typing import List
from logging import Logger
from macaddress import EUI48
from requests.exceptions import ConnectionError as RequestsConnectionError, Timeout
from tplinkrouterc6u.common.package_enum import Connection, VPN
from tplinkrouterc6u.common.helper import get_ip, get_ipv6, get_mac, get_value
from tplinkrouterc6u.common.dataclass import (
    Firmware,
    Status,
    Device,
    IPv4Reservation,
    IPv4DHCPLease,
    IPv4Status,
    IPv6Status,
    LTEStatus,
    SMS,
    ServingCell,
    VPNStatus,
    DSLStatus,
    MeshNode,
    MeshApClients,
)
from tplinkrouterc6u.common.exception import ClientException, ClientError, SessionExpired
from tplinkrouterc6u.common.encryption import EncryptionWrapperMRGCMOAEP
from tplinkrouterc6u.client.mr import TPLinkMRClientBase, TPLinkMRClientBaseGCM


class TPLinkEXClient(TPLinkMRClientBase):
    CLIENT_TYPES = {
        0: Connection.WIRED,
        1: Connection.HOST_2G,
        2: Connection.GUEST_2G,  # Also 2G for multi ssid
        3: Connection.HOST_5G,
        4: Connection.GUEST_5G,  # Also 5G for multi ssid
        5: Connection.HOST_6G,
        6: Connection.GUEST_6G,  # Also 6G for multi ssid
        # Firmware index 7 was never observed; leave it unmapped.
        8: Connection.IOT_2G,
        9: Connection.IOT_5G,
        10: Connection.HOST_MLO,
    }

    WIFI_SET = {
        Connection.HOST_2G: '1,0,0,0,0,0',
        Connection.HOST_5G: '2,0,0,0,0,0',
        Connection.HOST_6G: '3,0,0,0,0,0',
        Connection.HOST_MLO_2G: '1,0,0,0,0,0',
        Connection.HOST_MLO_5G: '2,0,0,0,0,0',
        Connection.HOST_MLO_6G: '3,0,0,0,0,0',
        Connection.GUEST_2G: '1,0,0,0,0,0',
        Connection.GUEST_5G: '2,0,0,0,0,0',
        Connection.GUEST_6G: '3,0,0,0,0,0',
        Connection.IOT_2G: '1,0,0,0,0,0',
        Connection.IOT_5G: '2,0,0,0,0,0',
        Connection.IOT_6G: '3,0,0,0,0,0',
    }

    # EasyMesh radio index (2nd stack field of DEV2_WIFI_APDEV_ASSOCDEV) -> band; matches WIFI_SET stacks
    EASYMESH_RADIO_TYPES = {
        '1': Connection.HOST_2G,
        '2': Connection.HOST_5G,
        '3': Connection.HOST_6G,
    }

    class ActItem:
        GET = 'go'
        GO = 'go'
        SET = 'so'
        ADD = 'add'
        DEL = 'del'
        DO = 'do'
        GL = 'gl'
        GS = 'gs'
        OP = 'op'
        CGI = 'cgi'

        def __init__(self, type: str, oid: str, stack: str = '0,0,0,0,0,0', pstack: str = '0,0,0,0,0,0',
                     attrs: list = []):
            self.type = type
            self.oid = oid
            self.stack = stack
            self.pstack = pstack
            self.attrs = attrs

    # Optional multi-WAN / uptime fields; probed separately so firmwares that reject unknown attrs stay safe
    _WAN_DETAIL_ATTRS = ['serviceType', 'connStatusV4', 'X_TP_Uptime']
    # IPv6 / connType live on a separate DEV2_ADT_WAN probe so a missing IPv6 attr
    # does not latch off multi-WAN selection (serviceType / connStatusV4 / uptime).
    _IPV6_WAN_DETAIL_ATTRS = [
        'connType',
        'connStatusV6',
        'connIPv6Enabled',
        'connIPv6Address',
        'connIPv6Gateway',
        'connIPv6AddressType',
        'connIPv6DnsServer',
        'connIPv6PrefixLength',
    ]

    def __init__(self, host: str, password: str, username: str = 'user', logger: Logger = None,
                 verify_ssl: bool = True, timeout: int = 30) -> None:
        super().__init__(host, password, username, logger, verify_ssl, timeout)

        self._url_rsa_key = 'cgi/getGDPRParm'
        # Like MR _ipv6_support: ask for serviceType / connStatusV4 / X_TP_Uptime once; latch off on failure
        self._wan_detail_support = True
        # Inherited _ipv6_support from TPLinkMRClientBase: EX uses it for the IPv6 WAN probe
        # TIM XGB834v (and similar): DEV2 objects only answer after the matching web UI
        # page was GETed. Retry via that page when an act returns no data; latch off only
        # when the page request succeeded, data is still missing, and that path has never
        # returned data (firmware lacks the object). A later empty answer after the path
        # has worked is transient and must not hide clients until the client is recreated.
        # Transient errors keep the flags so the next poll can recover. See #257 / #293.
        self._ui_page_retry_status = True
        self._ui_page_retry_map = True
        self._ui_page_retry_dhcp = True
        self._ui_page_retry_leases = True
        self._ui_page_access_quirk = False
        self._ui_page_proven = set()
        # EasyMesh association tables (VX231v). None until the first conclusive probe,
        # then True after a data block (including []) or False when the OIDs are missing
        # (e.g. EX920). After known support, a later drop or empty answer does not latch.
        self._easymesh_assoc_support = None
        # Per-client metrics (signal, packets, rates, wired online time) come from extra
        # objects queried without an attribute filter. A source latches off when the reply
        # has no data block or raises unexpectedly. Timeout / ClientError are retried next poll.
        # Some HX510 firmware answers DEV2_ADT_WIFI_CLIENT only after wirelessStat.htm;
        # a transient page GET must not latch that probe off.
        self._client_wifi_stats_support = True
        self._client_wifi_rates_support = True
        self._client_eth_stats_support = True
        # None until PCI/cid are confirmed on DEV2_LTE_SERVING_CELL_INFO. Some EX
        # firmwares reject unknown attribute names, so a miss must not drop the
        # radio serving-cell fields. Timeout / connection errors stay unlatched.
        self._lte_serving_cell_identity = None
        # None until DEV2_DSL_LINE returns a usable line record. Some EX firmwares,
        # including LTE models, have no DSL objects; a conclusive miss latches the
        # inherited WAN_DSL_INTF_CFG reader. Timeout / ClientError stay unlatched.
        # After a usable DEV2 line, a later empty answer does not switch readers.
        self._dsl_dev2_support = None

    def supports(self) -> bool:
        try:
            self.authorize()
            return True
        except Exception:
            pass

        return False

    def logout(self) -> None:
        '''
        Logs out from the host
        '''
        acts = [
            self.ActItem(self.ActItem.CGI, '/cgi/logout')
        ]

        response, _ = self.req_act(acts)

        if response == '':
            self._token = None

    def get_mesh_nodes(self) -> list[MeshNode]:
        # MR/VR OneMesh uses classic numeric act OIDs; EX JSON acts are incompatible.
        raise NotImplementedError(
            '{} does not support get_mesh_nodes'.format(type(self).__name__))

    def get_mesh_clients(self) -> list[MeshApClients]:
        raise NotImplementedError(
            '{} does not support get_mesh_clients'.format(type(self).__name__))

    def get_firmware(self) -> Firmware:
        acts = [
            self.ActItem(self.ActItem.GET, 'DEV2_DEV_INFO', attrs=[
                'hardwareVersion',
                'modelName',
                'softwareVersion'
            ])
        ]
        _, values = self.req_act(acts)

        if not values or not values[0]:
            raise ValueError('No firmware information received.')

        firmware = Firmware(
            values[0].get('hardwareVersion', ''),
            values[0].get('modelName', ''),
            values[0].get('softwareVersion', '')
        )

        return firmware

    def _select_wan(self, wan: dict | list | None) -> list:
        # Enabled WAN rows to read fields from. Multi-WAN firmwares (e.g. XGB834v) list USB, IPTV and
        # Internet side by side; prefer Connected Internet, then any Internet, then Connected non-IPTV,
        # else the legacy last-enabled behaviour. Several Connected Internet rows: the first wins.
        items = [item for item in self._to_list(wan)
                 if not (int(item.get('enable', '0') or '0') == 0 and wan.__class__ == list)]
        for item in items:
            if 'Internet' in item.get('serviceType', '') and item.get('connStatusV4') == 'Connected':
                return [item]
        for item in items:
            if 'Internet' in item.get('serviceType', ''):
                return [item]
        for item in items:
            if item.get('connStatusV4') == 'Connected' and 'IPTV' not in item.get('serviceType', ''):
                return [item]
        return items

    def _probe_wan_detail(self, attrs: list[str]):
        # Separate DEV2_ADT_WAN request for optional attrs (same idea as MR WAN_IP_CONN IPv6 probe).
        # EX req_act returns one data slot per act; unwrap that slot. Latch off on None/error.
        if not self._wan_detail_support:
            return None
        try:
            _, values = self.req_act([
                self.ActItem(self.ActItem.GL, 'DEV2_ADT_WAN', attrs=list(attrs) + self._WAN_DETAIL_ATTRS),
            ])
            # data None means the firmware omitted the payload
            if values and values[0] is not None:
                return values[0]
            self._wan_detail_support = False
        except Exception:
            self._wan_detail_support = False
        return None

    def _probe_wan_ipv6_detail(self, attrs: list[str] | None = None):
        """Probe IPv6 / connType WAN attrs without sharing ``_wan_detail_support``.

        Includes ``serviceType`` / ``connStatusV4`` so ``_select_wan`` still prefers
        the Internet row. Failure latches inherited ``_ipv6_support`` only.
        """
        if not self._ipv6_support:
            return None
        try:
            request_attrs = [
                'enable',
                'MACAddr',
                'serviceType',
                'connStatusV4',
            ]
            for attr in list(attrs or []) + self._IPV6_WAN_DETAIL_ATTRS:
                if attr not in request_attrs:
                    request_attrs.append(attr)
            _, values = self.req_act([
                self.ActItem(self.ActItem.GL, 'DEV2_ADT_WAN', attrs=request_attrs),
            ])
            if values and values[0] is not None:
                return values[0]
            self._ipv6_support = False
        except Exception:
            self._ipv6_support = False
        return None

    @staticmethod
    def _optional_bool_int(value) -> bool | None:
        if value is None or (isinstance(value, str) and not str(value).strip()):
            return None
        try:
            return bool(int(value))
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _act_data_missing(value) -> bool:
        """True when an act replied with success but no usable data block (page ACL / unsupported)."""
        return value is None

    def _request_ui_page(self, page: str) -> None:
        """GET a web UI HTML page to switch DEV2 page-access context (#257)."""
        url = '{}/{}'.format(self.host.rstrip('/'), page.lstrip('/'))
        status_code, _ = self._request(url, method='GET')
        # 5xx after _request's own retries is transient — raise so callers keep
        # retry flags (same path as a timeout). 4xx (e.g. 404) means the page
        # is absent; callers latch off when data is still missing.
        if status_code >= 500:
            raise ClientException(
                'TplinkRouter - EX - UI page {} returned HTTP {}'.format(page, status_code))

    def _refetch_acts(self, acts: list) -> list:
        _, values = self.req_act(acts)
        return values if values else []

    def _get_easymesh_controller(self) -> dict | None:
        # LAN MAC/IP of the router itself from its EasyMesh AP device entry (stack 1,0,0,0,0,0).
        # The MAC matches the one DEV2_ADT_LAN reports, so the router keeps its identity.
        try:
            _, values = self.req_act([self.ActItem(self.ActItem.GL, 'DEV2_WIFI_APDEV')])
        except Exception:
            return None
        for val in self._to_list(values[0] if values else None):
            if val.get('stack') == '1,0,0,0,0,0' and val.get('MACAddress') and val.get('X_TP_IPAddress'):
                return {'MACAddress': val['MACAddress'], 'IPAddress': val['X_TP_IPAddress']}
        return None

    def _get_easymesh_devices(self) -> dict:
        devices, _, _, _ = self._load_easymesh_clients()
        return devices

    def _load_easymesh_clients(self) -> tuple[dict, list | None, list | None, bool]:
        # Clients as listed by the EasyMesh controller's Network Map: Wi-Fi stations and wired hosts.
        # First probe latches off on success-without-data or a non-transient error so EX920-style
        # firmwares do not re-hit missing OIDs on every empty host-table poll. Empty lists [] stay
        # supported. Timeout / connection error / ClientError are retried. After a successful
        # data block, a later drop or empty answer keeps the fallback on for the next poll.
        # Row lists are returned so get_status() can fill per-client metrics without a second act.
        # None means that act had no data block. The last flag is False when this call did not
        # fetch the tables.
        if self._easymesh_assoc_support is False:
            return {}, None, None, False
        try:
            _, values = self.req_act([
                self.ActItem(self.ActItem.GL, 'DEV2_WIFI_APDEV_ASSOCDEV'),
                self.ActItem(self.ActItem.GL, 'DEV2_WIFI_APDEV_ETHASSOCDEV'),
            ])
        except (Timeout, RequestsConnectionError, ClientError) as e:
            if self._logger:
                self._logger.debug(
                    'TplinkRouter - EX - EasyMesh association probe failed, will retry: %s', e)
            return {}, None, None, False
        except Exception:
            if not self._easymesh_assoc_support:
                self._easymesh_assoc_support = False
            return {}, None, None, False

        assoc = values[0] if values else None
        eth = values[1] if values and len(values) > 1 else None
        if assoc is None and eth is None:
            if not self._easymesh_assoc_support:
                self._easymesh_assoc_support = False
            return {}, None, None, False

        self._easymesh_assoc_support = True

        assoc_rows = None if self._act_data_missing(assoc) else self._to_list(assoc)
        eth_rows = None if self._act_data_missing(eth) else self._to_list(eth)

        devices = {}
        for val in assoc_rows or []:
            if int(val.get('active', '0') or '0') == 0 or not val.get('MACAddress'):
                continue
            stack = val.get('stack', '').split(',')
            # 3rd stack field is the BSS; only the first (primary SSID) is known to be the host network.
            # Other BSS indexes (guest/IoT) stay UNKNOWN — mapping is unverified on these firmwares.
            if len(stack) > 2 and stack[2] == '1':
                conn = self.EASYMESH_RADIO_TYPES.get(stack[1], Connection.UNKNOWN)
            else:
                conn = Connection.UNKNOWN
            devices[val['MACAddress']] = Device(conn,
                                                get_mac(val['MACAddress']),
                                                get_ip(val.get('X_TP_IPAddress') or '0.0.0.0'),
                                                val.get('X_TP_HostName', ''))
        for val in eth_rows or []:
            if int(val.get('active', '0') or '0') == 0 or not val.get('MACAddress'):
                continue
            devices[val['MACAddress']] = Device(Connection.WIRED,
                                                get_mac(val['MACAddress']),
                                                get_ip(val.get('IPAddress') or '0.0.0.0'),
                                                val.get('X_TP_HostName', ''))

        return devices, assoc_rows, eth_rows, True

    def get_status(self) -> Status:
        status = Status()
        wan_attrs = ['enable', 'MACAddr', 'connIPv4Address', 'connIPv4Gateway']
        acts = [
            self.ActItem(self.ActItem.GL, 'DEV2_ADT_LAN', attrs=['MACAddress', 'IPAddress']),
            self.ActItem(self.ActItem.GL, 'DEV2_ADT_WAN', attrs=wan_attrs),
            self.ActItem(self.ActItem.GL, 'DEV2_ADT_WIFI_COMMON'),
            self.ActItem(self.ActItem.GL, 'DEV2_HOST_ENTRY',
                         attrs=['active', 'X_TP_LanConnType', 'physAddress', 'IPAddress', 'hostName']),
            self.ActItem(self.ActItem.GO, 'DEV2_MEM_STATUS', attrs=['total', 'free']),
            self.ActItem(self.ActItem.GO, 'DEV2_PROC_STATUS', attrs=['CPUUsage']),
        ]

        _, values = self.req_act(acts)
        if not values:
            values = []
        while len(values) < 6:
            values.append(None)

        # status.htm exposes MEM/PROC; networkMap.htm exposes LAN/WAN/Wi-Fi/hosts.
        # Request status first, then map last so the session ends on the home page.
        used_status_page = False
        if self._ui_page_retry_status and (
                self._act_data_missing(values[4]) or self._act_data_missing(values[5])):
            try:
                self._request_ui_page('main/status.htm')
                used_status_page = True
                mem_proc = self._refetch_acts([acts[4], acts[5]])
                if len(mem_proc) > 0 and not self._act_data_missing(mem_proc[0]):
                    values[4] = mem_proc[0]
                    self._ui_page_access_quirk = True
                if len(mem_proc) > 1 and not self._act_data_missing(mem_proc[1]):
                    values[5] = mem_proc[1]
                    self._ui_page_access_quirk = True
                if (self._act_data_missing(values[4]) and self._act_data_missing(values[5])
                        and 'status' not in self._ui_page_proven):
                    self._ui_page_retry_status = False
            except Exception as e:
                if self._logger:
                    self._logger.debug('TplinkRouter - EX - UI page retry (status.htm) failed: %s', e)

        map_needed = (
                self._act_data_missing(values[0])
                or self._act_data_missing(values[2])
                or self._act_data_missing(values[3]))
        if self._ui_page_retry_map and map_needed:
            try:
                self._request_ui_page('main/networkMap.htm')
                used_status_page = False
                map_vals = self._refetch_acts(acts[0:4])
                recovered = False
                for i in range(min(4, len(map_vals))):
                    if not self._act_data_missing(map_vals[i]):
                        if self._act_data_missing(values[i]):
                            recovered = True
                        values[i] = map_vals[i]
                if recovered:
                    self._ui_page_access_quirk = True
                if (self._act_data_missing(values[2]) and self._act_data_missing(values[3])
                        and 'map' not in self._ui_page_proven):
                    # Still no Wi-Fi/hosts after the map page → firmware lacks them,
                    # unless they have come back before (then this answer is transient)
                    self._ui_page_retry_map = False
            except Exception as e:
                if self._logger:
                    self._logger.debug('TplinkRouter - EX - UI page retry (networkMap.htm) failed: %s', e)
        elif used_status_page and self._ui_page_access_quirk:
            # MEM/PROC came from status.htm while map data was already in hand; restore
            # the usual home-page session context without another act round-trip.
            try:
                self._request_ui_page('main/networkMap.htm')
            except Exception:
                pass

        if not self._act_data_missing(values[4]) or not self._act_data_missing(values[5]):
            self._ui_page_proven.add('status')
        if not self._act_data_missing(values[2]) or not self._act_data_missing(values[3]):
            self._ui_page_proven.add('map')

        if values and self._act_data_missing(values[0]):
            # Same EasyMesh controller firmwares may also answer DEV2_ADT_LAN without data
            values[0] = self._get_easymesh_controller()

        if not values or self._act_data_missing(values[0]):
            raise ClientError('TplinkRouter - EX - DEV2_ADT_LAN returned no data')

        if values[0].__class__ == list:
            values[0] = values[0][0]

        status._lan_macaddr = get_mac(values[0]['MACAddress'])
        status._lan_ipv4_addr = get_ip(values[0]['IPAddress'])

        wan = values[1] if len(values) > 1 else None
        wan_detail = self._probe_wan_detail(wan_attrs)
        if wan_detail is not None:
            wan = wan_detail
        for item in self._select_wan(wan):
            status._wan_macaddr = get_mac(item['MACAddr']) if item.get('MACAddr') else None
            status._wan_ipv4_addr = get_ip(item['connIPv4Address']) if item.get('connIPv4Address') else None
            status._wan_ipv4_gateway = get_ip(item['connIPv4Gateway']) if item.get('connIPv4Address') else None
            conn_status = item.get('connStatusV4')
            status.internet_status = conn_status.lower() if conn_status else None
            uptime = item.get('X_TP_Uptime', '')
            status.wan_ipv4_uptime = int(uptime) if str(uptime or '').isdigit() else None

        ipv6_wan = self._probe_wan_ipv6_detail()
        if ipv6_wan is not None:
            for item in self._select_wan(ipv6_wan):
                if item.get('connIPv6Address'):
                    status._wan_ipv6_addr = get_ipv6(item['connIPv6Address'])
                enabled = self._optional_bool_int(item.get('connIPv6Enabled'))
                if enabled is not None:
                    status.wan_ipv6_enabled = enabled
                if 'connType' in item:
                    status.conn_type = item.get('connType') or ''

        if len(values) > 2 and values[2]:
            networks = values[2] if values[2].__class__ == list else [values[2]]

            if len(networks) > 0:
                status.wifi_2g_enable = bool(int(networks[0]['primaryEnable']))
                status.guest_2g_enable = (
                    bool(int(networks[0]['guestEnable']))
                    if networks[0].get('guestEnable')
                    else None
                )
                status.iot_2g_enable = (
                    bool(int(networks[0]['ioTssidEnable']))
                    if networks[0].get('ioTssidEnable')
                    else None
                )
                status.wifi_mlo_2g_enable = (
                    bool(int(networks[0]['mloEnable']))
                    if networks[0].get('mloEnable')
                    else None
                )
            if len(networks) > 1:
                status.wifi_5g_enable = bool(int(networks[1]['primaryEnable']))
                status.guest_5g_enable = (
                    bool(int(networks[1]['guestEnable']))
                    if networks[1].get('guestEnable')
                    else None
                )
                status.iot_5g_enable = (
                    bool(int(networks[1]['ioTssidEnable']))
                    if networks[1].get('ioTssidEnable')
                    else None
                )
                status.wifi_mlo_5g_enable = (
                    bool(int(networks[1]['mloEnable']))
                    if networks[1].get('mloEnable')
                    else None
                )
            if len(networks) > 2:
                status.wifi_6g_enable = bool(int(networks[2]['primaryEnable']))
                status.guest_6g_enable = (
                    bool(int(networks[2]['guestEnable']))
                    if networks[2].get('guestEnable')
                    else None
                )
                status.iot_6g_enable = (
                    bool(int(networks[2]['ioTssidEnable']))
                    if networks[2].get('ioTssidEnable')
                    else None
                )
                status.wifi_mlo_6g_enable = (
                    bool(int(networks[2]['mloEnable']))
                    if networks[2].get('mloEnable')
                    else None
                )

        devices = {}
        for val in self._to_list(values[3] if len(values) > 3 else None):
            if int(val['active']) == 0:
                continue
            conn = self.CLIENT_TYPES.get(int(val['X_TP_LanConnType']), Connection.UNKNOWN)
            devices[val['physAddress']] = Device(conn,
                                                 get_mac(val['physAddress']),
                                                 get_ip(val['IPAddress']),
                                                 val['hostName'])

        # Some EasyMesh controller firmwares (e.g. VX231v 231.0.25) stop filling DEV2_HOST_ENTRY while
        # the web UI keeps listing clients from the EasyMesh association tables. Only consulted when
        # the host table is empty, so routers with a populated host table are unaffected.
        assoc_rows = None
        eth_rows = None
        reuse_assoc = False
        if not devices:
            devices, assoc_rows, eth_rows, reuse_assoc = self._load_easymesh_clients()

        for device in devices.values():
            conn = device.type
            if conn == Connection.WIRED:
                status.wired_total += 1
            elif conn.is_guest_wifi():
                status.guest_clients_total += 1
            elif conn.is_host_wifi():
                status.wifi_clients_total += 1
            elif conn.is_iot():
                if status.iot_clients_total is None:
                    status.iot_clients_total = 0
                status.iot_clients_total += 1
            else:
                # Unknown / unmapped X_TP_LanConnType — still count toward totals
                status.wifi_clients_total += 1

        # Some firmwares (e.g. EX920) leave DEV2_MEM_STATUS / DEV2_PROC_STATUS
        # empty (success with no data); slots stay None so indexes do not shift.
        if len(values) > 4 and values[4]:
            total = int(values[4]['total'])
            free = int(values[4]['free'])
            status.mem_usage = ((total - free) / total)

        if len(values) > 5 and values[5]:
            status.cpu_usage = int(values[5]['CPUUsage']) / 100

        self._fill_client_metrics(devices, assoc_rows, eth_rows, reuse_assoc=reuse_assoc)

        status.devices = list(devices.values())
        status.clients_total = (
            status.wired_total
            + status.wifi_clients_total
            + status.guest_clients_total
            + (status.iot_clients_total or 0)
        )

        return status

    # TR-181 line objects also carry stack keys; only these fields prove a DSL record.
    _DSL_LINE_FIELDS = (
        'linkStatus', 'X_TP_ModulationTypeUsed', 'X_TP_ModulationType', 'X_TP_AnnexType',
        'upstreamMaxBitRate', 'downstreamMaxBitRate',
        'upstreamNoiseMargin', 'downstreamNoiseMargin',
        'upstreamAttenuation', 'downstreamAttenuation',
        'upstreamCurrRate', 'downstreamCurrRate',
    )

    def get_dsl_status(self) -> DSLStatus:
        """Return DSL line status from the EX-family DEV2 data model.

        EX DSL-capable firmware exposes line and channel records separately.
        The PTM channel is selected by its encapsulation because record order
        is not stable and other EX models may return no DSL records at all.
        """
        if self._dsl_dev2_support is False:
            return TPLinkMRClientBase.get_dsl_status(self)

        dsl_status = DSLStatus()
        line_values = self.req_act([self.ActItem(self.ActItem.GL, 'DEV2_DSL_LINE')])[1]
        line_records = self._to_list(line_values[0] if line_values else None)
        line = self._dsl_line_record(line_records)
        if line is None:
            if self._dsl_dev2_support is True:
                return dsl_status
            # Some EX firmware exposes DSL only through the inherited WAN object.
            # req_act has already completed successfully here; transport and API
            # failures above are deliberately not converted into a fallback.
            self._dsl_dev2_support = False
            return TPLinkMRClientBase.get_dsl_status(self)

        self._dsl_dev2_support = True
        try:
            channel_values = self.req_act([self.ActItem(self.ActItem.GL, 'DEV2_DSL_CHANNEL')])[1]
            channel_records = self._to_list(channel_values[0] if channel_values else None)
        except (Timeout, RequestsConnectionError):
            raise
        except ClientError:
            # Line metrics are already known; a missing channel object must not drop them.
            channel_records = []

        def as_int(value):
            if value in (None, ''):
                return None
            try:
                return int(value)
            except (TypeError, ValueError):
                return None

        def as_tenths(value):
            number = as_int(value)
            return number / 10 if number is not None else None

        dsl_status.status = line.get('linkStatus') or None
        dsl_status.modulation = (line.get('X_TP_ModulationTypeUsed')
                                 or line.get('X_TP_ModulationType') or None)
        dsl_status.annex = line.get('X_TP_AnnexType') or None
        dsl_status.upstream_max_rate = as_int(line.get('upstreamMaxBitRate'))
        dsl_status.downstream_max_rate = as_int(line.get('downstreamMaxBitRate'))
        dsl_status.upstream_noise_margin = as_tenths(line.get('upstreamNoiseMargin'))
        dsl_status.downstream_noise_margin = as_tenths(line.get('downstreamNoiseMargin'))
        dsl_status.upstream_attenuation = as_tenths(line.get('upstreamAttenuation'))
        dsl_status.downstream_attenuation = as_tenths(line.get('downstreamAttenuation'))

        channel = self._dsl_rate_channel(channel_records, line)
        if channel is not None:
            dsl_status.upstream_curr_rate = as_int(channel.get('upstreamCurrRate'))
            dsl_status.downstream_curr_rate = as_int(channel.get('downstreamCurrRate'))

        return dsl_status

    @classmethod
    def _dsl_line_record(cls, records: list) -> dict | None:
        # Prefer a live or down line over a Disabled slot, and ignore empty dicts
        # so a placeholder object does not hide the inherited WAN reader.
        pending = None
        for item in records:
            if not isinstance(item, dict):
                continue
            if not any(item.get(field) not in (None, '') for field in cls._DSL_LINE_FIELDS):
                continue
            status = item.get('linkStatus')
            if status == 'Disabled':
                continue
            if status in (None, ''):
                if pending is None:
                    pending = item
                continue
            return item
        return pending

    @staticmethod
    def _dsl_rate_channel(channel_records: list, line: dict) -> dict | None:
        ptm = next((item for item in channel_records
                    if isinstance(item, dict)
                    and item.get('linkEncapsulationSupported') == 'G.993.2_Annex_K_PTM'), None)
        if ptm is not None:
            return ptm
        # ADSL and similar EX lines may expose current rates on a non-PTM channel
        # or on the line record itself.
        channel = next((item for item in channel_records
                        if isinstance(item, dict)
                        and (item.get('upstreamCurrRate') not in (None, '')
                             or item.get('downstreamCurrRate') not in (None, ''))), None)
        if channel is not None:
            return channel
        if line.get('upstreamCurrRate') not in (None, '') or line.get('downstreamCurrRate') not in (None, ''):
            return line
        return None

    @staticmethod
    def _metric_int(value) -> int | None:
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _seconds_since(iso_text) -> float | None:
        if not isinstance(iso_text, str):
            return None
        text = iso_text.strip()
        # datetime.fromisoformat accepts "Z" only on Python 3.11+.
        if text.endswith('Z'):
            text = text[:-1] + '+00:00'
        try:
            then = datetime.fromisoformat(text)
            return max(0.0, (datetime.now(then.tzinfo) - then).total_seconds())
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _client_mac_key(mac) -> str | None:
        if mac is None:
            return None
        text = str(mac).strip()
        if not text:
            return None
        try:
            return str(EUI48(text))
        except (ValueError, TypeError):
            return None

    @staticmethod
    def _metric_row_active(item) -> bool:
        # WIFI_CLIENT rows often omit active; association tables use "0" for stale stations.
        if 'active' not in item:
            return True
        try:
            return int(item.get('active') or '0') != 0
        except (TypeError, ValueError):
            return True

    def _assign_metric_int(self, device, attr: str, raw, prefer_max: bool = False) -> None:
        parsed = self._metric_int(raw)
        if parsed is None:
            return
        if prefer_max:
            current = getattr(device, attr)
            if isinstance(current, int):
                parsed = max(current, parsed)
        setattr(device, attr, parsed)

    def _metric_device(self, by_mac: dict, item: dict):
        if not self._metric_row_active(item):
            return None
        return by_mac.get(self._client_mac_key(item.get('MACAddress')))

    def _probe_client_list(self, flag: str, oid: str, page: str | None = None,
                           page_key: str | None = None) -> list:
        """Optional probe of one object used only for per-client metrics.

        Latches off (until restart) on an unexpected exception or a reply without a data
        block. A timeout, connection error or ClientError stays enabled and is retried on
        the next poll. An empty list is a valid answer and keeps the probe on.

        With `page`, a reply without a data block is retried once after opening that web UI
        page (page-ACL firmwares). A transient page failure, including HTTP 5xx, leaves the
        probe enabled. The probe latches off only if the page never helped; once it has
        worked (`page_key` in _ui_page_proven) a later miss is retried on the next poll.
        """
        if not getattr(self, flag):
            return []
        acts = [self.ActItem(self.ActItem.GL, oid)]
        page_opened = False
        try:
            _, values = self.req_act(acts)
            data = values[0] if values else None
            if self._act_data_missing(data) and page:
                # Page GET failures stay retried: 5xx raises ClientException, which the
                # outer handler would otherwise treat as an unsupported object.
                try:
                    self._request_ui_page(page)
                    page_opened = True
                    values = self._refetch_acts(acts)
                    data = values[0] if values else None
                    if not self._act_data_missing(data):
                        self._ui_page_access_quirk = True
                except Exception as e:
                    if self._logger:
                        self._logger.debug(
                            'TplinkRouter - EX - UI page retry (%s) failed, will retry: %s', page, e)
                    return []
                finally:
                    if page_opened:
                        # wirelessStat.htm switches page-access context; restore the home page.
                        try:
                            self._request_ui_page('main/networkMap.htm')
                        except Exception:
                            pass
        except (Timeout, RequestsConnectionError, ClientError) as e:
            if self._logger:
                self._logger.debug('TplinkRouter - EX - %s probe failed, will retry: %s', oid, e)
            return []
        except Exception as e:
            setattr(self, flag, False)
            if self._logger:
                self._logger.debug('TplinkRouter - EX - %s not available: %s', oid, e)
            return []
        if self._act_data_missing(data):
            if not (page and page_key in self._ui_page_proven):
                setattr(self, flag, False)
            if self._logger:
                self._logger.debug('TplinkRouter - EX - %s not available: no data', oid)
            return []
        if page and page_key:
            self._ui_page_proven.add(page_key)
        return self._to_list(data)

    def _metric_source_rows(self, flag: str, oid: str, reuse: bool, rows: list | None) -> list:
        if not reuse:
            return self._probe_client_list(flag, oid)
        if rows is None:
            setattr(self, flag, False)
            if self._logger:
                self._logger.debug('TplinkRouter - EX - %s not available: no data', oid)
            return []
        return rows

    def _apply_wifi_client_stats(self, by_mac: dict, rows: list) -> None:
        for item in rows:
            device = self._metric_device(by_mac, item)
            if device is None:
                continue
            self._assign_metric_int(device, 'signal', item.get('signalStrength'))
            self._assign_metric_int(device, 'packets_sent', item.get('packetsSent'))
            self._assign_metric_int(device, 'packets_received', item.get('packetsReceived'))

    def _apply_wifi_rates(self, by_mac: dict, rows: list) -> None:
        # Several active rows (2.4 and 5 GHz) can match one MAC. Keep the higher rate.
        # A later row with no rate must not clear a value already parsed.
        for item in rows:
            device = self._metric_device(by_mac, item)
            if device is None:
                continue
            self._assign_metric_int(device, 'tx_rate', item.get('lastDataDownlinkRate'), prefer_max=True)
            self._assign_metric_int(device, 'rx_rate', item.get('lastDataUplinkRate'), prefer_max=True)

    def _apply_wired_online_time(self, by_mac: dict, rows: list) -> None:
        for item in rows:
            device = self._metric_device(by_mac, item)
            if device is None:
                continue
            online_time = self._seconds_since(item.get('associationTime'))
            if online_time is None:
                continue
            device.online_time = online_time

    def _fill_client_metrics(self, devices: dict, assoc_rows: list | None = None,
                             eth_rows: list | None = None, reuse_assoc: bool = False) -> None:
        """Add signal, packets, link rates and online time to clients already collected.

        Devices come from the host table or, when that table is empty, from the EasyMesh
        fallback. This never adds devices. Rows are matched by MAC. When this poll already
        read the EasyMesh association tables, those rows are reused instead of a second act.
        """
        if not devices:
            return
        by_mac = {}
        for device in devices.values():
            key = self._client_mac_key(device.macaddr)
            if key:
                by_mac[key] = device

        # Link rates in kbit/s (router TX = downlink toward the client). associationTime is
        # not used for Wi-Fi: it is not stable for those clients.
        self._apply_wifi_rates(by_mac, self._metric_source_rows(
            '_client_wifi_rates_support', 'DEV2_WIFI_APDEV_ASSOCDEV', reuse_assoc, assoc_rows))
        # Wired clients. Packet/byte counters and downSpeed/upSpeed are not mapped: on HX510
        # they are shared (nearly identical for most clients, and they move together).
        self._apply_wired_online_time(by_mac, self._metric_source_rows(
            '_client_eth_stats_support', 'DEV2_WIFI_APDEV_ETHASSOCDEV', reuse_assoc, eth_rows))
        # Read last: opening wirelessStat.htm switches the page-access context.
        # Wi-Fi clients: signal (already in dBm) and packet counters (Wireless > Statistics).
        self._apply_wifi_client_stats(by_mac, self._probe_client_list(
            '_client_wifi_stats_support', 'DEV2_ADT_WIFI_CLIENT',
            page='main/wirelessStat.htm', page_key='wifi_stats'))

    def get_ipv4_reservations(self) -> [IPv4Reservation]:
        acts = [
            self.ActItem(self.ActItem.GL, 'DEV2_DHCPV4_POOL_STATICADDR', attrs=['enable', 'chaddr', 'yiaddr']),
        ]
        _, values = self.req_act(acts)
        data = values[0] if values else None

        # Only dhcp.htm (and a few siblings) expose DEV2_DHCPV4_POOL_STATICADDR on
        # page-ACL firmwares; retry once then latch off when still empty.
        if self._act_data_missing(data) and self._ui_page_retry_dhcp:
            try:
                self._request_ui_page('main/dhcp.htm')
                values = self._refetch_acts(acts)
                data = values[0] if values else None
                if not self._act_data_missing(data):
                    self._ui_page_access_quirk = True
                elif 'dhcp' not in self._ui_page_proven:
                    self._ui_page_retry_dhcp = False
            except Exception as e:
                if self._logger:
                    self._logger.debug('TplinkRouter - EX - UI page retry (dhcp.htm) failed: %s', e)
        if not self._act_data_missing(data):
            self._ui_page_proven.add('dhcp')

        ipv4_reservations = []
        for item in self._to_list(data):
            ipv4_reservations.append(
                IPv4Reservation(
                    get_mac(item['chaddr']),
                    get_ip(item['yiaddr']),
                    '',
                    bool(int(item['enable']))
                ))

        return ipv4_reservations

    def get_ipv4_dhcp_leases(self) -> [IPv4DHCPLease]:
        acts = [
            self.ActItem(self.ActItem.GL, 'DEV2_HOST_ENTRY',
                         attrs=['IPAddress', 'physAddress', 'hostName', 'leaseTimeRemaining']),
        ]
        _, values = self.req_act(acts)
        data = values[0] if values else None

        if self._act_data_missing(data) and self._ui_page_retry_leases:
            try:
                self._request_ui_page('main/networkMap.htm')
                values = self._refetch_acts(acts)
                data = values[0] if values else None
                if not self._act_data_missing(data):
                    self._ui_page_access_quirk = True
                elif 'leases' not in self._ui_page_proven:
                    self._ui_page_retry_leases = False
            except Exception as e:
                if self._logger:
                    self._logger.debug('TplinkRouter - EX - UI page retry (networkMap.htm/leases) failed: %s', e)
        if not self._act_data_missing(data):
            self._ui_page_proven.add('leases')

        dhcp_leases = []
        for item in self._to_list(data):
            lease_time = item['leaseTimeRemaining']
            dhcp_leases.append(
                IPv4DHCPLease(
                    get_mac(item['physAddress']),
                    get_ip(item['IPAddress']),
                    item['hostName'],
                    str(timedelta(seconds=int(lease_time))) if (lease_time.isdigit()
                                                                and int(lease_time)) > 0 else 'Permanent',
                ))

        # EasyMesh controllers may leave DEV2_HOST_ENTRY empty; association tables have no lease
        # remaining, so report Permanent (same as a static/zero leaseTimeRemaining row).
        if not dhcp_leases:
            for device in self._get_easymesh_devices().values():
                dhcp_leases.append(
                    IPv4DHCPLease(device.macaddress, device.ipaddress, device.hostname, 'Permanent'))

        return dhcp_leases

    def get_ipv4_status(self) -> IPv4Status:
        wan_attrs = ['enable', 'MACAddr', 'connIPv4Address', 'connIPv4Gateway', 'name', 'connIPv4SubnetMask',
                     'connIPv4DnsServer']
        acts = [
            self.ActItem(self.ActItem.GL, 'DEV2_ADT_LAN',
                         attrs=['MACAddress', 'IPAddress', 'IPSubnetMask', 'DHCPv4Enable']),
            self.ActItem(self.ActItem.GL, 'DEV2_ADT_WAN', attrs=wan_attrs),
        ]
        _, values = self.req_act(acts)

        if values and not values[0]:
            # Same EasyMesh controller path as get_status() when DEV2_ADT_LAN has no data
            values[0] = self._get_easymesh_controller()

        if values and values[0] and values[0].__class__ == list and len(values[0]) > 0:
            values[0] = values[0][0]

        ipv4_status = IPv4Status()
        ipv4_status._lan_macaddr = get_mac(get_value(values, [0, 'MACAddress'], '00:00:00:00:00:00'))
        ipv4_status._lan_ipv4_ipaddr = get_ip(get_value(values, [0, 'IPAddress'], '0.0.0.0'))
        ipv4_status._lan_ipv4_netmask = get_ip(get_value(values, [0, 'IPSubnetMask'], '0.0.0.0'))
        ipv4_status.lan_ipv4_dhcp_enable = bool(int(get_value(values, [0, 'DHCPv4Enable'], '0')))

        wan = values[1] if values and len(values) > 1 else None
        wan_detail = self._probe_wan_detail(wan_attrs)
        if wan_detail is not None:
            wan = wan_detail
        for item in self._select_wan(wan):
            ipv4_status._wan_macaddr = get_mac(get_value(item, ['MACAddr'], '00:00:00:00:00:00'))
            ipv4_status._wan_ipv4_ipaddr = get_ip(get_value(item, ['connIPv4Address'], '0.0.0.0'))
            ipv4_status._wan_ipv4_gateway = get_ip(get_value(item, ['connIPv4Gateway'], '0.0.0.0'))
            ipv4_status._wan_ipv4_conntype = get_value(item, ['name'], '')
            ipv4_status._wan_ipv4_netmask = get_ip(get_value(item, ['connIPv4SubnetMask'], '0.0.0.0'))
            dns = get_value(item, ['connIPv4DnsServer'], '').split(',')
            ipv4_status._wan_ipv4_pridns = get_ip(dns[0] if len(dns) > 0 else '0.0.0.0')
            ipv4_status._wan_ipv4_snddns = get_ip(dns[1] if len(dns) > 1 else '0.0.0.0')

        return ipv4_status

    def get_ipv6_status(self) -> IPv6Status:
        wan_detail = self._probe_wan_ipv6_detail()

        ipv6_status = IPv6Status()
        for item in self._select_wan(wan_detail):
            enabled = self._optional_bool_int(item.get('connIPv6Enabled'))
            if enabled is not None:
                ipv6_status.wan_ipv6_enabled = enabled
            ipv6_status._wan_ipv6_conn_status = item.get('connStatusV6', '')
            ipv6_status._wan_ipv6_addr_type = item.get('connIPv6AddressType', '')
            ipv6_status._wan_ipv6_conntype = get_value(item, ['connType'], '')
            ipv6_status._wan_ipv6_addr = get_ipv6(get_value(item, ['connIPv6Address'], '::'))
            ipv6_status._wan_ipv6_gateway = get_ipv6(get_value(item, ['connIPv6Gateway'], '::'))
            dns = get_value(item, ['connIPv6DnsServer'], '').split(',')
            ipv6_status._wan_ipv6_pridns = get_ipv6(dns[0] if len(dns) > 0 else '::')
            ipv6_status._wan_ipv6_snddns = get_ipv6(dns[1] if len(dns) > 1 else '::')
            # DEV2_ADT_WAN exposes prefix length only; no site-prefix address on EX520v.
            ipv6_status._ipv6_site_prefix_length = item.get('connIPv6PrefixLength', '')

        return ipv6_status

    def set_wifi(self, wifi: Connection, enable: bool) -> None:
        if wifi not in self.WIFI_SET:
            raise ClientException(f'Unsupported wifi connection for EX set_wifi: {wifi}')
        if wifi.is_guest_wifi():
            attr_key = 'guestEnable'
        elif wifi.is_iot():
            attr_key = 'ioTssidEnable'
        elif wifi.is_mlo_switch():
            attr_key = 'mloEnable'
        else:
            attr_key = 'primaryEnable'
        atr = [f'"{attr_key}":"{int(enable)}"']
        acts = [
            self.ActItem(
                self.ActItem.SET,
                'DEV2_ADT_WIFI_COMMON',
                self.WIFI_SET[wifi],
                attrs=atr),
        ]
        self.req_act(acts)

    def get_lte_status(self) -> LTEStatus:
        status = LTEStatus()
        acts = [
            self.ActItem(self.ActItem.GET, 'DEV2_LTE_LINK_CFG', '1,0,0,0,0,0',
                         attrs=['enable', 'connectStatus', 'networkType', 'simStatus']),
            self.ActItem(self.ActItem.GET, 'DEV2_XTP_LTE_INTF_CFG', '1,0,0,0,0,0',
                         attrs=['totalStatistics', 'curRxSpeed', 'curTxSpeed']),
            self.ActItem(self.ActItem.GET, 'DEV2_LTE_NET_STATUS', '1,0,0,0,0,0',
                         attrs=['smsUnreadCount', 'sigLevel', 'rfInfoRsrp', 'rfInfoRsrq', 'rfInfoSnr']),
            self.ActItem(self.ActItem.GET, 'DEV2_LTE_PROF_STAT', '1,0,0,0,0,0', attrs=['ispName']),
        ]
        _, values = self.req_act(acts)

        status.enable = int(values[0]['enable'])
        status.connect_status = int(values[0]['connectStatus'])
        status.network_type = int(values[0]['networkType'])
        status.sim_status = int(values[0]['simStatus'])

        status.total_statistics = int(float(values[1]['totalStatistics']))
        status.cur_rx_speed = int(values[1]['curRxSpeed'])
        status.cur_tx_speed = int(values[1]['curTxSpeed'])

        status.sms_unread_count = int(values[2]['smsUnreadCount'])
        status.sig_level = int(values[2]['sigLevel'])
        status.rsrp = int(values[2]['rfInfoRsrp'])
        status.rsrq = int(values[2]['rfInfoRsrq'])
        status.snr = int(values[2]['rfInfoSnr'])

        status.isp_name = values[3]['ispName']

        try:
            acts = [self.ActItem(self.ActItem.GL, 'DEV2_LTE_SERVING_CELL_INFO',
                                 attrs=['networkType', 'signalStrength', 'SSRSRP', 'SSRSRQ', 'SSSINR'])]
            _, values = self.req_act(acts)

            # Each entry in serving_cell_info_list is one RAT. Match on active networkType.
            active_serving_cell = next(
                (c for c in self._to_list(values[0] if values else None)
                 if int(c.get('networkType', -1)) == status.network_type),
                None,
            )
            if active_serving_cell is not None:
                status.sig_level = int(active_serving_cell['signalStrength'])
                status.rsrp = int(active_serving_cell['SSRSRP'])
                status.rsrq = int(active_serving_cell['SSRSRQ'])
                status.snr = int(active_serving_cell['SSSINR'])
        except Exception:
            pass

        return status

    def send_sms(self, phone_number: str, message: str) -> None:
        if '\r' in phone_number or '\n' in phone_number:
            raise ClientException('phone_number must not contain newline characters')

        acts = [
            self.ActItem(
                self.ActItem.SET, 'DEV2_LTE_SMS_SENDNEWMSG', attrs=[
                    '"index":"1"',
                    f'"to":{dumps(phone_number)}',
                    f'"textContent":{dumps(message)}',
                ]),
        ]
        self.req_act(acts)

    def _fetch_sms_entries(self) -> list[tuple[int, dict]]:
        # Some firmwares (Archer NX500 v1.0) report totalNumber 0 until a page has been selected
        acts = [
            self.ActItem(self.ActItem.SET, 'DEV2_LTE_SMS_RECVMSGBOX', attrs=['"pageNumber":"1"']),
            self.ActItem(self.ActItem.GO, 'DEV2_LTE_SMS_RECVMSGBOX'),
        ]
        _, values = self.req_act(acts)

        # Slot 0 is SET (often no data → None); slot 1 is the GO box, including totalNumber.
        box = values[1] if len(values) > 1 else None
        total_number = int(box['totalNumber']) if box else 0
        if total_number == 0:
            return []

        sms_attrs = ['index', 'from', 'content', 'receivedTime', 'unread']
        page_size = 8
        num_pages = (total_number + page_size - 1) // page_size

        entries = []
        for page in range(1, num_pages + 1):
            acts = [
                self.ActItem(
                    self.ActItem.SET, 'DEV2_LTE_SMS_RECVMSGBOX',
                    attrs=[f'"pageNumber":"{page}"']),
                self.ActItem(
                    self.ActItem.GL, 'DEV2_LTE_SMS_RECVMSGENTRY', attrs=sms_attrs),
            ]
            _, values = self.req_act(acts)

            # Slot 0 is SET (often no data → None); slot 1 is the GL entry list.
            entry_data = values[1] if len(values) > 1 else (values[0] if values else None)
            for item in self._to_list(entry_data):
                entries.append((page, item))

        return entries

    def _resolve_sms(self, sms: SMS) -> tuple[int, str]:
        for page, item in self._fetch_sms_entries():
            if int(item['index']) == sms.id:
                return page, item['stack']

        raise ClientError(f'SMS not found: index {sms.id}')

    def get_sms(self) -> List[SMS]:
        messages = []
        for _, item in self._fetch_sms_entries():
            messages.append(
                SMS(
                    int(item['index']),
                    item['from'],
                    item['content'],
                    datetime.fromisoformat(item['receivedTime']),
                    item['unread'] == '1',
                )
            )

        return messages

    def set_sms_read(self, sms: SMS) -> None:
        page, stack = self._resolve_sms(sms)
        acts = [
            self.ActItem(
                self.ActItem.SET, 'DEV2_LTE_SMS_RECVMSGBOX',
                attrs=[f'"pageNumber":"{page}"']),
            self.ActItem(
                self.ActItem.SET, 'DEV2_LTE_SMS_RECVMSGENTRY',
                stack=stack,
                attrs=['"unread":"0"'],
            ),
        ]
        self.req_act(acts)

    def delete_sms(self, sms: SMS) -> None:
        page, stack = self._resolve_sms(sms)
        acts = [
            self.ActItem(
                self.ActItem.SET, 'DEV2_LTE_SMS_RECVMSGBOX',
                attrs=[f'"pageNumber":"{page}"']),
            self.ActItem(
                self.ActItem.DO, 'DEV2_LTE_SMS_RECVMSGENTRY',
                stack=stack,
            ),
        ]
        self.req_act(acts)

    def req_act(self, acts: list):
        '''
        Requests ACTs via the cgi_gdpr proxy
        '''

        all_responses = []
        url = self._get_url('cgi_gdpr?9')

        for act in acts:
            attrs_str = ', '.join([attr if ':' in attr else f'"{attr}":""' for attr in act.attrs])
            tp_data = \
                (f'{{"data":{{"stack":"{act.stack}","pstack":"{act.pstack}"{"," + attrs_str if attrs_str else ""}}},'
                 f'"operation":"{act.type}","oid":"{act.oid}"}}')

            code, response = self._request(url, data_str=tp_data, encrypt=True)
            response = response.replace("\r", "").replace("\n", "").replace("\t", "")

            if code != 200:
                error = 'TplinkRouter - EX -  Response with error; Request {} - Response {}'.format(tp_data, response)
                if self._logger:
                    self._logger.debug(error)
                raise ClientError(error)

            try:
                if not response:
                    # Keep one slot per act so callers can index by request order.
                    all_responses.append(None)
                    continue
                json_data = loads(response)
                # Firmwares such as EX920 may return success with no "data" key;
                # dropping those replies used to shift positional indexes (HA #393).
                all_responses.append(
                    json_data.get('data') if isinstance(json_data, dict) else None)
            except ValueError:
                raise ClientError(f"Error trying to convert response to JSON: {response}")

        return response, all_responses

    def _req_login(self) -> None:
        login_data = ('{"data":{"UserName":"%s","Passwd":"%s","Action": "1","stack":"0,0,0,0,0,0",'
                      '"pstack":"0,0,0,0,0,0"},"operation":"cgi","oid":"/cgi/login"}') % (
            b64encode(bytes(self.username, "utf-8")).decode("utf-8"),
            b64encode(bytes(self.password, "utf-8")).decode("utf-8")
        )

        sign, data = self._prepare_data(login_data, True)
        # One RSA block = len(nn) hex chars; no-padding uses 2 blocks (256),
        # OAEP on a 512-bit key uses 5 (640). Accept any whole-block length.
        assert self._nn and len(sign) % len(self._nn) == 0

        request_data = f"sign={sign}\r\ndata={data}\r\n"

        url = f"{self.host}/cgi_gdpr?9"
        (code, response) = self._request(url, data_str=request_data)
        response = self._encryption.aes_decrypt(response)

        ret_code = self._parse_ret_val(response)
        error = ''
        if ret_code == self.HTTP_ERR_USER_PWD_NOT_CORRECT:
            error = ('TplinkRouter - EX - Login failed, wrong user or password. '
                     'Try to pass user instead of admin in username')
        elif ret_code == self.HTTP_ERR_USER_BAD_REQUEST:
            error = 'TplinkRouter - EX - Login failed. Generic error code: {}'.format(ret_code)
        elif ret_code != self.HTTP_RET_OK:
            error = 'TplinkRouter - EX - Login failed. Unknown error code: {}'.format(ret_code)

        if error:
            if self._logger:
                self._logger.debug(error)
            raise ClientException(error)

    def get_vpn_status(self) -> VPNStatus:
        status = VPNStatus()
        acts = [
            self.ActItem(self.ActItem.GET, 'DEV2_OPENVPN', attrs=['enable']),
            self.ActItem(self.ActItem.GET, 'DEV2_PPTPVPN', attrs=['enable']),
            self.ActItem(self.ActItem.GL, 'DEV2_OVPN_CLIENT', attrs=['connAct']),
            self.ActItem(self.ActItem.GL, 'DEV2_PVPN_CLIENT', attrs=['connAct']),
        ]
        _, values = self.req_act(acts)

        status.openvpn_enable = bool(values and values[0] and values[0].get('enable') == '1')
        status.pptpvpn_enable = bool(
            values and len(values) > 1 and values[1] and values[1].get('enable') == '1')

        for item in self._to_list(values[2] if values and len(values) > 2 else None):
            if item['connAct'] == '1':
                status.openvpn_clients_total += 1

        for item in self._to_list(values[3] if values and len(values) > 3 else None):
            if item['connAct'] == '1':
                status.pptpvpn_clients_total += 1

        return status

    def set_vpn(self, vpn: VPN, enable: bool) -> None:
        acts = [
            self.ActItem(self.ActItem.SET, "DEV2_" + vpn.value, attrs=[f'"enable":"{int(enable)}"'])
        ]

        self.req_act(acts)

    # Radio attrs stay on the serving-cell request even when PCI/cid are unsupported.
    _SERVING_CELL_RADIO_ATTRS = [
        'networkType', 'cellConnectionStatus', 'band', 'ARFCN', 'downBandWidth', 'downFreq',
        'downlinkModType', 'uplinkModType', 'CQI', 'RI', 'numRbs', 'RSRP', 'RSRQ',
    ]
    _SERVING_CELL_IDENTITY_ATTRS = ['PCI', 'cid']

    def _lte_serving_cell_rows(self, attrs: list[str]) -> list:
        acts = [self.ActItem(self.ActItem.GL, 'DEV2_LTE_SERVING_CELL_INFO', attrs=attrs)]
        _, values = self.req_act(acts)
        return self._to_list(values[0] if values else None)

    def _read_lte_serving_cell_rows(self) -> list:
        radio = list(self._SERVING_CELL_RADIO_ATTRS)
        if self._lte_serving_cell_identity is False:
            return self._lte_serving_cell_rows(radio)

        try:
            rows = self._lte_serving_cell_rows(radio + list(self._SERVING_CELL_IDENTITY_ATTRS))
        except (Timeout, RequestsConnectionError, SessionExpired):
            raise
        except ClientException:
            # After identity has worked, a later error is transient and must propagate.
            if self._lte_serving_cell_identity is True:
                raise
            rows = self._lte_serving_cell_rows(radio)
            self._lte_serving_cell_identity = False
            return rows

        if any(isinstance(row, dict) and ('PCI' in row or 'cid' in row) for row in rows):
            self._lte_serving_cell_identity = True
        elif rows and self._lte_serving_cell_identity is not True:
            # An empty reply cannot prove the firmware lacks PCI/cid.
            self._lte_serving_cell_identity = False
        return rows

    @staticmethod
    def _serving_cell_optional_int(raw: str | None) -> int | None:
        if raw is None or raw == '':
            return None
        try:
            return int(raw)
        except (TypeError, ValueError):
            return None

    @classmethod
    def _serving_cell_id(cls, raw: str | None, network_type: int) -> int | None:
        value = cls._serving_cell_optional_int(raw)
        # 268435455 (0x0FFFFFFF) is the unset LTE ECI. The same number is a valid NR NCI.
        if network_type != 8 and value == 268435455:
            return None
        return value

    def get_lte_serving_cells(self) -> List[ServingCell]:
        raw_cells = self._read_lte_serving_cell_rows()

        def clean_int(raw: str | None) -> int | None:
            if raw is None or raw == '' or raw == '268435455':
                return None
            return int(raw)

        cells = []
        for c in raw_cells:
            if c.get('cellConnectionStatus') != '1':
                continue
            bandwidth = clean_int(c.get('downBandWidth'))
            network_type = int(c['networkType'])
            pci = None
            cell_id = None
            if self._lte_serving_cell_identity:
                pci = self._serving_cell_optional_int(c.get('PCI'))
                cell_id = self._serving_cell_id(c.get('cid'), network_type)
            cells.append(ServingCell(
                network_type=network_type,
                band=int(c['band']),
                arfcn=int(c['ARFCN']),
                downlink_bandwidth=bandwidth // 1000 if bandwidth is not None else None,
                downlink_frequency=clean_int(c.get('downFreq')),
                downlink_modulation=c.get('downlinkModType') or None,
                uplink_modulation=c.get('uplinkModType') or None,
                cqi=clean_int(c.get('CQI')),
                ri=clean_int(c.get('RI')),
                resource_blocks=clean_int(c.get('numRbs')),
                rsrp=clean_int(c.get('RSRP')),
                rsrq=clean_int(c.get('RSRQ')),
                pci=pci,
                cell_id=cell_id,
            ))
        return cells


class TPLinkEXClientGCM(TPLinkMRClientBaseGCM, TPLinkEXClient):

    def _req_login(self) -> None:
        login_data = ('{"data":{"UserName":"%s","Passwd":"%s","Action": "1","stack":"0,0,0,0,0,0",'
                      '"pstack":"0,0,0,0,0,0"},"operation":"cgi","oid":"/cgi/login"}') % (
            b64encode(bytes(self.username, "utf-8")).decode("utf-8"),
            b64encode(bytes(self.password, "utf-8")).decode("utf-8")
        )

        sign, data, tag = self._prepare_data(login_data, True)
        # One RSA block = len(nn) hex chars; no-padding uses 2 blocks (256),
        # OAEP on a 512-bit key uses 5 (640). Accept any whole-block length.
        assert self._nn and len(sign) % len(self._nn) == 0

        request_data = f"sign={sign}\r\ndata={data}\r\ntag={tag}\r\n"

        url = f"{self.host}/cgi_gdpr?9"
        (code, response) = self._request(url, data_str=request_data)
        response = self._encryption.aes_decrypt(response)

        ret_code = self._parse_ret_val(response)
        error = ''
        if ret_code == self.HTTP_ERR_USER_PWD_NOT_CORRECT:
            error = ('TplinkRouter - EX - Login failed, wrong user or password. '
                     'Try to pass user instead of admin in username')
        elif ret_code == self.HTTP_ERR_USER_BAD_REQUEST:
            error = 'TplinkRouter - EX - Login failed. Generic error code: {}'.format(ret_code)
        elif ret_code != self.HTTP_RET_OK:
            error = 'TplinkRouter - EX - Login failed. Unknown error code: {}'.format(ret_code)

        if error:
            if self._logger:
                self._logger.debug(error)
            raise ClientException(error)


class TPLinkEXClientGCMOAEP(TPLinkEXClientGCM):
    """
    EX GCM client for firmwares that sign with RSA-OAEP instead of raw RSA
    (HA #393 / EX920). Session AES-GCM is unchanged; only the login/request
    signature padding differs. Default username remains ``user`` (password-only
    UI on these models).
    """

    def __init__(self, host: str, password: str, username: str = 'user', logger: Logger = None,
                 verify_ssl: bool = True, timeout: int = 30) -> None:
        super().__init__(host, password, username, logger, verify_ssl, timeout)
        self._encryption = EncryptionWrapperMRGCMOAEP()
