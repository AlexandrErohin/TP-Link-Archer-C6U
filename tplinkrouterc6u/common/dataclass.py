from __future__ import annotations
from typing import ClassVar, Mapping
from types import MappingProxyType
from macaddress import EUI48
from ipaddress import IPv4Address, IPv6Address
from dataclasses import dataclass, field
from datetime import datetime
from tplinkrouterc6u.common.package_enum import Connection, VpnClientServerProtocol


@dataclass
class Firmware:
    hardware_version: str
    model: str
    firmware_version: str


@dataclass
class Device:
    type: Connection
    _macaddr: EUI48
    _ipaddr: IPv4Address
    hostname: str
    packets_sent: int | None = None
    packets_received: int | None = None
    down_speed: int | None = None
    up_speed: int | None = None
    tx_rate: int | None = None
    rx_rate: int | None = None
    online_time: float | None = None
    traffic_usage: int | None = None
    signal: int | None = None
    active: bool = True
    ap_name: str | None = None
    ssid: str | None = None
    frequency: str | None = None

    @property
    def macaddr(self):
        return str(self._macaddr)

    @property
    def macaddress(self):
        return self._macaddr

    @property
    def ipaddr(self):
        return str(self._ipaddr)

    @property
    def ipaddress(self):
        return self._ipaddr


@dataclass
class Status:
    _wan_macaddr: EUI48 | None = None
    _lan_macaddr: EUI48 = None
    _wan_ipv4_addr: IPv4Address | None = None
    _lan_ipv4_addr: IPv4Address | None = None
    _wan_ipv4_gateway: IPv4Address | None = None
    wan_ipv6_enabled: bool | None = None
    _wan_ipv6_addr: IPv6Address | None = None
    ewan_connected: bool | None = None
    lan_ipv4_dhcp_enable: bool | None = None
    wired_total: int = 0
    wifi_clients_total: int = 0
    guest_clients_total: int = 0
    iot_clients_total: int | None = None
    clients_total: int = 0
    guest_2g_enable: bool | None = None
    guest_5g_enable: bool | None = None
    guest_5g_2_enable: bool | None = None
    guest_6g_enable: bool | None = None
    iot_2g_enable: bool | None = None
    iot_5g_enable: bool | None = None
    iot_6g_enable: bool | None = None
    wifi_2g_enable: bool | None = None
    wifi_5g_enable: bool | None = None
    wifi_5g_2_enable: bool | None = None
    wifi_6g_enable: bool | None = None
    wifi_mlo_2g_enable: bool | None = None
    wifi_mlo_5g_enable: bool | None = None
    wifi_mlo_6g_enable: bool | None = None
    wan_ipv4_uptime: int | None = None
    mem_usage: float | None = None
    cpu_usage: float | None = None
    conn_type: str | None = None
    internet_status: str | None = None
    clients_down_speed: int | None = None
    clients_up_speed: int | None = None
    devices: list[Device] = field(default_factory=list)

    @property
    def wan_macaddr(self) -> str | None:
        return str(self._wan_macaddr) if self._wan_macaddr is not None else None

    @property
    def wan_macaddress(self) -> EUI48 | None:
        return self._wan_macaddr

    @property
    def lan_macaddr(self) -> str | None:
        return str(self._lan_macaddr) if self._lan_macaddr is not None else None

    @property
    def lan_macaddress(self):
        return self._lan_macaddr

    @property
    def wan_ipv4_addr(self) -> str | None:
        return str(self._wan_ipv4_addr) if self._wan_ipv4_addr is not None else None

    @property
    def wan_ipv4_address(self) -> IPv4Address | None:
        return self._wan_ipv4_addr

    @property
    def lan_ipv4_addr(self) -> str | None:
        return str(self._lan_ipv4_addr) if self._lan_ipv4_addr is not None else None

    @property
    def lan_ipv4_address(self) -> IPv4Address | None:
        return self._lan_ipv4_addr

    @property
    def wan_ipv4_gateway(self) -> str | None:
        return str(self._wan_ipv4_gateway) if self._wan_ipv4_gateway is not None else None

    @property
    def wan_ipv4_gateway_address(self) -> IPv4Address | None:
        return self._wan_ipv4_gateway

    @property
    def wan_ipv6_addr(self) -> str | None:
        return str(self._wan_ipv6_addr) if self._wan_ipv6_addr is not None else None


@dataclass
class MeshNode:
    """A node of a mesh network, as reported by the main router.

    The main router is the entry whose role is 'main_router' on EasyMesh or
    'master' on Deco; every other entry is a satellite whose parent_macaddr
    points at the node it uplinks through, which may itself be a satellite in a
    multi-hop mesh.

    Families populate different subsets. EasyMesh reports signal as a
    firmware-dependent bar level in ``signal_level`` (observed 1–3 on BE, up to
    5 on AX and C80); Deco reports the backhaul per band in dBm, in
    ``signal_2g``/``signal_5g``. Backhaul fields are ``None`` on the main
    router, which has no uplink of its own.

    Connection state lives in ``status`` (EasyMesh vocabulary, e.g.
    ``connected``). On Deco the firmware exposes that value as
    ``group_status``, so both fields are filled with the same string; callers
    that only read ``status`` still work across families.
    """
    _macaddr: EUI48 | None = None
    _ipaddr: IPv4Address | None = None
    _parent_macaddr: EUI48 | None = None
    name: str | None = None
    model: str | None = None
    role: str | None = None
    status: str | None = None
    device_type: str | None = None
    vendor: str | None = None
    location: str | None = None
    connect_type: str | None = None
    mesh_type: str | None = None
    client_num: int | None = None
    signal_level: int | None = None
    support_reboot: bool | None = None
    web_access: bool | None = None
    hardware_version: str | None = None
    firmware_version: str | None = None
    internet_status: str | None = None
    group_status: str | None = None
    signal_2g: int | None = None
    signal_5g: int | None = None
    rx_rate_2g: int | None = None
    rx_rate_5g: int | None = None
    tx_rate_2g: int | None = None
    tx_rate_5g: int | None = None
    wired_ports: int | None = None

    @property
    def macaddr(self) -> str | None:
        return str(self._macaddr) if self._macaddr is not None else None

    @property
    def macaddress(self) -> EUI48 | None:
        return self._macaddr

    @property
    def ipaddr(self) -> str | None:
        return str(self._ipaddr) if self._ipaddr is not None else None

    @property
    def ipaddress(self) -> IPv4Address | None:
        return self._ipaddr

    @property
    def parent_macaddr(self) -> str | None:
        return str(self._parent_macaddr) if self._parent_macaddr is not None else None

    @property
    def parent_macaddress(self) -> EUI48 | None:
        return self._parent_macaddr

    @property
    def is_main_router(self) -> bool:
        # Both role vocabularies are accepted so one predicate serves every mesh
        # family: EasyMesh names the head node 'main_router', Deco 'master'.
        return self.role in ('main_router', 'master')


@dataclass
class MeshClient:
    """A client associated with one mesh access point."""
    _macaddr: EUI48 | None = None
    _ipaddr: IPv4Address | None = None
    hostname: str | None = None
    connection_type: str | None = None
    guest: str | None = None
    device_type: str | None = None
    signal: int | None = None
    rx_rate: int | None = None
    tx_rate: int | None = None
    is_wired: bool | None = None

    @property
    def macaddr(self) -> str | None:
        return str(self._macaddr) if self._macaddr is not None else None

    @property
    def macaddress(self) -> EUI48 | None:
        return self._macaddr

    @property
    def ipaddr(self) -> str | None:
        return str(self._ipaddr) if self._ipaddr is not None else None

    @property
    def ipaddress(self) -> IPv4Address | None:
        return self._ipaddr


@dataclass
class MeshApClients:
    """A mesh AP with clients from EasyMesh, OneMesh, C80, or Deco per-node ``client_list``."""
    name: str | None = None
    _macaddr: EUI48 | None = None
    _macaddr_24g: EUI48 | None = None
    _macaddr_5g: EUI48 | None = None
    _macaddr_6g: EUI48 | None = None
    link_speed_24g: int | None = None
    link_speed_5g: int | None = None
    link_speed_6g: int | None = None
    signal_level_24g: int | None = None
    signal_level_5g: int | None = None
    signal_level_6g: int | None = None
    signal_strength_24g: int | None = None
    signal_strength_5g: int | None = None
    signal_strength_6g: int | None = None
    clients: list[MeshClient] = field(default_factory=list)

    @property
    def macaddr(self) -> str | None:
        return str(self._macaddr) if self._macaddr is not None else None

    @property
    def macaddress(self) -> EUI48 | None:
        return self._macaddr

    @property
    def macaddr_24g(self) -> str | None:
        return str(self._macaddr_24g) if self._macaddr_24g is not None else None

    @property
    def macaddress_24g(self) -> EUI48 | None:
        return self._macaddr_24g

    @property
    def macaddr_5g(self) -> str | None:
        return str(self._macaddr_5g) if self._macaddr_5g is not None else None

    @property
    def macaddress_5g(self) -> EUI48 | None:
        return self._macaddr_5g

    @property
    def macaddr_6g(self) -> str | None:
        return str(self._macaddr_6g) if self._macaddr_6g is not None else None

    @property
    def macaddress_6g(self) -> EUI48 | None:
        return self._macaddr_6g


@dataclass
class IPv4Reservation:
    _macaddr: EUI48 | None = None
    _ipaddr: IPv4Address | None = None
    hostname: str | None = None
    enabled: bool = True

    @property
    def macaddr(self):
        return str(self._macaddr)

    @property
    def macaddress(self):
        return self._macaddr

    @property
    def ipaddr(self):
        return str(self._ipaddr)

    @property
    def ipaddress(self):
        return self._ipaddr


@dataclass
class BlockedDevice:
    """A device on the Access Control blacklist (Archer C80 / C24, C6U / SG family)."""
    _macaddr: EUI48
    hostname: str = ''

    @property
    def macaddr(self):
        return str(self._macaddr)

    @property
    def macaddress(self):
        return self._macaddr


@dataclass
class AccessControlStatus:
    """Access Control switch (Archer C80 / C24, C6U / SG family)."""
    enable: bool
    # Firmware vocabulary: 'blacklist' or 'whitelist'
    mode: str


@dataclass
class IsolatedDevice:
    """A device on the Security → Device Isolation list (``iot_security``)."""
    _macaddr: EUI48
    hostname: str = ''
    online: bool | None = None
    device_type: str | None = None

    @property
    def macaddr(self):
        return str(self._macaddr)

    @property
    def macaddress(self):
        return self._macaddr


@dataclass
class DeviceIsolationStatus:
    """Security → Device Isolation (``iot_security``); not guest or AP isolation."""
    enable: bool | None
    devices: list[IsolatedDevice] = field(default_factory=list)


@dataclass
class ParentalControlDevice:
    """A device assigned to a Parental Controls profile (``smart_network`` patrol forms)."""
    _macaddr: EUI48
    hostname: str = ''
    client_type: str | None = None

    @property
    def macaddr(self):
        return str(self._macaddr)

    @property
    def macaddress(self):
        return self._macaddr


@dataclass
class ParentalControlProfile:
    """A Parental Controls profile (Basic → Parental Controls, ``patrol_owner_list``).

    Time values are minutes as the firmware stores them; a field the firmware
    omitted or sent unreadable stays ``None``. Bedtime fields are the C6-style
    workday/weekend minutes. Archer AX ``mon_time``…``sun_time`` hour masks are
    not part of this object.
    """
    owner_id: str
    name: str
    internet_blocked: bool | None
    devices: list[ParentalControlDevice] = field(default_factory=list)
    workday_time_limit_enable: bool | None = None
    workday_daily_time: int | None = None
    weekend_time_limit_enable: bool | None = None
    weekend_daily_time: int | None = None
    workday_bed_time_enable: bool | None = None
    workday_bed_time_begin: int | None = None
    workday_bed_time_end: int | None = None
    weekend_bed_time_enable: bool | None = None
    weekend_bed_time_begin: int | None = None
    weekend_bed_time_end: int | None = None


@dataclass
class IPv4ReservationsInfo:
    """IPv4 reservation table plus the capacity the router reports for it.

    ``max_rules`` comes from the ``others.max_rules`` field of the
    reservation load response (e.g. 64 on Archer AX1800 v1.20); it is None
    when the firmware does not report a limit.
    """
    reservations: list[IPv4Reservation] = field(default_factory=list)
    max_rules: int | None = None

    @property
    def used(self) -> int:
        return len(self.reservations)

    @property
    def free(self) -> int | None:
        if self.max_rules is None:
            return None
        return max(0, self.max_rules - self.used)

    @property
    def is_full(self) -> bool:
        # False when max_rules is unknown — not proof that the table has free slots.
        return self.max_rules is not None and self.used >= self.max_rules


@dataclass
class IPv4DHCPLease:
    _macaddr: EUI48
    _ipaddr: IPv4Address
    hostname: str
    lease_time: str

    @property
    def macaddr(self):
        return str(self._macaddr)

    @property
    def macaddress(self):
        return self._macaddr

    @property
    def ipaddr(self):
        return str(self._ipaddr)

    @property
    def ipaddress(self):
        return self._ipaddr


@dataclass
class IPv4PortForward:
    name: str
    _ipaddr: IPv4Address
    external_port: str
    internal_port: str
    protocol: str
    enabled: bool = True

    @property
    def ipaddr(self):
        return str(self._ipaddr)

    @property
    def ipaddress(self):
        return self._ipaddr


@dataclass
class IPv4Status:
    _wan_macaddr: EUI48 | None = None
    _wan_ipv4_ipaddr: IPv4Address | None = None
    _wan_ipv4_gateway: IPv4Address | None = None
    _wan_ipv4_conntype: str = ""
    _wan_ipv4_netmask: IPv4Address | None = None
    _wan_ipv4_pridns: IPv4Address | None = None
    _wan_ipv4_snddns: IPv4Address | None = None
    _lan_macaddr: EUI48 | None = None
    _lan_ipv4_ipaddr: IPv4Address | None = None
    lan_ipv4_dhcp_enable: bool | None = None
    _lan_ipv4_netmask: IPv4Address | None = None
    remote: bool | None = None

    @property
    def wan_macaddr(self) -> str | None:
        return str(self._wan_macaddr) if self._wan_macaddr is not None else None

    @property
    def wan_macaddress(self):
        return self._wan_macaddr

    @property
    def wan_ipv4_ipaddr(self):
        return str(self._wan_ipv4_ipaddr) if self._wan_ipv4_ipaddr is not None else None

    @property
    def wan_ipv4_conntype(self):
        return self._wan_ipv4_conntype

    @property
    def wan_ipv4_ipaddress(self):
        return self._wan_ipv4_ipaddr

    @property
    def wan_ipv4_gateway(self):
        return str(self._wan_ipv4_gateway) if self._wan_ipv4_gateway is not None else None

    @property
    def wan_ipv4_gateway_address(self):
        return self._wan_ipv4_gateway

    @property
    def wan_ipv4_netmask(self):
        return str(self._wan_ipv4_netmask) if self._wan_ipv4_netmask is not None else None

    @property
    def wan_ipv4_netmask_address(self):
        return self._wan_ipv4_netmask

    @property
    def wan_ipv4_pridns(self) -> str | None:
        return str(self._wan_ipv4_pridns) if self._wan_ipv4_pridns is not None else None

    @property
    def wan_ipv4_pridns_address(self):
        return self._wan_ipv4_pridns

    @property
    def wan_ipv4_snddns(self) -> str | None:
        return str(self._wan_ipv4_snddns) if self._wan_ipv4_snddns is not None else None

    @property
    def wan_ipv4_snddns_address(self):
        return self._wan_ipv4_snddns

    @property
    def lan_macaddr(self) -> str | None:
        return str(self._lan_macaddr) if self._lan_macaddr is not None else None

    @property
    def lan_macaddress(self):
        return self._lan_macaddr

    @property
    def lan_ipv4_ipaddr(self) -> str | None:
        return str(self._lan_ipv4_ipaddr) if self._lan_ipv4_ipaddr is not None else None

    @property
    def lan_ipv4_ipaddress(self):
        return self._lan_ipv4_ipaddr

    @property
    def lan_ipv4_netmask(self) -> str | None:
        return str(self._lan_ipv4_netmask) if self._lan_ipv4_netmask is not None else None

    @property
    def lan_ipv4_netmask_address(self):
        return self._lan_ipv4_netmask


@dataclass
class IPv6Status:
    wan_ipv6_enabled: bool | None = None
    _wan_ipv6_conn_status: str = ""
    _wan_ipv6_conntype: str = ""
    _wan_ipv6_addr_type: str = ""
    _wan_ipv6_addr: IPv6Address | None = None
    _wan_ipv6_gateway: IPv6Address | None = None
    _wan_ipv6_pridns: IPv6Address | None = None
    _wan_ipv6_snddns: IPv6Address | None = None
    _ipv6_site_prefix: IPv6Address | None = None
    _ipv6_site_prefix_length: str = ""

    @property
    def wan_ipv6_conn_status(self) -> str | None:
        return self._wan_ipv6_conn_status or None

    @property
    def wan_ipv6_conntype(self) -> str | None:
        return self._wan_ipv6_conntype or None

    @property
    def wan_ipv6_addr_type(self) -> str | None:
        return self._wan_ipv6_addr_type or None

    @property
    def wan_ipv6_addr(self) -> str | None:
        return str(self._wan_ipv6_addr) if self._wan_ipv6_addr is not None else None

    @property
    def wan_ipv6_gateway(self) -> str | None:
        return str(self._wan_ipv6_gateway) if self._wan_ipv6_gateway is not None else None

    @property
    def wan_ipv6_pridns(self) -> IPv6Address | None:
        return self._wan_ipv6_pridns

    @property
    def wan_ipv6_snddns(self) -> IPv6Address | None:
        return self._wan_ipv6_snddns

    @property
    def ipv6_site_prefix(self) -> str | None:
        return str(self._ipv6_site_prefix) if self._ipv6_site_prefix is not None else None

    @property
    def ipv6_site_prefix_length(self) -> str | None:
        return self._ipv6_site_prefix_length or None


@dataclass
class SMS:
    id: int
    sender: str
    content: str
    received_at: datetime
    unread: bool


@dataclass
class ServingCell:
    network_type: int
    band: int
    arfcn: int
    downlink_bandwidth: int | None = None
    downlink_frequency: int | None = None
    downlink_modulation: str | None = None
    uplink_modulation: str | None = None
    cqi: int | None = None
    ri: int | None = None
    resource_blocks: int | None = None
    rsrp: int | None = None
    rsrq: int | None = None
    rssi: int | None = None
    pci: int | None = None
    cell_id: int | None = None


@dataclass
class LTEStatus:
    enable: int | None = None
    connect_status: int | None = None
    network_type: int | None = None
    sim_status: int | None = None
    total_statistics: int | None = None
    cur_rx_speed: int | None = None
    cur_tx_speed: int | None = None
    data_limit: int | None = None
    enable_data_limit: bool | None = None
    warning_percent: int | None = None
    enable_payment_day: bool | None = None
    payment_day: int | None = None
    adjust_statistics: int | None = None
    sms_unread_count: int | None = None
    sig_level: int | None = None
    rsrp: int | None = None
    rsrq: int | None = None
    snr: int | None = None
    isp_name: str | None = None
    network_types: ClassVar[Mapping[int, str]] = MappingProxyType({
        0: "No Service",
        1: "GSM",
        2: "WCDMA",
        3: "4G LTE",
        4: "TD-SCDMA",
        5: "CDMA 1x",
        6: "CDMA 1x Ev-Do",
        7: "4G+ LTE",
        8: "5G NR",
    })
    sim_statuses: ClassVar[Mapping[int, str]] = MappingProxyType({
        0: "No SIM card detected or SIM card error.",
        1: "No SIM card detected.",
        2: "SIM card error.",
        3: "SIM card prepared.",
        4: "SIM locked.",
        5: "SIM unlocked. Authentication succeeded.",
        6: "PIN locked.",
        7: "SIM card is locked permanently.",
        8: "suspension of transmission",
        9: "Unopened",
    })

    @property
    def network_type_info(self) -> str:
        return self.network_types.get(self.network_type, "Unknown network type")

    @property
    def sim_status_info(self) -> str:
        return self.sim_statuses.get(self.sim_status, "Unknown SIM status")


@dataclass
class DSLStatus:
    """Physical layer status of a DSL line.

    Rates are in kbps. Noise margin and attenuation are in dB: the devices
    report them in tenths of a dB, and the client divides before populating
    these fields so the values match what the router's own web UI shows.
    """
    status: str | None = None
    modulation: str | None = None
    annex: str | None = None
    upstream_curr_rate: int | None = None
    downstream_curr_rate: int | None = None
    upstream_max_rate: int | None = None
    downstream_max_rate: int | None = None
    upstream_noise_margin: float | None = None
    downstream_noise_margin: float | None = None
    upstream_attenuation: float | None = None
    downstream_attenuation: float | None = None
    uptime: int | None = None

    @property
    def is_up(self) -> bool:
        return self.status == 'Up'


@dataclass
class RepeaterStatus:
    """Wireless backhaul of a range extender in repeater mode, as the extender reports it.

    ``rssi_*`` is the signal of the upstream access point in dBm. ``rx_rate_*`` and
    ``tx_rate_*`` are PHY link rates in Mbps, not measured throughput. ``bssid_*`` is
    the MAC address of the upstream access point radio on that band.

    On the RE813XE family, RSSI and PHY rates are ``None`` unless that band's
    connection reads ``connected``, so a dropped backhaul never shows stale values.
    This includes an unknown state: ``connection_*`` is ``None`` when the firmware
    does not report it, and ``'disconnected'`` (or another value) when it does.

    RE300 / RE315 (``TplinkRE330Router``) do not fill ``connection_*`` or PHY rates;
    they still report ``rssi_*`` whenever the firmware answers a non-zero reading
    (``0`` means no wireless measurement and stays ``None``).

    ``mesh_enable`` and ``mesh_sync_status`` are separate on purpose: a node can have
    mesh enabled but not synced. ``mesh_sync_status`` is the raw firmware value.

    ``backhaul_type`` is ``'wireless'`` / ``'wired'`` on firmware that reports the
    mesh backhaul medium (RE300 / RE315 via ``TplinkRE330Router``); ``None`` elsewhere.

    ``radio_mac_2g`` / ``radio_mac_5g`` and ``channel_2g`` / ``channel_5g`` identify the
    extender's own radios (RE300 / RE315), not the backhaul - useful to match on-wire
    fingerprints (1905 AL MACs, BSSIDs) against the unit. ``front_node_ip`` / ``front_node_mac``
    describe the upstream node when the backhaul is wired; ``None`` on wireless backhaul.

    ``upstream_node_id`` (RE300 / RE315) is the mesh node id of the uplink target as the
    firmware reports it. It does not match a field on ``MeshNode`` from a C80-style
    controller list; for wired backhaul join on ``front_node_mac``, and for wireless
    ``bssid_*`` may differ from the parent's LAN MAC.

    Any other field is ``None`` when the firmware does not report it.
    """
    connection_2g: str | None = None
    connection_5g: str | None = None
    internet_status: str | None = None
    ipconn_status: str | None = None
    ssid_2g: str | None = None
    ssid_5g: str | None = None
    _bssid_2g: EUI48 | None = None
    _bssid_5g: EUI48 | None = None
    rssi_2g: int | None = None
    rssi_5g: int | None = None
    rx_rate_2g: int | None = None
    tx_rate_2g: int | None = None
    rx_rate_5g: int | None = None
    tx_rate_5g: int | None = None
    mesh_enable: bool | None = None
    mesh_sync_status: str | None = None
    backhaul_type: str | None = None
    # Uplink identity (RE300 / RE315, web UI: Network Map -> router icon):
    # the upstream AP's SSID/BSSID per band and its mesh node id. This is reported
    # by the firmware, not inferred - no scan correlation needed.
    upstream_node_id: int | None = None
    # Own radio identity (RE300 / RE315): the radio MAC each band broadcasts on,
    # and the channel it currently uses. Not backhaul fields - they identify the
    # extender itself, e.g. to match on-wire fingerprints / BSSIDs against it.
    _radio_mac_2g: EUI48 | None = None
    _radio_mac_5g: EUI48 | None = None
    channel_2g: int | None = None
    channel_5g: int | None = None
    # Upstream node when the mesh backhaul is wired (EasyMesh frontNodeInfo);
    # None on wireless backhaul or when unreported.
    _front_node_ip: IPv4Address | None = None
    _front_node_mac: EUI48 | None = None

    @property
    def connected_2g(self) -> bool:
        return self.connection_2g == 'connected'

    @property
    def connected_5g(self) -> bool:
        return self.connection_5g == 'connected'

    @property
    def bssid_2g(self) -> str | None:
        return str(self._bssid_2g) if self._bssid_2g is not None else None

    @property
    def bssid_2g_macaddress(self) -> EUI48 | None:
        return self._bssid_2g

    @property
    def bssid_5g(self) -> str | None:
        return str(self._bssid_5g) if self._bssid_5g is not None else None

    @property
    def bssid_5g_macaddress(self) -> EUI48 | None:
        return self._bssid_5g

    @property
    def radio_mac_2g(self) -> str | None:
        return str(self._radio_mac_2g) if self._radio_mac_2g is not None else None

    @property
    def radio_mac_2g_macaddress(self) -> EUI48 | None:
        return self._radio_mac_2g

    @property
    def radio_mac_5g(self) -> str | None:
        return str(self._radio_mac_5g) if self._radio_mac_5g is not None else None

    @property
    def radio_mac_5g_macaddress(self) -> EUI48 | None:
        return self._radio_mac_5g

    @property
    def front_node_ip(self) -> str | None:
        return str(self._front_node_ip) if self._front_node_ip is not None else None

    @property
    def front_node_ipaddress(self) -> IPv4Address | None:
        return self._front_node_ip

    @property
    def front_node_mac(self) -> str | None:
        return str(self._front_node_mac) if self._front_node_mac is not None else None

    @property
    def front_node_macaddress(self) -> EUI48 | None:
        return self._front_node_mac


@dataclass
class VPNStatus:
    openvpn_enable: bool | None = None
    pptpvpn_enable: bool | None = None
    ipsecvpn_enable: bool | None = None
    openvpn_clients_total: int = 0
    pptpvpn_clients_total: int = 0


@dataclass
class VpnClientDevice:
    _macaddr: EUI48
    name: str
    enabled: bool

    @property
    def macaddr(self) -> str:
        return str(self._macaddr)

    @property
    def macaddress(self) -> EUI48:
        return self._macaddr


@dataclass
class VpnClientStatus:
    enabled: bool
    servers: list[VpnClientServer] = field(default_factory=list)
    devices: list[VpnClientDevice] = field(default_factory=list)


@dataclass
class VpnClientServer:
    id: str
    name: str
    protocol: VpnClientServerProtocol
    active: bool
    status: str | None = None


@dataclass
class WifiStatus:
    enable: bool | None = None
    ssid: str | None = None
    hidden: bool | None = None
    encryption: str | None = None
    psk_key: str | None = None
    portal_enable: bool | None = None
    portal_password: str | None = None
    channel: int | None = None


@dataclass
class PortStatus:
    port: int
    enabled: bool | None = None
    link_up: bool | None = None
    auto_negotiation: bool | None = None
    configured_speed: int | None = None
    configured_duplex: str | None = None
    negotiated_speed: int | None = None
    negotiated_duplex: str | None = None
    flow_control_enabled: bool | None = None
    flow_control_active: bool | None = None
    lag: int | None = None
    tx_good_packets: int | None = None
    tx_bad_packets: int | None = None
    rx_good_packets: int | None = None
    rx_bad_packets: int | None = None


@dataclass
class RouterPortStatus:
    # Link state of a router Internet/LAN port (C5400X / C6U / SG / V1_11 Network Map).
    # Unlike PortStatus (TL-SG108E), this has no admin enable, flow control, LAG or packet counters.
    port: int
    link_up: bool | None = None
    negotiated_speed: int | None = None
    negotiated_duplex: str | None = None


@dataclass
class PortModes:
    wan_aggregation: bool | None = None
    link_aggregation: bool | None = None
    iptv: bool | None = None


@dataclass
class UsbStorage:
    disks: int | None = None
    # Bytes, summed over the volumes of every disk (None when no size could be read)
    capacity: int | None = None
    used: int | None = None
    free: int | None = None


@dataclass
class UsbSharing:
    samba: bool | None = None
    ftp: bool | None = None
    ftp_internet: bool | None = None
    media_sharing: bool | None = None
    time_machine: bool | None = None


@dataclass
class VpnServerSettings:
    openvpn_enabled: bool | None = None
    openvpn_protocol: str | None = None
    openvpn_port: int | None = None
    openvpn_access: str | None = None
    pptp_enabled: bool | None = None
    pptp_unencrypted_access: bool | None = None
    pptp_samba_access: bool | None = None


@dataclass
class ClientsPerBand:
    wired: int | None = None
    wifi_2g: int | None = None
    wifi_5g: int | None = None
    wifi_5g_2: int | None = None


@dataclass
class DailyTraffic:
    # Bytes per day, newest first: index 0 is today
    downloads: list[int | None] = field(default_factory=list)
    uploads: list[int | None] = field(default_factory=list)

    @property
    def download_today(self) -> int | None:
        return self.downloads[0] if self.downloads else None

    @property
    def upload_today(self) -> int | None:
        return self.uploads[0] if self.uploads else None


@dataclass
class WifiNetwork:
    """One WiFi network as its settings page reads it, without the password.

    Guest networks only fill enable, ssid, hidden and encryption: the radio fields belong to the main network of
    each band.
    """
    enable: bool | None = None
    ssid: str | None = None
    hidden: bool | None = None
    encryption: str | None = None
    channel: str | None = None
    current_channel: int | None = None
    hwmode: str | None = None
    htmode: str | None = None
    txpower: str | None = None
    airtime_fairness: bool | None = None
    mu_mimo: bool | None = None


@dataclass
class WifiOffPeriod:
    # Whole hours, 0-24; end may be before start (overnight, e.g. 23 -> 7)
    start: int
    end: int
    # Router day names (sun, mon, tue, wed, thu, fri, sat); empty = every day
    days: list[str] = field(default_factory=list)


@dataclass
class WifiSchedule:
    enable: bool | None = None
    off_periods: int | None = None
    off_now_2g: bool | None = None
    off_now_5g: bool | None = None
    off_now_5g_2: bool | None = None
    # The off periods themselves, in the router's order (None when the router gave no list)
    periods: list[WifiOffPeriod] | None = None


@dataclass
class GuestNetworkAccess:
    each_other: bool | None = None
    local_network: bool | None = None


@dataclass
class WanSpeed:
    # Live internet port rate, bytes per second (assumed: the web page shows value / 1024 as KB/s)
    download: int | None = None
    upload: int | None = None
    time: datetime | None = None


@dataclass
class SpeedTest:
    # The router's own speed test; Mbit/s like the web page (the router reports Mbit/s x 1024)
    status: str | None = None
    download: float | None = None
    upload: float | None = None
    time: datetime | None = None


@dataclass
class WanPortSpeed:
    value: str | None = None
    speed: int | None = None
    duplex: str | None = None
    auto_negotiation: bool | None = None
    supported: list[str] = field(default_factory=list)


@dataclass
class QoSSettings:
    enabled: bool | None = None
    mode: str | None = None
    bandwidth_mode: str | None = None
    download_bandwidth: float | None = None
    upload_bandwidth: float | None = None


@dataclass
class SecuritySettings:
    remote_management: bool | None = None
    remote_management_any_address: bool | None = None
    remote_management_http_port: int | None = None
    remote_management_https_port: int | None = None
    local_https: bool | None = None
    dmz: bool | None = None
    dmz_host: str | None = None
    upnp: bool | None = None
    upnp_mappings: int | None = None
    upnp_mappings_by_protocol: dict[str, int] | None = None
    port_forwards: int | None = None
    port_forwards_enabled: int | None = None
    spi_firewall: bool | None = None
    ping_from_wan: bool | None = None
    ping_from_lan: bool | None = None
    access_control: bool | None = None
    access_control_mode: str | None = None
    access_control_blocked: int | None = None


@dataclass
class HomeCareStatus:
    malicious_content_filter: bool | None = None
    intrusion_prevention: bool | None = None
    infected_device_quarantine: bool | None = None
    protected_days: int | None = None
    database_checked: datetime | None = None
    database_updating: bool | None = None
    rules_version: int | None = None


@dataclass
class BlockedThreats:
    events: int = 0
    hits: int = 0
    by_type: dict[str, int] = field(default_factory=dict)
    last_time: datetime | None = None
    last_type: str | None = None
    last_category_id: int | None = None


@dataclass
class IpMacBinding:
    enable: bool | None = None
    arp_entries: int | None = None
    bindings: int | None = None


@dataclass
class FirmwareUpdate:
    installed_version: str | None = None
    latest_version: str | None = None
    update_available: bool | None = None
    release_notes: str | None = None


@dataclass
class RebootSchedule:
    enable: bool | None = None
    time: str | None = None
    cycle: str | None = None
    day: str | None = None


@dataclass
class AutoUpgrade:
    enable: bool | None = None
    time: int | None = None


@dataclass
class RouterTime:
    time: datetime | None = None
    read_at: datetime | None = None
    automatic: bool | None = None
    timezone: str | None = None
    ntp_servers: list[str] = field(default_factory=list)
    dst_enable: bool | None = None
    dst_active: bool | None = None
    dst_start: str | None = None
    dst_end: str | None = None


@dataclass
class SystemLog:
    entries: int | None = None
    levels: dict[str, int] = field(default_factory=dict)
