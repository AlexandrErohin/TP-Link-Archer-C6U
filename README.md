# TP-Link Router API (supports also Mercusys Router)
Python package for API access and management for TP-Link and Mercusys Routers. See [Supported routers](#supports)

[![Pypi](https://img.shields.io/pypi/v/tplinkrouterc6u)](https://pypi.org/project/tplinkrouterc6u/)
[![Downloads](https://static.pepy.tech/personalized-badge/tplinkrouterc6u?period=total&units=international_system&left_color=grey&right_color=orange&left_text=Downloads)](https://pypi.org/project/tplinkrouterc6u/)
![Python versions](https://img.shields.io/pypi/pyversions/tplinkrouterc6u)

## Installation
`pip install tplinkrouterc6u`

## Dependencies
 - [requests](https://pypi.org/project/requests/)
 - [pycryptodome](https://pypi.org/project/pycryptodome/)
 - [macaddress](https://pypi.org/project/macaddress/)

## Usage
- Enter the host & credentials used to log in to your router management page. Username is `admin` by default. But you may pass username as third parameter. Some routers have default username - `user`
- EX series (and some password-only UIs such as EX920): use username `user` — `admin` is rejected even when the web UI does not ask for a username
- Use Local Password which is for Log In with Local Password. Login with TP-LINK ID doesnt work
- If you use `https` connection - You need to turn on "Local Management via HTTPS" (advanced->system->administration) in the router web UI
- C80-family and RE330-family clients enable legacy TLS renegotiation on `https://` hosts. A self-signed router certificate still needs `verify_ssl=False`.

```python
from tplinkrouterc6u import (
    TplinkRouterProvider,
    TplinkRouterV1_11,
    TplinkRouterSG, # For routers like Archer BE3600, BE230, BE600 (SG crypto)
    TplinkRouterAX72,
    TplinkRouter,
    TplinkC1200Router,
    TplinkC5400XRouter,
    TPLinkMRClient, # Class for MR series routers which supports old firmwares with AES cipher CBC mode
    TPLinkMRClientGCM, # Class for MR series routers which supports AES cipher GCM mode
    TPLinkMR200Client,
    TPLinkMR6400v7Client,
    TPLinkMR600Client, # Class for MR series that replaced the RSA key exchange with ECIES over NIST P-224
    TPLinkVRClient,
    TPLinkVR400v2Client,
    TplinkVR1200vRouter,
    TPLinkEXClient, # Class for EX series routers which supports old firmwares with AES cipher CBC mode
    TPLinkEXClientGCM, # Class for EX series routers which supports AES cipher GCM mode
    TPLinkEXClientGCMOAEP, # EX GCM + RSA-OAEP signatures (e.g. EX920)
    TPLinkRClient, # For routers like TL-R470GP-AC
    TPLinkERClient, # For Omada gateways like ER605 in standalone mode (no Omada controller)
    TPLinkXDRClient,
    TPLinkDecoClient,
    TplinkDecoSGRouter,  # Mercusys Halo / Deco with SG encryption (e.g. H60XR)
    TplinkHaloH50GRouter,  # Mercusys Halo with ?code=7 login (e.g. H50G)
    TplinkDecoE4RRouter,
    TPLinkEAP115Client,
    TPLinkCPE210Client,
    TPLinkSG108EClient,
    TplinkC80Router,  # C80 / C24 / TL-WR844N / Archer MR515
    TplinkWDRRouter,
    TPLinkC50Client,
    TPLinkWR841NClient,
    TplinkRE330Router,
    TplinkRE365Router,
    TplinkWA850RERouter,
    TplinkRE813XERouter,
    TplinkRE235BERouter,
    TplinkPGW2440Router,
    TplinkC3200Router,
    Connection
)
from logging import Logger
import traceback

# Prefer the provider: it picks a matching client for your router
router = TplinkRouterProvider.get_client('http://192.168.0.1', 'password')
logger = Logger('test')
# You may use a client class directly, e.g.:
# router = TplinkRouter('http://192.168.0.1', 'password')
# You may also pass username if it is different and a logger to log errors as
# router = TplinkRouter('http://192.168.0.1', 'password', 'admin2', logger=logger)
# C5400X: plain local password works with get_client() / TplinkC1200Router (PKCS#1 fallback)
# and with TplinkC5400XRouter directly (encrypts with PKCS#1). Web-encrypted value still accepted.
# router = TplinkC5400XRouter('http://192.168.0.1', 'password', logger=logger)
# RE813XE / RE700X / similar: use web encrypted password
# router = TplinkRE813XERouter('http://192.168.0.1', 'WebEncryptedPassword', logger=logger)
# RE365: local web password (plaintext); reboot / set_wifi / get_ipv4_status are NotImplementedError
# router = TplinkRE365Router('http://192.168.0.1', 'password', logger=logger)
# TL-WA850RE v5.0: local web password (plaintext); reboot / set_wifi / get_ipv4_status are NotImplementedError.
# 2.4 GHz only (`wifi_5g_enable` is None). Wi-Fi client rows follow the firmware sample and were not confirmed on hardware.
# router = TplinkWA850RERouter('http://192.168.0.1', 'password', logger=logger)
# RE235BE: local web password (plaintext); same API as RE813XE over the classic LuCI encryption
# router = TplinkRE235BERouter('http://192.168.0.1', 'password', logger=logger)
# PGW2440 (powerline Wi-Fi extender): local web password (plaintext); set_wifi is NotImplementedError.
# router = TplinkPGW2440Router('http://192.168.0.1', 'password', logger=logger)
# Halo H50G: local web password (plaintext); set_wifi is NotImplementedError (Wi-Fi only via Mercusys app).
# reboot uses the Deco mac_list payload (same as the web UI; not verified on H50G hardware yet).
# router = TplinkHaloH50GRouter('http://192.168.0.1', 'password', logger=logger)
# ER605 in standalone mode: https only, the certificate is self-signed; set_wifi is NotImplementedError.
# With several WANs, the WAN fields describe the first one that is up. reboot was not verified on hardware yet.
# router = TPLinkERClient('https://192.168.0.1', 'password', logger=logger, verify_ssl=False)

try:
    # Or: with router:  # authorize on enter, logout on exit
    router.authorize()
    # Get firmware info - returns Firmware
    firmware = router.get_firmware()

    # Get status info - returns Status
    status = router.get_status()
    if status.guest_2g_enable is False:  # guest 2.4G wifi is disabled (None means not supported)
        router.set_wifi(Connection.GUEST_2G, True)  # turn on guest 2.4G wifi

    # Get IPv6 status (not implemented on every client → NotImplementedError)
    try:
        ipv6_status = router.get_ipv6_status()
        print(ipv6_status.wan_ipv6_addr, ipv6_status.wan_ipv6_gateway)
    except NotImplementedError:
        pass

    # Get EasyMesh / OneMesh nodes. On C6U-family clients the first failed probe
    # returns [] and disables that form until a new client; after a successful
    # scan, later errors (timeout, ClientError, SessionExpired) are raised.
    try:
        for node in router.get_mesh_nodes():
            print(f"{(node.name or ''):24} {(node.model or ''):16} {node.macaddr} "
                  f"{(node.ipaddr or ''):16s} {(node.role or ''):16} clients={node.client_num}")
    except NotImplementedError:
        pass

    # Mesh clients per AP (C6U/SG/C80/Deco/Halo). Merge onto status.devices by MAC for ap_name / signal
    try:
        for ap in router.get_mesh_clients():
            print(f"{(ap.name or ''):24} {ap.macaddr} clients={len(ap.clients)}")
            for client in ap.clients:
                print(f"  {client.macaddr} {client.hostname} signal={client.signal}")
    except NotImplementedError:
        pass

    # Optional methods (not on every client)
    try:
        reservations = router.get_ipv4_reservations()
        reservations.sort(key=lambda a: a.ipaddr)
        for res in reservations:
            print(f"{res.macaddr} {res.ipaddr:16s} {res.hostname:36} {'Permanent':12}")
    except (AttributeError, NotImplementedError):
        pass

    try:
        leases = router.get_ipv4_dhcp_leases()
        leases.sort(key=lambda a: a.ipaddr)
        for lease in leases:
            print(f"{lease.macaddr} {lease.ipaddr:16s} {lease.hostname:36} {lease.lease_time:12}")
    except (AttributeError, NotImplementedError):
        pass

    router.logout()  # always logout; TP-Link Web Interface only supports up to 1 user logged in
except Exception as e:
    logger.error(traceback.format_exc())
```

The TP-Link Web Interface only supports up to 1 user logged in at a time (for security reasons, apparently).
So before action you need to authorize and after logout. You can also use `with router:` (calls `authorize()` / `logout()` automatically).

### <a id="encrypted_pass">Web Encrypted Password</a>
For Archer C5400X (and firmwares that reject zero-padded RSA login), the **plain local password** works with `TplinkRouterProvider.get_client()`, `TplinkC1200Router`, and `TplinkC5400XRouter` — PKCS#1 v1.5 like the web UI. You do not need the browser-copied value for those paths. Use the local username (`admin` / `user`); a TP-Link ID email is not accepted by `get_client()`.

If you got exception - `use web encrypted password instead. Check the documentation!`
or prefer to paste the browser value for `TplinkC5400XRouter` / `TplinkRE813XERouter` (RE813XE, RE700X, …), get it by these actions:
1. Go to the login page of your router. (default: 192.168.0.1).
2. Type in the password you use to login into the password field.
3. Click somewhere else on the page so that the password field is not selected anymore.
4. Open the JavaScript console of your browser (usually by pressing F12 and then clicking on "Console").
5. Type `document.getElementById("login-password").value;`
6. Copy the returned value as password and use it.


## Safe, passive-first router discovery (opt-in)

The legacy `TplinkRouterProvider.get_client(...)` auto-selection is retained
for backward compatibility. It can try several authentication mechanisms and
is **not** appropriate for routers with strict login-lockout behavior, and the
client it returns is not authorized yet — call `authorize()` before use.

For a cautious first attempt, use `TplinkRouterProvider.discover(host)` to
fingerprint known LuCI variants without credentials or login attempts:

```python
from tplinkrouterc6u import TplinkRouterProvider
result = TplinkRouterProvider.discover('http://192.168.0.1')
print(result.client_name, result.confidence, result.evidence)
# Optionally authenticate just the one detected backend:
router = TplinkRouterProvider.get_client_safe(
    'http://192.168.0.1', 'local-password')
```

The opt-in `get_client_safe` method selects a single SG, V1_11 or classic LuCI
backend (when fingerprinting is unambiguous) and attempts authentication at
most once, returning an already-logged-in session. It does not call
`supports()` or fall back to other logins if authentication fails. Unknown or
ambiguous firmware raises `DetectionError`; select a known client explicitly
rather than guessing. Key sizes are only a medium-confidence fingerprint, not
proof of a signing scheme, and supported model coverage remains limited
(families such as PGW2440 / RE235BE / RE813XE / MR / EX are not selected by
`get_client_safe` — use `get_client()` or construct the client class directly).

SG and AX72 both expose a 512-bit auth key, and some SG firmwares omit
SG/CE_RED certification (e.g. Archer BE600 US). Discovery therefore leaves a
512-bit auth key unresolved; use `get_client()`, or construct
`TplinkRouterSG` / `TplinkRouterAX72` directly. Over HTTPS, an SG firmware that
answers the encrypted login with `no such callback` and reports `SG CLS L1 STAGE2`
or `EU CE RED` (Archer AX72 v1.0 firmware 1.4.5) is retried once with a plain form
body; later polls on that client stay on that transport. HTTP stays encrypted.
Encrypted `TplinkRouterSG` sends reads (`read` / `load` / `list` / `loadDevice`) as a
`sign=&data=` string and mutations as a form dict, matching the BE-series write path.
`add_ipv4_reservation()` uses a JSON body instead when the firmware accepts one (Archer BE550 v2.0). An empty JSON `load` of `{}` counts as support, same as `[]` and `{"list": [...]}`. `update_ipv4_reservation()` and `delete_ipv4_reservation()` stay on the form write; update was not checked on BE550 v2.0.
Classic LuCI historically
retries login once after a malformed or 403 response; `get_client_safe`
disables that second try so a wrong password never burns two attempts — on a
few firmwares a correct password that gets a transient first 403 may therefore
need a manual retry.

## Functions
Not every method is available on every client. Methods below `get_ipv6_status` that are model-specific (reservations, VPN client, SMS/LTE, …) raise `AttributeError` / `NotImplementedError` or are simply missing on unsupported routers.

| Function | Args | Description | Return |
|---|---|---|---|
| get_firmware |   | Gets firmware info about the router | [Firmware](#firmware) |
| get_status |   | Gets status about the router info including wifi statuses and connected devices info. On C6U/SG/AX72/V1_11 this does **not** fill EasyMesh `Device.ap_name` / mesh signal — use `get_mesh_clients()`. Deco / Halo `get_status()` likewise leaves `Device.ap_name` unset; merge it from `get_mesh_clients()`. On EX, some firmwares fill hosts only after the matching web UI page; the first conclusive miss disables that retry. After hosts or EasyMesh association tables have come back once, a later empty or dropped poll does not permanently hide clients. EX Wi-Fi `signal` and packet counters come from `DEV2_ADT_WIFI_CLIENT`; some HX510 firmware answers that object only after `main/wirelessStat.htm` | [Status](#status) |
| get_ipv4_status |   | Gets WAN and LAN IPv4 status info, gateway, DNS, netmask | [IPv4Status](#IPv4Status) |
| get_ipv6_status |   | Gets WAN IPv6 status info, gateway, DNS, site prefix (c6u/SG, MR/EX/VR, C80-style; others raise `NotImplementedError`). On C6U / SG / AX72 / V1_11 / C5400X / C1200, `wan_ipv6_conn_status` for `pppoev6` comes from `wan_ipv6_pppoe`; a `ClientError` on that read leaves the status `None` while the address and `ipv6_site_prefix` stay filled. `ipv6_site_prefix` is still read from `wan_ipv6_dynamic`. `SessionExpired` is raised | [IPv6Status](#IPv6Status) |
| get_mesh_nodes |   | Gets mesh nodes reported by the main router (EasyMesh or OneMesh on C6U/SG/AX72/V1_11/C5400X/C1200; OneMesh cgi OIDs on MR/VR act clients; EasyMesh agents on C80-style; Deco mesh units including the master). On the C6U family the first failed EasyMesh/OneMesh probe returns `[]` and disables that form until a new client; after a successful probe, later scan errors (`ClientError`, timeout, `SessionExpired`) are raised. If `get_mesh_device_list_all` is missing, EasyMesh satellites are read from `mesh_sclient_list_all` and the controller is added from `mesh_topology`. Other families that implement it return an empty list without mesh; clients that do not implement it (e.g. EX) raise `NotImplementedError` | [[MeshNode]](#MeshNode) |
| get_mesh_clients |   | Gets mesh clients grouped by access point (EasyMesh or OneMesh on C6U/SG/AX72/V1_11/C5400X/C1200; OneMesh cgi OIDs on MR/VR act clients; inline per agent on C80-style; per-node `client_list` on Deco / Halo). Merge by MAC onto `get_status()` devices for `ap_name` / satellite signal. Same C6U-family probe/latch rules as `get_mesh_nodes`; a failed per-AP EasyMesh detail or Deco per-node `client_list` skips that AP, while `SessionExpired` is raised. On the `mesh_sclient_list_all` fallback, a missing controller `mesh_sclient_detail` is filled from `mesh_topology`. Deco / Halo client rows have no RSSI, so `MeshClient.signal` stays `None`. Other families that implement it return an empty list without mesh; clients that do not implement it (e.g. EX) raise `NotImplementedError` | [[MeshApClients]](#MeshApClients) |
| get_ipv4_reservations |   | Gets IPv4 reserved addresses (static) | [[IPv4Reservation]](#IPv4Reservation) |
| get_ipv4_reservations_info |   | Gets IPv4 reserved addresses plus the table capacity (`max_rules`) reported by the router (Archer / LuCI clients) | [IPv4ReservationsInfo](#IPv4ReservationsInfo) |
| add_ipv4_reservation | macaddr: str, ipaddr: str, comment: str = '', enable: bool = True, verify: bool = True | Adds an IPv4 DHCP address reservation (Archer / LuCI clients). With `verify` it refuses a duplicate MAC/IP or a full table and checks the row was stored, raising `ClientException` otherwise (some firmware answers success without saving). On `TplinkRouterSG`, `insert` / `remove` and other mutations use the same write body as `operation=write`, except that `insert` is sent as JSON when the firmware accepts it. The JSON probe accepts `[]`, `{}`, and `{"list": [...]}`. The JSON insert sends `hostname` and omits `comment`. Until JSON has been accepted once, each insert takes one extra read, also with `verify=False` |   |
| update_ipv4_reservation | old_macaddr: str, macaddr: str = None, ipaddr: str = None, comment: str = None, enable: bool = None, verify: bool = True | Edits a reservation in place with the router's own `update` operation (Archer / LuCI clients); unset fields keep their value. With `verify` it checks the change was stored. On `TplinkRouterSG` this write stays a form dict, including Archer BE550 v2.0; that update path was not checked on BE550 hardware | [IPv4Reservation](#IPv4Reservation) |
| delete_ipv4_reservation | macaddr: str, verify: bool = True | Deletes an IPv4 DHCP address reservation (Archer / LuCI clients). With `verify` it checks the row is gone and that the other readable MACs did not change; duplicate MACs refuse the remove |   |
| get_ipv4_port_forwards |   | Gets IPv4 port forwarding (virtual server) rules (Archer / LuCI clients) | [[IPv4PortForward]](#IPv4PortForward) |
| add_ipv4_port_forward | name: str, external_port: str \| int, internal_port: str \| int, ipaddr: str, protocol: str = 'TCP', enable: bool = True | Adds an IPv4 port forwarding rule; `external_port` accepts a single port or a `start-end` range, `protocol` is TCP/UDP/ALL (Archer / LuCI clients) |   |
| update_ipv4_port_forward | name: str, new_name: str = None, external_port: str \| int = None, internal_port: str \| int = None, ipaddr: str = None, protocol: str = None, enable: bool = None | Updates an IPv4 port forwarding rule identified by its name (Archer / LuCI clients) |   |
| delete_ipv4_port_forward | name: str | Deletes an IPv4 port forwarding rule by name (Archer / LuCI clients) |   |
| get_access_control |   | Access Control enable flag and mode (`blacklist` / `whitelist`) (Archer C80 / C24, C6U / SG family). On C6U / SG incomplete or unknown enable/mode raises `ClientError` | [[AccessControlStatus]](#access_control_status) |
| set_access_control | enable: bool = None, mode: str = None | Turn Access Control on/off and/or set `blacklist` / `whitelist` mode; omit a field to leave it unchanged (Archer C80 / C24, C6U / SG family) |   |
| get_blocked_devices |   | Devices on the Access Control blacklist (Archer C80 / C24, C6U / SG family); the list is kept even while Access Control is off or in whitelist mode | [[BlockedDevice]](#blocked_device) |
| block_device | mac: str, name: str = '' | Add a device to the Access Control blacklist only; does not enable Access Control or change mode — use `set_access_control` for that (Archer C80 / C24, C6U / SG family). Already listed MACs are left as they are. On C6U / SG the list is reloaded afterwards and `ClientException` is raised if the router did not store the entry or the list is full |   |
| unblock_device | mac: str | Remove a device from the Access Control blacklist; enable/mode stay as they are (Archer C80 / C24, C6U / SG family). On C6U / SG a MAC that is not listed is left alone; `ClientException` if the router kept the entry, the MAC is ambiguous, or the other readable MACs changed after the indexed remove |   |
| get_device_isolation |   | Security → Device Isolation enable flag and isolated MAC list (`iot_security`; C6U / SG / AX72 / V1_11). Not guest or AP isolation. Unreadable enable stays `None`. `SessionExpired` if the session ran out. Verified on Archer AX55 v2.0 | [[DeviceIsolationStatus]](#device_isolation_status) |
| set_device_isolation | enable: bool | Turn Security → Device Isolation on/off (C6U / SG / AX72 / V1_11). Uses `true`/`false` (not LuCI `on`/`off`); re-reads afterwards. `ClientError` if the readback flag is missing/unreadable; `ClientException` if a valid stored flag does not match; `SessionExpired` if the session ran out on the write or the readback |   |
| led_status |   | Whether the router LEDs are on (C6U / SG / AX72 / V1_11). `None` when the flag is unreadable; `ClientError` when the firmware has no LED form; `SessionExpired` if the session ran out | bool, None |
| set_led | enable: bool | Turn the router LEDs on or off and re-read the setting (C6U / SG / AX72 / V1_11). A write answer of `{"success": true}` without a `data` block is accepted; the readback decides. `ClientError` if the readback flag is missing/unreadable; `ClientException` if a valid stored flag does not match; `SessionExpired` if the session ran out on the write or the readback |   |
| led_night_mode_status |   | Whether the LED night schedule is on (C6U / SG / AX72 / V1_11). Read only. `None` when the flag is unreadable; `ClientError` when the firmware has no LED night-mode form; `SessionExpired` if the session ran out | bool, None |
| get_parental_controls |   | Basic → Parental Controls profiles with their devices, Internet pause flag and time limits (`smart_network` patrol forms; C6U / SG / AX72 / V1_11). Missing optional fields stay `None`. Bedtime fields are the C6 workday/weekend minutes; Archer AX `mon_time`…`sun_time` hour masks are not mapped. Verified on Archer C6 v2.0; SG / AX72 / V1_11 were not confirmed on hardware. C5400X / C1200 raise `NotImplementedError` | [[ParentalControlProfile]](#parental_control_profile) |
| set_parental_control_internet_blocked | owner_id: str, blocked: bool | Pause (`True`) or resume Internet access of a Parental Controls profile, like the web UI button (C6U / SG / AX72 / V1_11). Re-reads afterwards. `ClientException` for an unknown `owner_id` or when the value was not stored; `ClientError` if the readback flag is unreadable; `SessionExpired` if the session ran out on the read or the write. Verified on Archer C6 v2.0; SG / AX72 / V1_11 were not confirmed on hardware. C5400X / C1200 raise `NotImplementedError` |   |
| get_ipv4_dhcp_leases |   | Gets IPv4 addresses assigned via DHCP | [[IPv4DHCPLease]](#IPv4DHCPLease) |
| set_ipv4_dhcps | enable: bool | Turn the LAN IPv4 DHCP server on or off (C6U / SG / AX72 / V1_11 / C5400X / C1200). Reads the current pool and writes it back with the new flag; a form without `ipaddr_start` / `ipaddr_end` raises `ClientError` and is not written. Re-reads afterwards. `ClientError` if the readback flag is missing/unreadable; `ClientException` if a valid stored flag does not match; `SessionExpired` if the session ran out. A write answer of `{"success": true}` without a `data` block is accepted. On C5400X / C1200 the write uses the existing form Content-Type and body-only `operation` |   |
| set_wifi | wifi: [Connection](#connection), enable: bool | Turn on/off host, guest, or IoT wifi bands |   |
| get_port_modes |   | Whether WAN aggregation, link aggregation and IPTV are on (Archer C5400X) | [PortModes](#port_modes) |
| nat_boost_status |   | Is NAT Boost (hardware NAT acceleration) on (Archer C5400X); None if the firmware has none. While it is off the Traffic Monitor counts every client's traffic | bool, None |
| get_clients_per_band | status: [Status](#status) = None | Clients per band, main and guest networks together (Archer C5400X). Pass a `Status` from a recent `get_status()` to avoid an extra poll; otherwise fetches one | [ClientsPerBand](#clients_per_band) |
| get_daily_traffic |   | Bytes downloaded and uploaded per day by every client together, as the Traffic Monitor chart shows them (Archer C5400X; answers also while the monitor is off). Includes traffic between local clients | [DailyTraffic](#daily_traffic) |
| get_wan_speed |   | Live internet rate from the Network Map, bytes/s (Archer C5400X) | [WanSpeed](#wan_speed) |
| get_speed_test |   | Result of the router's own speed test, Mbit/s (Archer C5400X) | [SpeedTest](#speed_test) |
| start_speed_test |   | Starts the router's own speed test (Archer C5400X). Loads the WAN for a while — avoid binding to a casual HA button. Call get_speed_test until its status is idle or fail, without logging out in between (like the web page) |   |
| get_wan_port_speed |   | Internet port Speed & Duplex value (`auto`, `1000F`, …) and the choices the router offers (Archer C5400X) | [WanPortSpeed](#wan_port_speed) |
| get_qos |   | Whether QoS is on and the total up/download bandwidth it shares out, Mbit/s (C6U / SG / AX72 / V1_11 via `smart_network?form=qos`; C5400X / C1200 via their own forms). `mode` / `bandwidth_mode` stay `None` on the C6U / SG form. A missing or unknown unit leaves that bandwidth `None`. `ClientError` if the form is missing or the reply is unreadable; `SessionExpired` if the session ran out. Verified on Archer AX23 v2.0; C6U / AX72 / V1_11 were not confirmed on hardware. C5400X / C1200 keep their own implementation | [QoSSettings](#qos_settings) |
| get_firmware_update |   | Installed firmware and, from TP-Link's cloud as the web UI shows it, the newest version and whether it is newer (Archer C5400X). Read only: it never starts the upgrade. Cloud fields stay empty/`None` without WAN or a TP-Link ID (local-only integrations should treat that as expected) | [FirmwareUpdate](#firmware_update) |
| get_reboot_schedule |   | The scheduled reboot: on/off, time, every day / week / month and which day (C6U / SG / AX72 / V1_11 / C5400X / C1200; the form was checked in the Archer AX72 v2 web UI, firmware 1.11.0, and on Archer C5400X; C6U / SG / V1_11 were not confirmed on hardware). A non-object reply leaves the fields `None` | [RebootSchedule](#reboot_schedule) |
| set_reboot_schedule | enable: bool, time: str = None, cycle: str = None, day: str = None | Turn the scheduled reboot on or off or change it (same routers as `get_reboot_schedule`); what is not given keeps its current value. Weekdays are sent as the web UI spells them: Mon, Tues, Wed, Thur, Fri, Sat, Sun. The router applies it only when its time comes from the internet |   |
| get_auto_upgrade |   | Firmware Auto Update: on/off and the hour it runs, 0-23 router time (C6U / SG / AX72 / V1_11; the form was checked in the Archer AX72 v2 web UI, firmware 1.11.0; C6U / SG / V1_11 were not confirmed on hardware). The web UI shows it only in router mode. A non-object reply leaves the fields `None`. C5400X / C1200 raise `NotImplementedError` | [AutoUpgrade](#auto_upgrade) |
| set_auto_upgrade | enable: bool, time: int = None | Turn firmware Auto Update on or off, and set its hour (0-23) when given (same routers as `get_auto_upgrade`). The router applies it only when its time comes from the internet, and moves the update to the next day when someone is using the internet at that hour. C5400X / C1200 raise `NotImplementedError` |   |
| get_router_time |   | The router clock, its time zone, NTP servers and daylight saving time (Archer C5400X) | [RouterTime](#router_time) |
| get_system_log |   | How many entries the system log has, per level; never their content, which names clients (Archer C5400X). The list follows the filter chosen on the System Log page | [SystemLog](#system_log) |
| traffic_monitor_status |   | Is the Traffic Monitor on (Archer C5400X) | bool, None |
| set_traffic_monitor | enable: bool | Turn the Traffic Monitor on or off (Archer C5400X) |   |
| smart_connect_status |   | Is Smart Connect (one network on every band) on (Archer C5400X) | bool, None |
| set_smart_connect | enable: bool | Turn Smart Connect on or off (Archer C5400X). Like the router web page, turning it on also gives the 5 GHz bands the 2.4 GHz name, security and password (URL intentionally has two `form=` params, as the web UI does); turning it off does not bring the old ones back |   |
| get_usb_storage |   | USB disks connected and, with a disk, its total, used and free space (Archer C5400X; sizes not yet checked with a disk) | [UsbStorage](#usb_storage) |
| get_usb_sharing |   | Whether Samba, FTP, FTP via internet, Media Sharing and Time Machine are on (Archer C5400X) | [UsbSharing](#usb_sharing) |
| print_server_status |   | Is the USB print server on (Archer C5400X; read format taken from the web page, not yet checked) | bool, None |
| get_vpn_server_settings |   | OpenVPN and PPTP server settings without certificates or accounts (Archer C5400X) | [VpnServerSettings](#vpn_server_settings) |
| get_wifi_networks |   | Every WiFi network by form name (`wireless_2g`, `wireless_5g`, `wireless_5g_2`, `guest_2g`, `guest_5g`, `guest_5g_2`), without passwords; networks the router does not have are left out (Archer C5400X) | dict[str, [WifiNetwork](#wifi_network)] |
| wifi_schedule_status |   | Wireless Off Time Schedule: on or off, number of off periods and which bands it has off right now (Archer C5400X) | [WifiSchedule](#wifi_schedule) |
| set_wifi_schedule | enable: bool | Turn the Wireless Off Time Schedule on or off, keeping its off periods (Archer C5400X) |   |
| set_wifi_off_periods | periods: list[[WifiOffPeriod](#wifi_off_period)] | Replace the Wireless Off Time Schedule's off periods (whole hours; does not turn the schedule on or off) (Archer C5400X) |   |
| set_wifi_off_period | start: int, end: int, days: list[str] | Change the first off period, keeping the others; arguments left out keep their value; with no period yet, one starts at 23 -> 7 every day (Archer C5400X) |   |
| remove_wifi_off_period |   | Remove the first off period, keeping the others (Archer C5400X) |   |
| wps_status |   | Is WPS on (Archer C5400X) | bool, None |
| guest_network_access |   | Whether guests may access each other and the local network (Archer C5400X) | [GuestNetworkAccess](#guest_network_access) |
| get_security_settings |   | Remote management, local HTTPS, DMZ, UPnP and its port mappings, port forwards, SPI firewall, ping from WAN/LAN and access control (C6U / SG / AX72 / V1_11 / C5400X / C1200). Read only; counts, no client names or MACs. Fields of a page the firmware lacks are None. Port-forward counts accept a bare list and `data` / `list` envelopes; an unreadable table stays None. `SessionExpired` if the session ran out; other read failures besides a missing form are raised. Verified on Archer AX23 v2.0; C6U / AX72 / V1_11 were not confirmed on hardware. C5400X / C1200 keep their own implementation | [SecuritySettings](#security_settings) |
| get_homecare_status |   | HomeCare antivirus: its three protections, days protected and its database (Archer C5400X) | [HomeCareStatus](#homecare_status) |
| get_blocked_threats |   | How many threats HomeCare blocked, by kind, and the newest one's time, kind and category; never the client, owner, site or attacker (Archer C5400X) | [BlockedThreats](#blocked_threats) |
| get_ip_mac_binding |   | Whether IP & MAC Binding is on and how many ARP entries and bindings there are (Archer C5400X) | [IpMacBinding](#ip_mac_binding) |
| reboot |   | reboot router |
| reboot_mesh_node | mac: str | Reboots one EasyMesh satellite through the main router (C6U/SG/AX72/V1_11), same form as the web mesh page. Callers may gate on `MeshNode.support_reboot` when the firmware sends it; use `reboot()` for the main router. Absent on other clients (`AttributeError`); C5400X/C1200 raise `NotImplementedError` |   |
| pppoe_connect |   | Connect PPPoE WAN (XDR/R series only; WAN must be configured for PPPoE) |   |
| pppoe_disconnect |   | Disconnect PPPoE WAN (XDR/R series only; WAN must be configured for PPPoE) |   |
| set_ewan_connect | enable: bool | Ethernet WAN up/renew (`True`) or down/release (`False`): MR/VR and C6U/LuCI (DHCP WAN only) use DHCP RENEW/RELEASE; C80 uses `wan -linkUp` / `wan -linkDown` |   |
| authorize |   | authorize for actions |
| logout |   | logout after all is done |
| get_vpn_status |   | Gets VPN info for OpenVPN and PPTPVPN and connected clients amount. On C6U / SG family, server `enabled` uses the shared status-flag parser; missing/unknown flags raise `ClientError`. Client lists accept bare arrays and `{"list": [...]}` | [VPNStatus](#vpn_status) |
| set_vpn | vpn: [VPN](#vpn), enable: bool | Turn on/off VPN |   |
| get_vpn_client_status |   | Gets VPN client status including enabled state, configured servers, and whitelisted devices. Accepts bare lists and `{"list": [...]}`; incomplete required fields or row shape raise `ClientError`. On `TplinkRouterV1_11`, a JSON failure on the VPN client forms is retried as a form-urlencoded body; Archer AX73 V2.0 firmware 1.3.1 needs that form body. `SessionExpired` is raised | [VpnClientStatus](#vpn_client_status) |
| set_vpn_client | enable: bool | Turn VPN client on or off. `TplinkRouterV1_11` uses the same JSON-then-form VPN transport as `get_vpn_client_status()` |   |
| set_vpn_client_server | server_id: str, enable: bool | Toggle a VPN server on or off; the router handles deactivating all others when one is enabled. `TplinkRouterV1_11` uses the same JSON-then-form VPN transport as `get_vpn_client_status()` |   |
| set_vpn_client_device | mac: str, enable: bool | Enable or disable VPN client access for a device by MAC address. The write first uses the web UI flat `vpn_user_list` fields; Archer BE550 v1.0 rejected the previous `old`/`new` envelope. If that flat write fails, the client retries the `old`/`new` envelope used by Archer AX73 V2.0. `TplinkRouterV1_11` uses the same JSON-then-form VPN transport as `get_vpn_client_status()` |   |
| send_sms | phone_number: str, message: str | Send sms for LTE routers |   |
| send_ussd | command: str | Send USSD command for LTE routers | str |
| get_sms | | Get SMS messages for LTE routers. EX reads every inbox page after selecting page 1; MR returns the first page | [[SMS]](#sms) |
| set_sms_read | sms: [SMS](#sms) | Mark an SMS as read. EX looks the message up across inbox pages; MR sets the message by index |   |
| delete_sms | sms: [SMS](#sms) | Delete an SMS. EX looks the message up across inbox pages; MR deletes by index |   |
| get_lte_status | | Get LTE info for LTE routers. On `TplinkC80Router` this reads Archer MR515 data blocks; C80 / C24 / TL-WR844N raise `NotImplementedError` | [LTEStatus](#lte_status)  |
| get_lte_serving_cells | | Get serving cells info for EX series routers (PCI and cell ID when the firmware returns `PCI` / `cid`); for MR series routers the serving LTE cell (band, EARFCN, RSRP, RSRQ, RSSI; PCI and cell ID on firmwares with a cell lock, while it is off) | [[ServingCell]](#serving_cell) |
| get_dsl_status | | Get DSL line status: sync rates, SNR margin and attenuation. MR/VR and `TplinkVR1200vRouter` use `WAN_DSL_INTF_CFG`; other EX clients use `DEV2_DSL_LINE` and `DEV2_DSL_CHANNEL`, selecting PTM by `linkEncapsulationSupported == 'G.993.2_Annex_K_PTM'`. An empty DEV2 object, a Disabled slot, or a record without DSL fields is not a usable line: the inherited `WAN_DSL_INTF_CFG` reader is tried until a DEV2 line has been seen. After that, a later empty DEV2 answer stays on the DEV2 reader. A valid line status such as `Down` is not treated as unavailable. If no PTM channel is present, current rates come from another channel or the line record when those fields exist. A failed channel read keeps the line metrics; timeout and connection errors are raised. CRC, FEC, errored seconds and DSL uptime are not exposed by the current EX DEV2 mapping; the WAN fallback still fills `uptime` from `X_TP_UpTime` | [DSLStatus](#dsl_status) |
| get_repeater_status | | Get the wireless backhaul of a range extender in repeater mode: upstream RSSI, PHY rates, BSSID/SSID, internet and mesh state (RE813XE family; upstream RSSI per band, mesh state, backhaul medium and uplink identity on RE300 / RE315 via `TplinkRE330Router`; forms the firmware does not have are skipped) | [RepeaterStatus](#repeater_status) |
| get_wifi | wifi: Connection | Get wifi info | [WifiStatus](#WifiStatus) |
| backup_config | | Download router settings backup as bytes (VR1200v only; call `authorize()` first) | bytes |
| get_port_status | | Per-port link, speed, flow control, LAG and packet counters (TL-SG108E; call `authorize()` first) → [PortStatus](#port_status). Archer C5400X / C1200 and C6U / SG / V1_11 family (e.g. Archer BE230): link, speed and duplex of the Internet port (port 0) and LAN ports → [RouterPortStatus](#router_port_status). ER605: the same fields, with the port numbers printed on the case and no port 0 | [PortStatus](#port_status) / [RouterPortStatus](#router_port_status) |

## Dataclass
### <a id="firmware">Firmware</a>
| Field | Description | Type |
| --- |----|----|
| hardware_version | Returns like - Archer C6U | str |
| model | Returns like - Archer C6U v1.0 | str |
| firmware_version | Returns like - 1.1.3 Build 3425243 | str |

### <a id="status">Status</a>
| Field | Description | Type |
|---|---|---|
| wan_macaddr | router wan mac address | str, None |
| wan_macaddress | router wan mac address | macaddress.EUI48, None |
| lan_macaddr | router lan mac address | str, None |
| lan_macaddress | router lan mac address | macaddress.EUI48, None |
| wan_ipv4_addr | router wan ipv4 address | str, None |
| wan_ipv4_address | router wan ipv4 address | ipaddress.IPv4Address, None |
| lan_ipv4_addr | router lan ipv4 address | str, None |
| lan_ipv4_address | router lan ipv4 address | ipaddress.IPv4Address, None |
| wan_ipv4_gateway | router wan ipv4 gateway | str, None |
| wan_ipv4_gateway_address | router wan ipv4 gateway address | ipaddress.IPv4Address, None |
| wan_ipv6_enabled | Is WAN IPv6 enabled | bool, None |
| wan_ipv6_addr | router wan ipv6 address | str, None |
| ewan_connected | Is Ethernet WAN connected (`None` if no eth WAN / not reported; MR/VR/C80; C6U/LuCI when WAN is DHCP) | bool, None |
| lan_ipv4_dhcp_enable | Is LAN IPv4 DHCP server enabled | bool, None |
| wired_total | Total amount of wired clients | int |
| wifi_clients_total | Total amount of host wifi clients | int |
| guest_clients_total | Total amount of guest wifi clients | int |
| clients_total | Total amount of all connected clients | int |
| iot_clients_total | Total amount of all iot connected clients | int, None |
| guest_2g_enable | Is guest wifi 2.4G enabled | bool, None |
| guest_5g_enable | Is guest wifi 5G enabled | bool, None |
| guest_5g_2_enable | Is guest wifi on the second 5G band enabled (tri-band) | bool, None |
| guest_6g_enable | Is guest wifi 6G enabled | bool, None |
| iot_2g_enable | Is IoT wifi 2.4G enabled | bool, None |
| iot_5g_enable | Is IoT wifi 5G enabled | bool, None |
| iot_6g_enable | Is IoT wifi 6G enabled | bool, None |
| wifi_2g_enable | Is host wifi 2.4G enabled | bool, None |
| wifi_5g_enable | Is host wifi 5G enabled | bool, None |
| wifi_5g_2_enable | Is host wifi on the second 5G band enabled (tri-band) | bool, None |
| wifi_6g_enable | Is host wifi 6G enabled | bool, None |
| wifi_mlo_2g_enable | Is MLO enabled on 2.4G (EX / C6U-SG when `mlo_host_2g_enable` is present) | bool, None |
| wifi_mlo_5g_enable | Is MLO enabled on 5G (EX / C6U-SG when `mlo_host_5g_enable` is present) | bool, None |
| wifi_mlo_6g_enable | Is MLO enabled on 6G (EX / C6U-SG when `mlo_host_6g_enable` is present) | bool, None |
| wan_ipv4_uptime | Internet Uptime | int, None |
| mem_usage | Memory usage in percentage between 0 and 1 | float, None |
| cpu_usage | CPU usage in percentage between 0 and 1 | float, None |
| conn_type | Connection type | str, None |
| internet_status | Internet / WAN link state (`connected`, `poor_connected`, `disconnected`, `connecting`, …); C6U/LuCI from Network Map `admin/status?form=internet`; C80-style (`TplinkC80Router`, including Archer MR515) from WAN `internetDnsDetect` (`connected`/`disconnected`); MR/VR from enabled `WAN_IP_CONN.connectionStatus` (lowercased); EX from `DEV2_ADT_WAN.connStatusV4` (lowercased) | str, None |
| clients_down_speed | What current `devices` receive, bytes/s (Archer C5400X, Traffic Monitor list; orphan/stale MAC rows are ignored). Includes traffic between local clients, so it is not exactly the internet speed | int, None |
| clients_up_speed | What current `devices` send, bytes/s, counted the same way as clients_down_speed | int, None |
| devices | List of all connected devices | list[[Device](#device)] |

### <a id="device">Device</a>
| Field | Description | Type |
| --- |---|---|
| type | client connection type (2.4G or 5G, guest wifi or host wifi, wired) | [Connection](#connection) |
| macaddr | client mac address | str |
| macaddress | client mac address | macaddress |
| ipaddr | client ip address | str |
| ipaddress | client ip address | ipaddress |
| hostname | client hostname | str |
| packets_sent | total packets sent. EX: Wi-Fi clients only, from `DEV2_ADT_WIFI_CLIENT.packetsSent`. Some HX510 firmware returns that object only after `main/wirelessStat.htm`. Wired counters on HX510 are shared across clients and stay unset | int, None |
| packets_received | total packets received. EX: Wi-Fi clients only, from `DEV2_ADT_WIFI_CLIENT.packetsReceived`. Some HX510 firmware returns that object only after `main/wirelessStat.htm`. Wired counters stay unset | int, None |
| down_speed | download / receive speed (Archer C5400X: bytes/s from Traffic Monitor; RE813XE family: currently the same PHY Mbps as `rx_rate`, for compatibility) | int, None |
| up_speed | upload / transmit speed (Archer C5400X: bytes/s from Traffic Monitor; RE813XE family: currently the same PHY Mbps as `tx_rate`, for compatibility) | int, None |
| tx_rate | transmit rate in Mbps, except EX (`TPLinkEXClient`): kbit/s from `DEV2_WIFI_APDEV_ASSOCDEV.lastDataDownlinkRate` (router transmit toward the client). Wi-Fi clients only. Several active rows for one MAC keep the higher rate | int, None |
| rx_rate | receive rate in Mbps, except EX: kbit/s from `lastDataUplinkRate` (client toward the router). Wi-Fi clients only. Several active rows keep the higher rate | int, None |
| online_time | client online time (seconds). EX: wired clients only, seconds since `DEV2_WIFI_APDEV_ETHASSOCDEV.associationTime`. Wi-Fi association time is not used | float, None |
| traffic_usage | total traffic usage (bytes) | int, None |
| signal | Signal strength. EX: dBm from `DEV2_ADT_WIFI_CLIENT.signalStrength` (same number as Wireless > Statistics). Some HX510 firmware returns that object only after `main/wirelessStat.htm`. Wi-Fi clients only | int, None |
| active | Is active device | bool |
| ap_name | Access-point / mesh node name. On C6U/SG/AX72/V1_11 EasyMesh and on Deco / Halo this is **not** set by `get_status()` — merge from `get_mesh_clients()` by MAC. Some other families (e.g. R series) fill it from their own status API | str, None |
| ssid | ssid | str |
| frequency | frequency | str |

### <a id="MeshNode">MeshNode</a>
One node of a mesh network as reported by the main router. Families populate different subsets of
fields; values absent from the router's answer stay `None`.

**EasyMesh (C6U / SG).** The node whose `role` is `main_router` is the router itself; every other
node is a satellite whose `parent_macaddr` points at the node it uplinks through - that parent may
be another satellite in a multi-hop mesh. The main router reports no uplink; the bar level /
`support_reboot` are only sent by newer firmware (seen on BE series, absent on AX series).
`signal_level` is a firmware-dependent bar level (not dBm): observed as 1–3 on BE and up to 5 on AX.
On C6U / SG / AX72 / V1_11 / C5400X / C1200 the first failed EasyMesh or OneMesh probe returns `[]`
and latches that form off until a new client. After a successful probe, later scan errors propagate.
`request()` raises `SessionExpired` on `errorcode=timeout`, including with `ignore_errors=True`; that error does not latch mesh support.
Some firmware, including Archer AXE75 v1.0 (firmware 1.5.6), has no `get_mesh_device_list_all`.
Those clients then read EasyMesh satellites from `admin/easymesh_network?form=mesh_sclient_list_all`.
That list omits the controller, `role` and `parent_mac`; the controller row is filled from
`admin/onemesh_network?form=mesh_topology`, and satellites use role `satellite_router`.
OneMesh is tried only when both EasyMesh forms are absent.

**EasyMesh (C80).** The firmware answers only its agent list, so the router itself is prepended as
the `main_router` entry (its LAN MAC / IP read from the usual data blocks). Agents use role
`satellite_router` and fill `connect_type` (`wired` / `wireless`), `signal_level` (bar level) and
`client_num`; names are percent-decoded like the web UI shows them. There is **no** `parent_macaddr`
in this payload (multi-hop uplink is not exposed on the controller list). `get_mesh_clients()`
prepends the same controller AP (clients for that entry stay empty — they are not in this payload)
and carries every agent's clients inline in one answer; `webAccess` lands in `MeshNode.web_access`
(whether the agent's own web UI is reachable; observed `False` on wired satellite routers). A bare
firmware error (no mesh) returns `[]` and latches off further probes; network errors propagate.

**Deco.** Roles are `master` / `slave` (`is_main_router` accepts both vocabularies). Backhaul quality
is per-band dBm in `signal_2g` / `signal_5g` (plus rx/tx rates); connection state is in
`group_status` and is also copied to shared `status` so callers that only read `status` work across
families. `internet_status`, hardware/firmware versions and `wired_ports` are Deco-only.
`get_mesh_clients()` asks `client_list` once per unit MAC. The default `get_status()` list has no
node identity. Client rows have no RSSI.

| Field | Description | Type |
|---|---|---|
| macaddr | node mac address | str, None |
| macaddress | node mac address | macaddress.EUI48, None |
| ipaddr | node ip address | str, None |
| ipaddress | node ip address | ipaddress.IPv4Address, None |
| parent_macaddr | mac address of the node this one uplinks through | str, None |
| parent_macaddress | mac address of the node this one uplinks through | macaddress.EUI48, None |
| is_main_router | True when role is `main_router` (EasyMesh) or `master` (Deco) | bool |
| name | node name | str, None |
| model | node model, like - Archer AX55 / X50 | str, None |
| role | EasyMesh / C6U+MR OneMesh: `main_router` (satellites may be `satellite_router` or `extender`); Deco: `master` / `slave` | str, None |
| status | node status, like - connected (on Deco, mirrors `group_status`) | str, None |
| device_type | node type, like - WirelessRouter, RangeExtender | str, None |
| vendor | node vendor | str, None |
| location | node location as set in the router UI | str, None |
| connect_type | uplink type - `wired` or `wireless` (EasyMesh maps firmware `wire` → `wired`) | str, None |
| mesh_type | mesh flavour, like - easymesh | str, None |
| client_num | amount of clients connected to this node | int, None |
| signal_level | EasyMesh uplink quality as a firmware-dependent bar level (not dBm) | int, None |
| support_reboot | EasyMesh: firmware flag the web UI uses for a per-node reboot button; gate `reboot_mesh_node` on this when present (absent/`None` on older AX firmware) | bool, None |
| web_access | is the agent's own web UI reachable (C80 EasyMesh `webAccess`) | bool, None |
| hardware_version | Deco hardware version | str, None |
| firmware_version | Deco firmware version string | str, None |
| internet_status | Deco internet reachability, like - online | str, None |
| group_status | Deco mesh group state; same value as `status` | str, None |
| signal_2g / signal_5g | Deco backhaul RSSI in dBm | int, None |
| rx_rate_2g / rx_rate_5g | Deco backhaul RX rate | int, None |
| tx_rate_2g / tx_rate_5g | Deco backhaul TX rate | int, None |
| wired_ports | Deco wired port count | int, None |

### <a id="MeshApClients">MeshApClients</a>
One mesh access point with the clients it reports (EasyMesh `mesh_sclient_detail`
or OneMesh `mesh_topology` on C6U / SG / AX72 / V1_11, MR/VR cgi `ONEMESH_TOPO`,
C80-style inline `mesh_nclient_list`, or Deco / Halo per-node `client_list` via
`get_mesh_clients()`).
Use this to attribute `get_status()` devices to an AP (`ap_name` / satellite signal)
by matching MAC. Deco / Halo client rows have no per-client RSSI.

| Field | Description | Type |
|---|---|---|
| name | AP name | str, None |
| macaddr | AP mac address | str, None |
| macaddress | AP mac address | macaddress.EUI48, None |
| macaddr_24g / macaddr_5g / macaddr_6g | AP radio mac addresses when the firmware reports them | str, None |
| macaddress_24g / macaddress_5g / macaddress_6g | AP radio mac addresses | macaddress.EUI48, None |
| link_speed_24g / link_speed_5g / link_speed_6g | Backhaul / radio link speed as the firmware integer (C6U / MR / C80); C80 also reports wired `link_speed_wire`, which is not mapped here | int, None |
| signal_level_24g / signal_level_5g / signal_level_6g | Per-band signal bar level when reported | int, None |
| signal_strength_24g / signal_strength_5g / signal_strength_6g | Per-band signal strength when reported | int, None |
| clients | clients associated with this AP | [[MeshClient]](#MeshClient) |

### <a id="MeshClient">MeshClient</a>
A client under one mesh AP (`mesh_nclient_list` or Deco / Halo `client_list` entry).

| Field | Description | Type |
|---|---|---|
| macaddr | client mac address | str, None |
| macaddress | client mac address | macaddress.EUI48, None |
| ipaddr | client ip address | str, None |
| ipaddress | client ip address | ipaddress.IPv4Address, None |
| hostname | client name | str, None |
| connection_type | connection type, like - `2.4G` (OneMesh main-node clients may use `wire_type`; Deco / Halo keep the firmware band, like `band5`) | str, None |
| guest | guest flag from the firmware, like - `NON_GUEST`. Deco / Halo use `interface` (`main` / `guest` / `iot`) | str, None |
| device_type | device type from the firmware when present. Deco / Halo map `client_type` | str, None |
| signal | signal strength. Deco / Halo client rows have no RSSI, so this stays `None` | int, None |
| rx_rate / tx_rate | PHY rates (Mbps) when present | int, None |
| is_wired | whether the client is wired. Deco / Halo map `wire_type` (`wired` / `wireless`); missing `wire_type` stays `None` | bool, None |

### <a id="IPv4Reservation">IPv4Reservation</a>
| Field | Description | Type |
| --- |---|---|
| macaddr | client mac address | str |
| macaddress| client mac address | macaddress |
| ipaddr | client ip address | str |
| ipaddress | client ip address | ipaddress |
| hostname | client hostname | str |
| enabled | enabled | bool |

### <a id="IPv4ReservationsInfo">IPv4ReservationsInfo</a>
| Field | Description | Type |
| --- |---|---|
| reservations | reservations in router order | [[IPv4Reservation]](#IPv4Reservation) |
| max_rules | table capacity reported by the router (`others.max_rules`), None if not reported | int, None |
| used | number of reservations | int |
| free | free slots, None if `max_rules` is unknown | int, None |
| is_full | whether the table is full (`False` when `max_rules` is unknown — not proof that slots remain) | bool |

### <a id="IPv4DHCPLease">IPv4DHCPLease</a>
| Field | Description | Type |
| --- |---|---|
| macaddr | client mac address | str |
| macaddress | client mac address | macaddress |
| ipaddr | client ip address | str |
| ipaddress | client ip address | ipaddress |
| hostname | client hostname | str |
| lease_time | ip address lease time | str |

### <a id="access_control_status">AccessControlStatus</a>
| Field | Description | Type |
| --- |---|---|
| enable | Access Control is on | bool |
| mode | `blacklist` or `whitelist` | str |

### <a id="blocked_device">BlockedDevice</a>
| Field | Description | Type |
| --- |---|---|
| macaddr | device mac address | str |
| macaddress | device mac address | macaddress |
| hostname | name stored with the blacklist entry | str |

### <a id="device_isolation_status">DeviceIsolationStatus</a>
| Field | Description | Type |
| --- |---|---|
| enable | Device Isolation is on | bool, None |
| devices | devices on the isolation list | [[IsolatedDevice]](#isolated_device) |

### <a id="isolated_device">IsolatedDevice</a>
| Field | Description | Type |
| --- |---|---|
| macaddr | device mac address | str |
| macaddress | device mac address | macaddress |
| hostname | name shown for the isolated device | str |
| online | whether the device is currently online | bool, None |
| device_type | firmware device type string (e.g. `camera`) | str, None |

### <a id="parental_control_profile">ParentalControlProfile</a>
| Field | Description | Type |
| --- |---|---|
| owner_id | profile id used by `set_parental_control_internet_blocked` | str |
| name | profile name | str |
| internet_blocked | Internet access of the profile is paused | bool, None |
| devices | devices assigned to the profile | [[ParentalControlDevice]](#parental_control_device) |
| workday_time_limit_enable | daily time limit on workdays is on | bool, None |
| workday_daily_time | workday daily time limit, minutes | int, None |
| weekend_time_limit_enable | daily time limit on weekends is on | bool, None |
| weekend_daily_time | weekend daily time limit, minutes | int, None |
| workday_bed_time_enable | C6-style workday bedtime is on; `None` when the firmware omits the field (Archer AX hour masks are not mapped) | bool, None |
| workday_bed_time_begin | C6-style workday bedtime start, minutes as stored by the firmware | int, None |
| workday_bed_time_end | C6-style workday bedtime end, minutes as stored by the firmware | int, None |
| weekend_bed_time_enable | C6-style weekend bedtime is on; `None` when the firmware omits the field | bool, None |
| weekend_bed_time_begin | C6-style weekend bedtime start, minutes as stored by the firmware | int, None |
| weekend_bed_time_end | C6-style weekend bedtime end, minutes as stored by the firmware | int, None |

### <a id="parental_control_device">ParentalControlDevice</a>
| Field | Description | Type |
| --- |---|---|
| macaddr | device mac address | str |
| macaddress | device mac address | macaddress |
| hostname | name stored with the profile | str |
| client_type | firmware client type (e.g. `phone`, `pc`, `other`) | str, None |

### <a id="IPv4PortForward">IPv4PortForward</a>
| Field | Description | Type |
| --- |---|---|
| name | rule name (unique per router, used as the rule identifier) | str |
| ipaddr | internal (LAN) ip address the ports forward to | str |
| ipaddress | internal ip address | ipaddress |
| external_port | WAN-side port, single (`443`) or range (`8000-9000`) | str |
| internal_port | LAN-side port | str |
| protocol | `TCP`, `UDP` or `ALL` | str |
| enabled | rule enabled | bool |

### <a id="IPv4Status">IPv4Status</a>
| Field | Description | Type |
| --- |---|---|
| wan_macaddr | router WAN mac address | str, None |
| wan_macaddress | router WAN mac address | macaddress.EUI48, None |
| wan_ipv4_ipaddr | router WAN IPv4 address | str, None |
| wan_ipv4_ipaddress | router WAN IPv4 address | ipaddress.IPv4Address, None |
| wan_ipv4_gateway | router WAN gateway IP address | str, None |
| wan_ipv4_gateway_address | router WAN gateway IP address | ipaddress.IPv4Address, None |
| wan_ipv4_conntype | router connection type | str |
| wan_ipv4_netmask | router WAN IP netmask | str, None |
| wan_ipv4_netmask_address | router WAN IP netmask | ipaddress.IPv4Address, None |
| wan_ipv4_pridns | router primary dns server | str, None |
| wan_ipv4_pridns_address | router primary dns server | ipaddress.IPv4Address, None |
| wan_ipv4_snddns | router secondary dns server | str, None |
| wan_ipv4_snddns_address | router secondary dns server | ipaddress.IPv4Address, None |
| lan_macaddr | router LAN mac address | str, None |
| lan_macaddress | router LAN mac address | macaddress.EUI48, None |
| lan_ipv4_ipaddr | router LAN IP address | str, None |
| lan_ipv4_ipaddress | router LAN IP address | ipaddress.IPv4Address, None |
| lan_ipv4_dhcp_enable | router LAN DHCP enabled | bool, None |
| lan_ipv4_netmask | router LAN IP netmask | str, None |
| lan_ipv4_netmask_address | router LAN IP netmask | ipaddress.IPv4Address, None |
| remote | router remote | bool, None |

### <a id="IPv6Status">IPv6Status</a>
| Field | Description | Type |
| --- |---|---|
| wan_ipv6_enabled | Is WAN IPv6 enabled | bool, None |
| wan_ipv6_conn_status | WAN IPv6 connection status (e.g. Connected, Disabled). On C6U-family clients this is `None` when the `pppoev6` status read fails with `ClientError` | str, None |
| wan_ipv6_conntype | WAN IPv6 connection type | str, None |
| wan_ipv6_addr_type | WAN IPv6 address acquisition type (e.g. DHCPv6) | str, None |
| wan_ipv6_addr | router WAN IPv6 address | str, None |
| wan_ipv6_gateway | router WAN IPv6 gateway | str, None |
| wan_ipv6_pridns | router primary IPv6 DNS server (unlike IPv4, returns address object, not str) | ipaddress.IPv6Address, None |
| wan_ipv6_snddns | router secondary IPv6 DNS server (unlike IPv4, returns address object, not str) | ipaddress.IPv6Address, None |
| ipv6_site_prefix | IPv6 site prefix | str, None |
| ipv6_site_prefix_length | IPv6 site prefix length | str, None |

Not all fields are filled by every client:
- **c6u / SG / C5400X / C1200**: `wan_ipv6_enabled`, `wan_ipv6_conntype`, `wan_ipv6_addr`, `wan_ipv6_gateway`, `wan_ipv6_pridns`, `wan_ipv6_snddns`, `wan_ipv6_conn_status`, `ipv6_site_prefix`. For `pppoev6`, `wan_ipv6_conn_status` is taken from the PPPoE form and is `None` if that read fails with `ClientError`. `ipv6_site_prefix` still comes from the dynamic form. The PPPoEv6 status read was verified on Archer AX23 v2.0.
- **MR / EX / VR / MR200 / C50 / WR841 / C3200**: `wan_ipv6_enabled`, `wan_ipv6_conn_status`, `wan_ipv6_addr_type`, `wan_ipv6_conntype`, `wan_ipv6_addr`, `wan_ipv6_gateway`, `wan_ipv6_pridns`, `wan_ipv6_snddns`, `ipv6_site_prefix`, `ipv6_site_prefix_length` (EX `DEV2_ADT_WAN` exposes prefix length only; `ipv6_site_prefix` stays `None` on observed EX520v firmware)
- **C80**: `wan_ipv6_enabled`, `wan_ipv6_conn_status`, `wan_ipv6_addr_type`, `wan_ipv6_addr`, `wan_ipv6_gateway`, `wan_ipv6_pridns`, `wan_ipv6_snddns`, `ipv6_site_prefix`, `ipv6_site_prefix_length`

### <a id="vpn_status">VPNStatus</a>
| Field | Description | Type |
| --- |---|---|
| openvpn_enable | OpenVPN is enabled | bool |
| pptpvpn_enable | PPTPVPN is enabled | bool |
| ipsecvpn_enable | IPSEC is enabled | bool |
| openvpn_clients_total | OpenVPN clients connected | int |
| pptpvpn_clients_total | PPTPVPN clients connected | int |

### <a id="vpn_client_status">VpnClientStatus</a>
| Field | Description | Type |
| --- |---|---|
| enabled | VPN client is enabled | bool |
| servers | Configured VPN client servers | [[VpnClientServer]](#vpn_client_server) |
| devices | Devices in the VPN client whitelist | [[VpnClientDevice]](#vpn_client_device) |

### <a id="vpn_client_server">VpnClientServer</a>
| Field | Description | Type |
| --- |---|---|
| id | Server identifier | str |
| name | Server display name | str |
| protocol | VPN protocol | [VpnClientServerProtocol](#vpn_client_server_protocol) |
| active | Is this server currently active | bool |
| status | Connection status string from router (e.g. "connected") | str, None |

### <a id="vpn_client_device">VpnClientDevice</a>
| Field | Description | Type |
| --- |---|---|
| macaddr | device mac address | str |
| macaddress | device mac address | EUI48 |
| name | device hostname | str |
| enabled | Is device routed through VPN client | bool |

### <a id="sms">SMS</a>
| Field | Description | Type |
| --- |---|---|
| id | message index | int |
| sender| sender | str |
| content| sms text | str |
| received_at| received datetime | datetime |
| unread| is message unread | bool |

### <a id="lte_status">LTEStatus</a>
| Field | Description | Type |
| --- |---|---|
| enable | is enabled | int |
| connect_status | connect status (`1` = connected on Deco and Archer MR515 via `TplinkC80Router`; MR/EX pass the firmware value) | int |
| network_type | network type | int |
| network_type_info | Example: 4G LTE  | str |
| sim_status | sim status | int |
| sim_status_info | Example: SIM locked. | str |
| total_statistics | total statistics in bytes | int |
| cur_rx_speed | current download speed in bytes per second  | int |
| cur_tx_speed | current upload speed in bytes per second  | int |
| data_limit | data limit in bytes (Archer MR515 via `TplinkC80Router`; `None` on other clients) | int, None |
| enable_data_limit | whether the data limit is enabled (Archer MR515 via `TplinkC80Router`) | bool, None |
| warning_percent | warning threshold percent for the data limit (Archer MR515 via `TplinkC80Router`) | int, None |
| enable_payment_day | whether billing-day reset is enabled (Archer MR515 via `TplinkC80Router`) | bool, None |
| payment_day | day of month for traffic reset, 1–31 (Archer MR515 via `TplinkC80Router`) | int, None |
| adjust_statistics | manual traffic adjustment in bytes (Archer MR515 via `TplinkC80Router`) | int, None |
| sms_unread_count | sms unread amount  | int |
| sig_level | signal level  | int |
| rsrp | RSRP  | int |
| rsrq | RSRQ  | int |
| snr | SNR  | int |
| isp_name | ISP name  | str |
| network_types | All possible network types - {0: "No Service", 1: "GSM", 2: "WCDMA", 3: "4G LTE", 4: "TD-SCDMA", 5: "CDMA 1x", 6: "CDMA 1x Ev-Do", 7: "4G+ LTE", 8: "5G NR"} | dict |
| sim_statuses | All possible sim statuses - {0: "No SIM card detected or SIM card error.", 1: "No SIM card detected.", 2: "SIM card error.", 3: "SIM card prepared.", 4: "SIM locked.", 5: "SIM unlocked. Authentication succeeded.", 6: "PIN locked.", 7: "SIM card is locked permanently.", 8: "suspension of transmission", 9: "Unopened"} | dict |

### <a id="dsl_status">DSLStatus</a>
| Field | Description | Type |
| --- |---|---|
| status | DSL line status as reported by the device. Example: Up | str, None |
| is_up | is the line up | bool |
| modulation | Example: VDSL2 | str, None |
| annex | Example: Annex auto | str, None |
| upstream_curr_rate | current upstream sync rate in kbps. EX DEV2 mapping prefers the PTM channel, then another channel or the line record | int, None |
| downstream_curr_rate | current downstream sync rate in kbps. EX DEV2 mapping prefers the PTM channel, then another channel or the line record | int, None |
| upstream_max_rate | maximum attainable upstream rate in kbps | int, None |
| downstream_max_rate | maximum attainable downstream rate in kbps | int, None |
| upstream_noise_margin | upstream SNR margin in dB | float, None |
| downstream_noise_margin | downstream SNR margin in dB | float, None |
| upstream_attenuation | upstream line attenuation in dB | float, None |
| downstream_attenuation | downstream line attenuation in dB | float, None |
| uptime | line uptime as reported by the device (`X_TP_UpTime`). EX DEV2 mapping leaves this `None`; MR/VR, `TplinkVR1200vRouter`, and the EX WAN fallback fill it | int, None |

### <a id="serving_cell">ServingCell</a>
| Field | Description | Type |
| --- |---|---|
| network_type | network type  | int |
| band| band number | int |
| arfcn | absolute radio frequency channel number | int |
| downlink_bandwidth | MHz | int |
| downlink_frequency | MHz | int |
| downlink_modulation | Downlink modulation scheme | str |
| uplink_modulation | Uplink modulation scheme | str |
| cqi | Channel quality indicator | int |
| ri | Rank indicator | int |
| resource_blocks | Number of resource blocks allocated in the NR cell | int |
| rsrp | dBm | int |
| rsrq | dB | int |
| rssi | dBm (None when the router does not report it) | int, None |
| pci | physical cell ID | int, None |
| cell_id | LTE: ECI (eNodeB ID * 256 + cell number); NR: NCI | int, None |

### <a id="repeater_status">RepeaterStatus</a>
| Field | Description | Type |
| --- |---|---|
| connection_2g / connection_5g | backhaul connection state per band as reported by the extender. Example: connected | str, None |
| connected_2g / connected_5g | is the backhaul on this band connected; `False` also when the state is unknown (`connection_*` is `None`) | bool |
| internet_status | internet state as reported by the extender. Example: connected | str, None |
| ipconn_status | IP connection state as reported by the extender. Example: connected | str, None |
| ssid_2g / ssid_5g | SSID of the upstream access point | str, None |
| bssid_2g / bssid_5g | MAC address of the upstream access point radio | str, None |
| bssid_2g_macaddress / bssid_5g_macaddress | MAC address of the upstream access point radio | macaddress.EUI48, None |
| rssi_2g / rssi_5g | signal of the upstream access point in dBm; on RE813XE `None` unless `connected_*` is `True`; on RE300 / RE315 reported whenever the firmware answers a non-zero reading (`connection_*` stays `None` on that family) | int, None |
| rx_rate_2g / rx_rate_5g | backhaul receive PHY rate in Mbps (not throughput); `None` unless `connected_*` is `True` | int, None |
| tx_rate_2g / tx_rate_5g | backhaul transmit PHY rate in Mbps (not throughput); `None` unless `connected_*` is `True` | int, None |
| mesh_enable | is mesh enabled on the extender | bool, None |
| mesh_sync_status | mesh sync state, raw firmware value. Kept separate from `mesh_enable`: mesh can be enabled but not synced | str, None |
| backhaul_type | mesh backhaul medium, `wireless` / `wired` (RE300 / RE315 via `TplinkRE330Router`); `None` when unknown | str, None |
| upstream_node_id | mesh node id of the uplink target as the extender reports it (RE300 / RE315); not a field on controller `MeshNode` — for wired backhaul join on `front_node_mac`; wireless `bssid_*` may differ from the parent's LAN MAC | int, None |
| radio_mac_2g / radio_mac_5g | the extender's own radio MAC per band (RE300 / RE315) - for matching on-wire fingerprints (1905 AL MACs, scan BSSIDs) against the unit | str, None |
| radio_mac_2g_macaddress / radio_mac_5g_macaddress | same as `radio_mac_*` as `macaddress.EUI48` | macaddress.EUI48, None |
| channel_2g / channel_5g | current channel of the extender's own radio per band (RE300 / RE315) | int, None |
| front_node_ip / front_node_mac | upstream node IP / MAC when the mesh backhaul is wired (EasyMesh `frontNodeInfo`); `None` on wireless backhaul or when unreported | str, None |
| front_node_ipaddress / front_node_macaddress | same as `front_node_*` as `IPv4Address` / `macaddress.EUI48` | IPv4Address, EUI48, None |

### <a id="WifiStatus">WifiStatus</a>
| Field | Description | Type |
| --- |---|---|
| enable | enable | bool |
| ssid | ssid | str |
| hidden | hidden | bool |
| encryption | encryption | str |
| psk_key | psk_key | str |
| portal_enable | portal_enable | bool |
| portal_password | portal_password | str |
| channel | channel | int |

### <a id="port_status">PortStatus</a>
| Field | Description | Type |
| --- |---|---|
| port | Physical port number (1-based) | int |
| enabled | Port administratively enabled | bool, None |
| link_up | Link is up | bool, None |
| auto_negotiation | Auto-negotiation configured | bool, None |
| configured_speed | Configured speed in Mbps (fixed mode) | int, None |
| configured_duplex | Configured duplex (`half` / `full`) | str, None |
| negotiated_speed | Negotiated speed in Mbps | int, None |
| negotiated_duplex | Negotiated duplex (`half` / `full`) | str, None |
| flow_control_enabled | Flow control configured | bool, None |
| flow_control_active | Flow control active | bool, None |
| lag | LAG group number, if any | int, None |
| tx_good_packets | Transmitted good packets (not bytes; may reset) | int, None |
| tx_bad_packets | Transmitted bad packets | int, None |
| rx_good_packets | Received good packets | int, None |
| rx_bad_packets | Received bad packets | int, None |

### <a id="router_port_status">RouterPortStatus</a>
Link state of a router Internet/LAN port (Archer C5400X / C1200 Network Map; C6U / SG / V1_11 family such as Archer BE230). Separate from switch [PortStatus](#port_status) (no admin enable, flow control, LAG or counters).
| Field | Description | Type |
| --- |---|---|
| port | Port number (0 = Internet, then LAN 1–N) | int |
| link_up | Link is up | bool, None |
| negotiated_speed | Negotiated speed in Mbps | int, None |
| negotiated_duplex | Negotiated duplex (`half` / `full`) | str, None |

### <a id="port_modes">PortModes</a>
| Field | Description | Type |
| --- |---|---|
| wan_aggregation | A LAN port works as a second WAN port | bool, None |
| link_aggregation | Two LAN ports are aggregated | bool, None |
| iptv | IPTV/VLAN port setup is on | bool, None |

### <a id="usb_storage">UsbStorage</a>
| Field | Description | Type |
| --- |---|---|
| disks | USB disks connected | int, None |
| capacity | Total size of every volume, in bytes (K/M/G/T read as powers of 1000, like the web page) | int, None |
| used | Used space, in bytes | int, None |
| free | Free space, in bytes | int, None |

### <a id="usb_sharing">UsbSharing</a>
| Field | Description | Type |
| --- |---|---|
| samba | Samba (Network Neighborhood) sharing is on | bool, None |
| ftp | FTP server is on | bool, None |
| ftp_internet | FTP via internet is on | bool, None |
| media_sharing | Media Sharing (DLNA) is on | bool, None |
| time_machine | Time Machine backups are on | bool, None |

### <a id="vpn_server_settings">VpnServerSettings</a>
| Field | Description | Type |
| --- |---|---|
| openvpn_enabled | OpenVPN server is on | bool, None |
| openvpn_protocol | OpenVPN service type (`udp` / `tcp`) | str, None |
| openvpn_port | OpenVPN service port | int, None |
| openvpn_access | What OpenVPN clients reach (`home` = home network only, `internet` = internet and home network) | str, None |
| pptp_enabled | PPTP server is on | bool, None |
| pptp_unencrypted_access | PPTP allows unencrypted connections | bool, None |
| pptp_samba_access | PPTP clients may reach Samba (Network Place) | bool, None |

### <a id="clients_per_band">ClientsPerBand</a>
| Field | Description | Type |
| --- |---|---|
| wired | Wired clients | int, None |
| wifi_2g | Clients on 2.4 GHz (main and guest networks) | int, None |
| wifi_5g | Clients on 5 GHz (the first 5 GHz band on tri-band routers) | int, None |
| wifi_5g_2 | Clients on the second 5 GHz band; None on routers without it | int, None |

### <a id="daily_traffic">DailyTraffic</a>
| Field | Description | Type |
| --- |---|---|
| downloads | Bytes downloaded per day, newest first (index 0 = today); up to 7 days | list[int, None] |
| uploads | Bytes uploaded per day, same order | list[int, None] |
| download_today | downloads[0] | int, None |
| upload_today | uploads[0] | int, None |

### <a id="wifi_network">WifiNetwork</a>
Guest networks only fill `enable`, `ssid`, `hidden` and `encryption`. There is no password field.

| Field | Description | Type |
| --- |---|---|
| enable | The network is on | bool, None |
| ssid | Network name | str, None |
| hidden | The name is hidden | bool, None |
| encryption | Security: `psk`, `none`… | str, None |
| channel | Configured channel: `auto` or a number | str, None |
| current_channel | Channel in use | int, None |
| hwmode | Wireless mode, e.g. `bgn`, `anac_5` | str, None |
| htmode | Channel width, e.g. `auto`, `20`, `40`, `80` | str, None |
| txpower | Transmit power: `low`, `middle`, `high` | str, None |
| airtime_fairness | Airtime Fairness is on | bool, None |
| mu_mimo | MU-MIMO is on | bool, None |

### <a id="wifi_schedule">WifiSchedule</a>
| Field | Description | Type |
| --- |---|---|
| enable | The Wireless Off Time Schedule is on | bool, None |
| off_periods | Number of off periods in the schedule | int, None |
| off_now_2g | The schedule has the 2.4 GHz band off right now | bool, None |
| off_now_5g | The schedule has the 5 GHz band off right now | bool, None |
| off_now_5g_2 | The schedule has the second 5 GHz band off right now | bool, None |
| periods | The off periods, in the router's order | list[[WifiOffPeriod](#wifi_off_period)], None |

### <a id="wifi_off_period">WifiOffPeriod</a>
| Field | Description | Type |
| --- |---|---|
| start | Hour the WiFi goes off, 0-24 | int |
| end | Hour it comes back, 0-24; before start means overnight | int |
| days | Router day names (`sun` .. `sat`); empty = every day | list[str] |

### <a id="guest_network_access">GuestNetworkAccess</a>
| Field | Description | Type |
| --- |---|---|
| each_other | Guests may access each other | bool, None |
| local_network | Guests may access the local network | bool, None |

### <a id="wan_speed">WanSpeed</a>
| Field | Description | Type |
| --- |---|---|
| download | Internet download rate, bytes/s | int, None |
| upload | Internet upload rate, bytes/s | int, None |
| time | When the router took the sample | datetime, None |

### <a id="speed_test">SpeedTest</a>
| Field | Description | Type |
| --- |---|---|
| status | `idle`, `down_test`, `up_test` or `fail` | str, None |
| download | Download speed, Mbit/s (None while measuring or if it never ran) | float, None |
| upload | Upload speed, Mbit/s | float, None |
| time | When the test ran (None if never) | datetime, None |

### <a id="wan_port_speed">WanPortSpeed</a>
| Field | Description | Type |
| --- |---|---|
| value | Value as the router gives it, e.g. `auto`, `1000F`, `100F` | str, None |
| speed | Speed in Mbps from the value (None for `auto`) | int, None |
| duplex | `full` / `half` from the value | str, None |
| auto_negotiation | The value is `auto` | bool, None |
| supported | Values the router offers | list[str] |

### <a id="qos_settings">QoSSettings</a>
| Field | Description | Type |
| --- |---|---|
| enabled | QoS is on. `None` if the flag is missing or unreadable | bool, None |
| mode | QoS mode, e.g. `custom` (C5400X / C1200). `None` on C6U / SG / AX72 / V1_11 | str, None |
| bandwidth_mode | `auto` (from the last speed test) or manual (C5400X / C1200). `None` on C6U / SG / AX72 / V1_11 | str, None |
| download_bandwidth | Total download bandwidth, Mbit/s. `None` if the value or unit is missing or unreadable | float, None |
| upload_bandwidth | Total upload bandwidth, Mbit/s. `None` if the value or unit is missing or unreadable | float, None |

### <a id="security_settings">SecuritySettings</a>
| Field | Description | Type |
| --- |---|---|
| remote_management | Remote management (web access from the internet) is on | bool, None |
| remote_management_any_address | Remote management is allowed from any address (not only a specified one) | bool, None |
| remote_management_http_port | Remote management HTTP port | int, None |
| remote_management_https_port | Remote management HTTPS port | int, None |
| local_https | Local management over HTTPS is on | bool, None |
| dmz | DMZ is on | bool, None |
| dmz_host | DMZ host IP address, only while the DMZ is on | str, None |
| upnp | UPnP is on | bool, None |
| upnp_mappings | Port mappings opened through UPnP | int, None |
| upnp_mappings_by_protocol | UPnP port mappings per protocol, e.g. `{'UDP': 3, 'TCP': 1}` | dict, None |
| port_forwards | Port forwarding (virtual server) rules | int, None |
| port_forwards_enabled | Port forwarding rules that are on | int, None |
| spi_firewall | SPI firewall is on | bool, None |
| ping_from_wan | The router answers pings from the internet | bool, None |
| ping_from_lan | The router answers pings from the LAN | bool, None |
| access_control | Access control is on | bool, None |
| access_control_mode | `blacklist` or `whitelist` | str, None |
| access_control_blocked | Devices in the access control block list (blacklist mode only) | int, None |

### <a id="homecare_status">HomeCareStatus</a>
| Field | Description | Type |
| --- |---|---|
| malicious_content_filter | Malicious content filter is on | bool, None |
| intrusion_prevention | Intrusion prevention system is on | bool, None |
| infected_device_quarantine | Infected device quarantine is on | bool, None |
| protected_days | Days the antivirus has been protecting the network | int, None |
| database_checked | When the antivirus database was last found up to date (UTC) | datetime, None |
| database_updating | The antivirus database is updating | bool, None |
| rules_version | Version of the antivirus rule list | int, None |

### <a id="blocked_threats">BlockedThreats</a>
| Field | Description | Type |
| --- |---|---|
| events | Entries in the blocked threats history | int |
| hits | Times those threats were blocked | int |
| by_type | Entries per kind: `block` (malicious site), `prevent` (intrusion), `infected_block` (infected device) | dict |
| last_time | Time of the newest entry (UTC) | datetime, None |
| last_type | Kind of the newest entry | str, None |
| last_category_id | Category id of the newest entry (see `admin/security?form=category`) | int, None |

### <a id="ip_mac_binding">IpMacBinding</a>
| Field | Description | Type |
| --- |---|---|
| enable | IP & MAC Binding is on | bool, None |
| arp_entries | Entries in the ARP list | int, None |
| bindings | IP & MAC bindings | int, None |

### <a id="firmware_update">FirmwareUpdate</a>
| Field | Description | Type |
| --- |---|---|
| installed_version | Returns like - 1.2.1 Build 20250928 rel.12879(5553) | str, None |
| latest_version | Newest version TP-Link's cloud has for the router; the installed one when it is up to date | str, None |
| update_available | The newest version is not the installed one | bool, None |
| release_notes | What the newest version changes | str, None |

### <a id="reboot_schedule">RebootSchedule</a>
| Field | Description | Type |
| --- |---|---|
| enable | The scheduled reboot is on | bool, None |
| time | Router time of the reboot, like 03:00 | str, None |
| cycle | day, week or month | str, None |
| day | Mon, Tues, Wed, Thur, Fri, Sat or Sun when weekly, 1 ... 28 when monthly | str, None |

### <a id="auto_upgrade">AutoUpgrade</a>
| Field | Description | Type |
| --- |---|---|
| enable | Firmware Auto Update is on | bool, None |
| time | Hour of the update, 0-23 router time. Booleans and fractions stay `None` | int, None |

### <a id="router_time">RouterTime</a>
| Field | Description | Type |
| --- |---|---|
| time | Router clock, in its own time zone (naive) | datetime, None |
| read_at | This computer's clock (UTC) when the router clock was read, to measure its offset | datetime, None |
| automatic | The time comes from the NTP servers (not set by hand or from a browser) | bool, None |
| timezone | Router time zone code, like 20 | str, None |
| ntp_servers | NTP servers | list[str] |
| dst_enable | Daylight saving time is on | bool, None |
| dst_active | Daylight saving time applies now | bool, None |
| dst_start | When it starts, like 2nd Sun Mar 2am | str, None |
| dst_end | When it ends, like 1st Sun Nov 2am | str, None |

### <a id="system_log">SystemLog</a>
| Field | Description | Type |
| --- |---|---|
| entries | Entries in the system log | int, None |
| levels | Entries per level (lower case), like {"info": 140, "warning": 3} | dict[str, int] |

## Enum
### <a id="connection">Connection</a>
- Connection.HOST_2G - host wifi 2.4G
- Connection.HOST_5G - host wifi 5G
- Connection.HOST_5G_2 - host wifi second 5G band (tri-band C5400X `set_wifi` and its clients)
- Connection.HOST_6G - host wifi 6G
- Connection.HOST_MLO - host MLO client connection (EX; multi-link)
- Connection.HOST_MLO_2G - MLO enable switch for 2.4G (EX `set_wifi` only)
- Connection.HOST_MLO_5G - MLO enable switch for 5G (EX `set_wifi` only)
- Connection.HOST_MLO_6G - MLO enable switch for 6G (EX `set_wifi` only)
- Connection.GUEST_2G - guest wifi 2.4G
- Connection.GUEST_5G - guest wifi 5G
- Connection.GUEST_5G_2 - guest wifi second 5G band (tri-band C5400X `set_wifi` and its clients)
- Connection.GUEST_6G - guest wifi 6G
- Connection.IOT_2G - IoT wifi 2.4G
- Connection.IOT_5G - IoT wifi 5G
- Connection.IOT_6G - IoT wifi 6G
- Connection.WIRED - Wired
- Connection.UNKNOWN - Unknown connection type

### <a id="vpn">VPN</a>
- VPN.OPEN_VPN
- VPN.PPTP_VPN
- VPN.IPSEC

### <a id="vpn_client_server_protocol">VpnClientServerProtocol</a>
- VpnClientServerProtocol.OPEN_VPN
- VpnClientServerProtocol.PPTP
- VpnClientServerProtocol.L2TP_IPSEC

## <a id="supports">Supported routers</a>
- [TP-LINK routers](#tplink)
- [MERCUSYS routers](#mercusys)
### <a id="tplink">TP-LINK routers</a>
- Archer A10 v1
- Archer A20 v1.0
- Archer A6 (2.0, 4.0)
- Archer A7 V5
- Archer A8 (1.0, 2.20)
- Archer A9 V6
- Archer AX10 v1.0
- Archer AX11000 V1
- Archer AX12 v1.0
- Archer AX17 v1.0
- Archer AX1800 v1.20
- Archer AX20 (v1.0, v3.0)
- Archer AX21 (v1.20, v3.0, v4.6)
- Archer AX23 (v1.0, v1.2, v2.0)
- Archer AX3000 V1
- Archer AX50 v1.0
- Archer AX53 (v1.0, v2)
- Archer AX55 (v1.0, V1.60, v4.0)
- Archer AX55 Pro v1.0
- Archer AX58 v1.0
- Archer AX6000 V1
- Archer AX72 V1
- Archer AX73 (V1, V2.0)
- Archer AX75 V1
- Archer AX90 V1.20
- Archer AX95 v1.0
- Archer AXE16000
- Archer AXE5400 v1.0
- Archer AXE75 V1
- Archer BE220 v1.0
- Archer BE230 (v1.0, v2.0)
- Archer BE3600 (v1.0, v1.2, v1.6, v2.0)
- Archer BE400 v1.0
- Archer BE450 v1.0
- Archer BE550 (v1.0, V2)
- Archer BE600 v1.0
- Archer BE800 v1.0
- Archer BE805 (v1.0, v1.20)
- Archer BE9300
- Archer C1200 (v1.0, v2.0)
- Archer C2300 (v1.0, v2.0)
- Archer C24 (1.0, 2.0)
- Archer C3200 v1
- Archer C5400X V1
- Archer C6 (v2.0, v3.0, v3.20, 4.0)
- Archer C50 v4
- Archer C60 v2.0
- Archer C64 1.0
- Archer C6U v1.0
- Archer C7 (v4.0, v5.0)
- Archer C80 (1.0, 2.20)
- Archer GE650 v1.0 (firmware 1.3.0 Build 20260331 Rel. 26942(5553))
- Archer GE800 v1.0
- Archer GX90 v1.0
- Archer MR200 (v2, v5, v5.3, v6.0)
- Archer MR400 V.4.3
- Archer MR515 1.0
- Archer MR550 v1
- Archer MR600 (v1, v2, v3, v5.0)
- Archer NX500 (v1.0, v2.0)
- Archer NX200 (v1.0, v2.0)
- Archer VR1200v (v1, v2)
- Archer VR1600v v1
- Archer VR2100v v1
- Archer VR2800 v1
- Archer VR400 (v2, v3)
- Archer VR600 v3
- Archer VR900v
- Archer VX1800v v1.0
- Archer VX231v v1.0
- BE11000 2.0
- CPE210 v2.0
- CPE220 v3.0
- Deco BE25 1.0
- Deco BE65
- Deco E4R 4.0
- Deco M4 2.0
- Deco M4R 2.0
- Deco M5 v3
- Deco M9 Plus 1.0
- Deco M9 Pro
- Deco P7
- Deco X20 v1.0
- Deco X50 v1.3
- Deco X50-5G (1.20, 2.0)
- Deco X55 1.0
- Deco X58-4G
- Deco X60 V3
- Deco X90
- Deco XE75 (v1.0, v2.0)
- Deco XE75PRO (v3.0)
- EAP115 v2.0
- EX220-G2u v1
- EX511 v2.0
- EX920 v1.0
- HB810 v2.6
- HX510 (v1.0, v2.0; v2.0 firmware 0.14.0 fills Wi-Fi signal, packet counters and kbit/s link rates, plus wired online time, via `TPLinkEXClient.get_status()`. Firmware 0.19.0 fills the same Wi-Fi signal and packet counters after `main/wirelessStat.htm`)
- M8550 v1
- NE200-Outdoor v1.0
- NE211-Outdoor v1.0
- NX510v v1.0
- NX600 v2.0
- PGW2440 v1.0 (firmware 1.0.4; Wi-Fi clients / firmware / LAN IP and MAC / reboot via `TplinkPGW2440Router`, plaintext local password)
- RE200 v3.0 (local password; reported working)
- RE235BE v1.0 (firmware 1.0.16, access point mode, via `TplinkRE235BERouter`)
- RE305 4.0
- RE300 2.0 (firmware 1.0.50 Build 250916, via `TplinkRE330Router`; verified working)
- RE315 1.0 (firmware 1.0.50 Build 250821 via `TplinkRE330Router`; verified working. Firmware 1.0.10 Build 220531 lacks the `wlan emesh` instructions, `get_repeater_status()` degrades to RSSI/internet-only)
- RE330 v1
- RE365 v1.0 (firmware 1.0.4 Build 20200923 Rel. 36382; Wi-Fi clients / firmware / LAN MAC via `TplinkRE365Router`, plaintext local password)
- RE505X v1.0
- RE605X v2.0 (via `TplinkRE813XERouter` / RE LuCI family)
- RE700X
- RE705X v1.0
- RE813XE v1.6
- TD-W9960 (v1, V1.20)
- ER605 v2.0 (firmware 2.2.6 Build 20240718 Rel.82712, standalone mode without an Omada controller, via `TPLinkERClient`; checked without a WAN link and with empty DHCP tables; reboot not confirmed on hardware)
- TL-7DR6430 1.0
- TL-7DR7270 1.0 (firmware 1.0.18+, new auth)
- TL-MR100 (v2.0, v3.0)
- TL-MR100-Outdoor v1.0
- TL-MR105
- TL-MR110 v3.0
- TL-MR110-Outdoor v1.0
- TL-MR150 v2
- TL-MR6400 (v5, v5.3, v7)
- TL-MR6500v
- TL-R470GP-AC (4.0, 6.0)
- TL-R488GPM-AC 2.0
- TL-SG108E v6.0
- TL-WA1201 3.0
- TL-WA3001 v1.0
- TL-WA850RE v5.0 (firmware 1.0.0 Build 20181107 Rel. 73626; firmware / LAN MAC via `TplinkWA850RERouter`, plaintext local password; 2.4 GHz only; Wi-Fi client list not confirmed on hardware)
- TL-WR841N v14
- TL-WR844N v1.0
- TL-WR3002X v1.0
- TL-WDR3600 V1
- TL-WDR7660 3.0.10
- TL-XDR3010 V2
- TL-XDR5410 1.0
- TL-XDR6010
- TL-XDR6088 v1.0.30
- VX420-G2h v1.1
- VX800v v1
- XC220-G3v v2.30
- XGB834v v1.1
### <a id="mercusys">MERCUSYS routers</a>
- AC10 1.20
- Halo H25BE 1.0
- Halo H3000x 1.0
- Halo H47BE 2.0
- Halo H50G 1.0
- Halo H60XR 1.0
- Halo H80X 1.0
- MB118-4G v1.0
- ME30 1.0
- MR47BE v1.0
- MR50G 1.0
- MR60X 2.0
- MR80X v2.0

Please let me know if you have tested integration with any other model. Open an issue with info about router's model, hardware and firmware versions.

## <a id="add_support">Adding Support For More Models</a>
Guidelines [CONTRIBUTING.md](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/blob/master/CONTRIBUTING.md)

## Local Development

- Download this repository.
- Run `pip install -e path/to/repo`.
- Make changes to files within the `tplinkrouterc6u` directory.
- Exercise the changes following the "Usage" section above.

The sanity check test.py illustrates a few tests and runs through a list of queries in queries.txt creating logs of the results of each query in the logs folder. This can be used to capture the dictionary output of all cgi-bin form submissions.

### Run tests
- Run `pytest test` (or `python -m unittest discover ./test`)
- Run flake8 on the package and tests

## Thanks To
 - [EncryptionWrapper for TP-Link Archer C6U](https://github.com/ericpignet/home-assistant-tplink_router/pull/42/files) by [@Singleton-95](https://github.com/Singleton-95)
 - [Encryption for TP-Link W9960](https://github.com/Electry/TPLink-W9960-APIClient) by [@Electry](https://github.com/Electry)
