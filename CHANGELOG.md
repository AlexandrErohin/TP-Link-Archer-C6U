# Changelog

## [UNRELEASED]

### Added

- **ER (Omada gateways):** new `TPLinkERClient` for ER605 in standalone mode, without an Omada controller: firmware, CPU and memory usage, LAN and WAN IPv4 status, clients from the ARP table with DHCP names, DHCP leases and reservations, `get_port_status()` and `reboot()`. `get_client()` detects it without a login attempt. With several WANs, the WAN fields describe the first one that is up. `set_wifi()` raises `NotImplementedError`. Requested in [#61](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/61). ([#339](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/339)).

## [5.50.0] - 2026-12-30

### Added

- **EX:** `get_dsl_status()` reads the verified `DEV2_DSL_LINE` and `DEV2_DSL_CHANNEL` objects, selects the VDSL PTM channel by encapsulation, and maps line-level rates, SNR margin, attenuation, modulation and annex into `DSLStatus`. If the DEV2 line read succeeds without a usable record, the inherited `WAN_DSL_INTF_CFG` reader is tried for legacy EX firmware; explicit line states are preserved. The existing `DSLStatus.uptime` field is not populated by this EX mapping; CRC, FEC and errored-second fields are not added. ([#324](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/324)).
- Added Archer GE650 v1.0 (firmware 1.3.0 Build 20260331 Rel. 26942(5553)) to supported list
- **C6U / SG / AX72 / V1_11:** `get_reboot_schedule()` / `set_reboot_schedule()` (System → Reboot → Reboot Schedule) from `admin/reboot?form=set`, the form C5400X already uses. The write is re-read and checked, like `set_led()`. The form and its values (`enable`, `time`, `cycle` day/week/month, `day` Mon, Tues, Wed, Thur, Fri, Sat, Sun or 1-28) were checked in the Archer AX72 v2 web UI (firmware 1.11.0). C5400X / C1200 keep their own implementation. ([#333](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/333)).
- **C6U / SG / AX72 / V1_11:** `get_auto_upgrade()` / `set_auto_upgrade()` (System → Firmware Update → Auto Update) from `admin/firmware?form=auto_upgrade`: on/off and the hour it runs (0-23). New dataclass `AutoUpgrade`. The write is re-read and checked. The hour parser accepts integers and integer strings; booleans and fractions stay `None`. Checked in the Archer AX72 v2 web UI (firmware 1.11.0). C5400X / C1200 raise `NotImplementedError`. ([#333](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/333)).

### Fixed

- **Provider / Deco / C6U / RE235BE / XDR / C3200:** `get_client()` keeps trying later clients when `supports()` raises a transport error. A failed LuCI `login?form=keys` probe no longer stops detection before `TplinkRE330Router`. Those `supports()` methods now return `False` on the same errors. Seen on RE330 v1.0 when that CGI path answers with a malformed status line ([#314](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/314)).
- **RE330 / C80:** HTTPS sessions enable legacy TLS renegotiation through the requests adapter. The TLS context is no longer assigned to `Session.verify`, which requests rejects before the handshake ([#314](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/314)).
- **C6U / SG / AX72 / V1_11 / C5400X / C1200:** `get_mesh_nodes()` / `get_mesh_clients()` fall back to `admin/easymesh_network?form=mesh_sclient_list_all` when `get_mesh_device_list_all` is missing. Archer AXE75 v1.0 firmware 1.5.6 answers the old form with `no such callback`, so the client previously treated the mesh as OneMesh and listed only the main router. The fallback list has satellites only; the controller is added from `mesh_topology`. A successful `get_mesh_device_list_all` still skips the fallback. Confirmed from AXE75 captures ([HA #495](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/495)).
- **C80 / MR515:** `get_lte_status()` now lives on `TplinkC80Router`, so Archer MR515 keeps LTE sensors when auto-detection selects the C80-family client. C80 / C24 / TL-WR844N raise `NotImplementedError` when the LTE traffic block is absent. `TplinkMR515Router` is removed. ([#335](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/335)).
- **MR:** a negative return code (`$.ret=-1;` or `{"ret":-1}`) raises `ClientException` with the code. Login previously failed with a bare `AssertionError` that had no message. `logout()` on the MR and MR200 clients raises on a negative code and keeps the session. Seen on Archer MR200 v5 (firmware 1.0.0 0.9.1 v0001.0 Build 220318 Rel.41803n), which answers `/cgi/login` with `-1` while `/cgi/getParm` reports `userSetting=0`. ([#334](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/334)).
- **EX:** `get_status()` opens `main/wirelessStat.htm` when `DEV2_ADT_WIFI_CLIENT` returns no data, so HX510 v2.0 firmware 0.19.0 again fills Wi-Fi `signal` and `packets_sent` / `packets_received`. Association-table rates are read first. After that page has returned stats once, a later miss is retried; a timeout or HTTP 5xx on the page does not disable the probe. The session is restored to `networkMap.htm` after the stats page. Verified on HX510 v2.0 firmware 0.19.0. ([#332](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/332)).

## [5.49.0] - 2026-12-28

### Added

- **EX:** `get_lte_serving_cells()` fills `ServingCell.pci` and `cell_id` from `PCI` and `cid` on `DEV2_LTE_SERVING_CELL_INFO` when the firmware returns those attributes. LTE `cell_id` is the decimal ECI; NR `cell_id` is the NCI, so the LTE unset value `268435455` is not applied to NR. Empty strings stay `None`. If the identity attributes fail or are omitted, the radio fields are still returned and PCI / cell ID stay unset. The attribute names come from an Archer NX200 serving-cell sample; NE200 was not checked on hardware. ([HA #318](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/318)).
- **C6U / SG / AX72 / V1_11:** `get_qos()` returns the read-only `QoSSettings` overview (enabled, total up/download bandwidth in Mbit/s) from `smart_network?form=qos`, converting the form's own unit. A missing or unknown unit leaves that bandwidth `None`. `mode` / `bandwidth_mode` stay `None` (this form has no such fields). An unreadable reply raises `ClientError`. `SessionExpired` is raised. Same shape the C5400X client already returns; C5400X / C1200 keep their own forms. Verified on Archer AX23 v2.0 (firmware 1.1.2 Build 20250814); C6U / AX72 / V1_11 were not confirmed on hardware. ([#320](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/320)).
- **C6U / SG / AX72 / V1_11:** `get_security_settings()` returns a read-only `SecuritySettings` overview (remote management and its ports, local HTTPS, DMZ and host, UPnP and its port-mapping counts, port-forward counts, SPI firewall, ping from WAN/LAN, Access Control mode and blocked count). Counts only, no client names, MACs or the WAN address; a page the firmware lacks leaves its own fields `None`. Port-forward counts accept the same bare list and `data` / `list` envelopes as `get_ipv4_port_forwards()`; an unreadable table stays `None`. Access Control mode is case-insensitive. `SessionExpired` is raised; other `ClientError` values besides a missing form propagate. Same shape the C5400X client already returns; C5400X / C1200 keep their own implementation. Verified on Archer AX23 v2.0 (firmware 1.1.2 Build 20250814); C6U / AX72 / V1_11 were not confirmed on hardware. ([#319](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/319)).
- **Deco / Halo:** `get_mesh_clients()` lists each mesh unit with the clients returned by `admin/client?form=client_list` for that unit's MAC. Merge by MAC onto `get_status()` devices for `Device.ap_name`. `get_status()` still reads one `device_mac=default` list and does not fill `ap_name`. Deco client rows have no RSSI, so `MeshClient.signal` stays `None`. A failed per-node `client_list` skips that AP. Per-node lists were confirmed on a Mercusys Halo mesh (H80X / H85X, firmware 1.2.1) and Deco X50. ([#272](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/272), [HA #478](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/478)).
- **C6U / SG / AX72 / V1_11:** `led_status()` / `set_led()` (`admin/ledgeneral?form=setting`) and read-only `led_night_mode_status()` (`admin/ledpm?form=setting`). `set_led()` re-reads the setting and raises `ClientException` if a valid stored flag does not match. A write answer of `{"success": true}` without a `data` block is accepted; the readback decides. `ClientError` if that flag is missing or unreadable. C5400X / C1200 keep their own methods. Verified on Archer AX23 v2.0 (firmware 1.1.2 Build 20250814). ([#318](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/318)).

### Fixed

- **SG:** `supports()` keeps `TplinkRouterSG` after a successful `authorize()` even if `logout()` fails. A logout error previously made detection fall through to `TplinkRouter`, whose login then failed with an empty `data` block ([HA #491](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/491)).
- **V1_11:** VPN client forms (`admin/vpn?form=enable`, `form=server`, `form=vpn_user_list`) retry as a form-urlencoded body when the JSON transport fails. Archer AX73 V2.0 firmware 1.3.1 answers the JSON request with a Lua dispatcher error, so `get_vpn_client_status()` failed and Home Assistant skipped the VPN Client entities. `SessionExpired` is not retried. After a form answer succeeds, later VPN client calls on that client stay on the form body. ([HA #494](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/494)).
- **C6U / SG / AX72 / V1_11 / C5400X / C1200:** `set_vpn_client_device()` still sends the flat `vpn_user_list` fields first, then retries the LuCI `old`/`new` envelope if that write fails. Archer AX73 V2.0 firmware 1.3.1 rejected the flat write with HTTP 500 and accepted the envelope; Archer BE550 v1.0 still needs the flat fields. `SessionExpired` is not retried. ([HA #494](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/494)).
- **SG:** JSON reservation `load` treats an empty `{}` table the same as `[]` and `{"list": [...]}`, so the first `add_ipv4_reservation()` on an empty Archer BE550 table still uses the JSON insert. `update_ipv4_reservation()` stays on the form write; that path was not checked on BE550 v2.0. The JSON insert sends `hostname` without `comment`. Live add/delete was verified on firmware 1.3.3; [HA #469](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/469) reported firmware 1.2.6. ([#321](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/321)).
- **SG:** `add_ipv4_reservation()` sends the insert as JSON when the firmware answers a JSON `load` of the same endpoint, as the Archer BE550 v2.0 web UI does. That model answers a form insert with HTTP 500 and stores nothing. Other firmwares keep the form insert. Verified on Archer BE550 v2.0, firmware 1.3.3. ([#321](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/321), [HA #469](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/469)).
- **C6U / SG / AX72 / V1_11 / C5400X / C1200:** `get_ipv6_status()` reads `wan_ipv6_conn_status` from the `wan_ipv6_pppoe` form when the WAN IPv6 type is `pppoev6`. The dynamic form answers `disconnected` there, so a working PPPoEv6 link was reported as down. `ipv6_site_prefix` still comes from the dynamic form. A `ClientError` on the PPPoE read, including a missing form, leaves `wan_ipv6_conn_status` as `None` and keeps the address and prefix; `SessionExpired` is raised. Verified on Archer AX23 v2.0 (firmware 1.1.2 Build 20250814), now listed as supported. ([#317](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/317)).
- **SG:** `request()` sends LuCI mutations (`insert`, `remove`, `reboot`, `renew`, `release`, and other non-read operations) with the BE-series write body. Those calls previously used the read encoding, so `add_ipv4_reservation()` on Archer BE550 v2.0 could answer a non-JSON body and leave the reservation unstored. Unknown and error answers include the HTTP status. ([HA #469](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/469)).
- **C6U / SG / AX72 / V1_11 / C5400X / C1200:** `set_ipv4_dhcps()` re-reads the DHCP form after the write and raises if the flag was not stored. A write answer of `{"success": true}` without a `data` block is accepted; the readback decides. A form without the address pool raises `ClientError` and is not written. On C5400X / C1200 the write uses the existing form Content-Type and body-only `operation` ([#159](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/159)).

## [5.48.0] - 2026-12-25

### Added

- **TL-WA850RE:** `TplinkWA850RERouter` for TP-Link TL-WA850RE v5.0 (firmware 1.0.0 Build 20181107 Rel. 73626). Same cookie/nonce MD5 login as RE365, served from `/data/`. Detection uses the inherited login-based `supports()`. `get_status()` reports firmware, LAN MAC and Wi-Fi associations; `wifi_5g_enable` stays `None` because the model is 2.4 GHz only. Live tests confirmed login, firmware and LAN MAC; the Wi-Fi client list follows the firmware sample `status.json` and was not confirmed on hardware. `reboot` / `set_wifi` / `get_ipv4_status` raise `NotImplementedError`. ([#310](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/310)).
- **C6U / SG / AX72 / V1_11:** `get_parental_controls()` lists Basic → Parental Controls profiles (`smart_network?form=patrol_owner_list`) as `ParentalControlProfile` with devices, Internet pause flag and workday/weekend time limits; missing optional fields stay `None`. Bedtime fields are the C6 workday/weekend minutes; Archer AX `mon_time`…`sun_time` hour masks are not mapped. `set_parental_control_internet_blocked(owner_id, blocked)` pauses or resumes a profile's Internet access (`patrol_owner_block`) and re-reads the list; `ClientException` for an unknown profile or a value the router did not store. Read and pause/resume verified on Archer C6 v2.0 fw 1.3.7. C5400X / C1200 raise `NotImplementedError`. ([#312](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/312)).

### Fixed

- **EX:** `get_sms()` / `set_sms_read()` / `delete_sms()` select the first inbox page before reading `totalNumber`. Archer NX500 v1.0 (firmware 1.2.0) reports `0` until a page is selected, so `get_sms()` returned an empty list. A missing GO slot is treated as an empty inbox. Login, firmware, status and SMS listing were confirmed on that hardware. README documents that EX reads every inbox page, while MR still returns the first page. ([#315](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/315)).
- **C6U / SG / AX72 / V1_11 / C5400X / C1200:** `request(..., ignore_errors=True)` raises `SessionExpired` when the router answers `errorcode=timeout`, instead of returning the answer as-is. This covers a top-level or nested `errorcode`, an encrypted envelope with an empty `data` block (decrypted to `{}`), and on SG a plaintext answer without encrypted data (previously a `KeyError` turned into `ClientError`). Other error answers are still returned as-is; on AES clients an error envelope with an empty `data` block is returned whole instead of the `{}` it decrypts to. Encrypted-mode SG never accepts an unauthenticated plaintext answer as data: with `ignore_errors` only a plaintext error envelope (`success: false` or an `errorcode`, with missing or empty `data`) is returned; any other plaintext answer still raises `ClientError`. `get_device_isolation()` / `set_device_isolation()` therefore raise `SessionExpired` instead of `ClientError` or a silent `enable=None` on an expired session, and `ClientError` on an answer of `success: false` without an `errorcode` instead of treating it as data. `set_parental_control_internet_blocked()` likewise raises `SessionExpired` when the write answers `errorcode=timeout`, including when a later readback already shows the new flag. ([#313](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/313)).
- **C6U / SG / AX72 / V1_11 / C5400X / C1200:** `set_vpn_client_device()` sends the web UI flat fields (`name`, `mac`, `access`, `client_type`, `server_des`, `server_key`) instead of the `old`/`new` JSON envelope. The previous payload returned HTTP 500 on Archer BE550 v1.0. JSON-family transports keep explicit blank VPN metadata, percent-encode query values, and still omit empty keys on other writes such as `set_vpn()`. Firmware `null` metadata is sent as an empty string. ([#311](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/311)).
- **RE365 / TL-WA850RE:** `get_status()` and `get_firmware()` no longer call `authorize()` themselves; the caller must log in first, as with the other clients. `get_firmware()` uses `firmware.set.json` `model` when present and otherwise the model cached at login (`lang.json` on TL-WA850RE).
- **EX:** `get_status()` keeps EasyMesh client fallback and UI page retries after they have already returned data. A later empty host table, missing association block, or dropped association request no longer latches those paths off for the rest of the client lifetime (VX800v). The first conclusive miss still latches so firmwares without the OIDs (EX920) are not re-probed every poll; timeout / connection error / `ClientError` on the association probe are retried. The same proven-path rule applies to `get_ipv4_reservations()` and `get_ipv4_dhcp_leases()` page retries. ([#293](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/293)).
- **C6U / SG / AX72 / V1_11 / C5400X / C1200:** `get_mesh_nodes()` / `get_mesh_clients()` keep known EasyMesh/OneMesh support after a later timeout or `ClientError`. The first failed probe still returns `[]` and latches that form off until a new client; a successful empty EasyMesh list still skips OneMesh. `request()` raises `SessionExpired` when the router reports `errorcode=timeout`, so session expiry does not decide mesh support. After known support, scan errors propagate. ([#304](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/304)).

## [5.47.0] - 2026-12-18

### Fixed

- **C6U / SG / AX72 / V1_11 / C5400X / C1200:** `get_vpn_status()` parses OpenVPN/PPTP `enabled` with the same `_status_flag` helper as Access Control / DHCP (synonyms like `enable`/`disable`, not only `on`). Missing, empty, null or unknown flags raise `ClientError` instead of reporting the service as off. `get_device_isolation().enable` stays `None` for an unreadable optional flag; `set_device_isolation()` raises `ClientError` on an unreadable write readback (so a disable can no longer look successful on `""` / `unknown`) and still raises `ClientException` when a valid stored flag does not match. ([#307](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/307)).
- **C6U / SG / AX72 / V1_11 / C5400X / C1200:** `get_vpn_status()` counts OpenVPN and PPTP clients independently and accepts bare lists, empty `{}`, and `{"list": [...]}` envelopes (same `_as_list` helper as reservations / VPN client tables). A missing or non-list `list` key raises `ClientError` instead of zeroing both protocols or counting dict keys. ([#308](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/308)).
- **C6U / SG / AX72 / V1_11:** after an indexed Access Control blacklist or IPv4 reservation remove, the remaining readable MAC set is checked so a concurrent list change that deleted the wrong row can no longer look like success. Duplicate MACs (any colon/dash form) refuse the write with `Ambiguous MAC`; empty / unreadable neighbour rows are ignored like `get_blocked_devices`; a non-object table row raises `ClientException`. ([#306](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/306)).
- **C6U / SG / AX72 / V1_11:** `get_ipv4_status().lan_ipv4_dhcp_enable` stays `None` when the key is absent, empty, null or unrecognized (no longer `False` from a default `''`). Present `on`/`off`/`enable`/`disable` (and the usual yes/true/1 synonyms) parse to bool. Incomplete Access Control enable/mode and incomplete VPN client status (missing required flags, invalid MAC, `None` table, non-object row) raise `ClientError` instead of guessing disabled/blacklist/zero-MAC. VPN get/set accept bare lists and `{"list": [...]}` envelopes; access mode is case-insensitive. ([#305](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/305)).

### Added

- **EX:** `get_status()` fills per-client metrics when the firmware has the objects (HX510 v2.0): Wi-Fi `signal` (dBm) and `packets_sent` / `packets_received` from `DEV2_ADT_WIFI_CLIENT`; `tx_rate` / `rx_rate` in kbit/s from `DEV2_WIFI_APDEV_ASSOCDEV` (`lastDataDownlinkRate` is the router transmit toward the client); wired `online_time` from `DEV2_WIFI_APDEV_ETHASSOCDEV.associationTime`. Wired packet and speed counters stay unset (on HX510 they are shared across clients). Wi-Fi `associationTime` is not used. The probe never adds devices. Each source latches off when the reply has no data block; a timeout or `ClientError` is retried on the next poll, and an empty list stays enabled. Inactive rows are ignored, and a later row does not clear a value already parsed. On the EasyMesh fallback the association tables already read in that poll are reused. ([#300](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/300)).
- **C80 / C24 / MR515:** `get_mesh_nodes()` / `get_mesh_clients()` for EasyMesh. The firmware exposes the agent list on its plain-instruction channel (`?code=0&asyn=0`) as `mesh get_dev_list_all`, answered with a JSON payload behind the usual `00000` status header. The router itself is prepended as the `main_router` entry (LAN MAC/IP from the regular data blocks); agents use role `satellite_router` and fill `connect_type` (`wired`/`wireless` from `bridge_type`), `signal_level` (bar level), `client_num`, `web_access` (is the agent's own web UI reachable) and percent-decoded names. No `parent_macaddr` in this payload. `get_mesh_clients()` prepends the same controller AP (empty `clients` — not in this payload) and needs no per-AP round trip - the device list carries every agent's clients inline in `mesh_nclient_list`, and `MeshApClients.link_speed_24g/5g` keep the firmware integer (same field as C6U / MR; wired `link_speed_wire` is not mapped). A bare firmware error code returns `[]` and latches `_easymesh` off; a successful empty agent list still returns the controller; network errors propagate. ([#301](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/301)).
- **C6U / SG / AX72 / V1_11:** EasyMesh `MeshNode.connect_type` maps firmware `wire` → `wired` (same vocabulary as C80).
- **RE300 / RE315 (TplinkRE330Router):** `get_repeater_status()` reading the extender's own EasyMesh instruction channel: `wlan emesh get meshEnable` (mesh enable), `wlan emesh get status` (sync state and backhaul medium, mapped to the new `RepeaterStatus.backhaul_type`), `wlan getRootApRssi 2g/5g` (upstream AP signal per band, normalized to dBm; firmware `0` stays `None`), `main lan -gwlinkstatus` (internet reachability), `wlan getWirelessMac 2g/5g` and `wlan channel 2g/5g` (own radio identity per band; missing answers stay `None`) and `wlan emesh get frontNodeInfo` (upstream node IP/MAC when the backhaul is wired; wireless answers stay empty). The uplink identity is read from data block `32|N,0,0` (web UI: Network Map -> the connected-router icon): `RepeaterStatus.ssid_2g/5g` (full value after the first space, percent-decoded), `bssid_2g/5g` and the new `upstream_node_id`. Backhaul PSKs in the same block are deliberately not surfaced. A bare error on `wlan emesh` latches that group off; a unit with no emesh, RSSI or block 32 (e.g. TL-WR844N) latches the whole method. Older firmware (RE315 1.0.10 Build 220531) keeps RSSI / block 32 / radio after the emesh latch. ([#302](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/302)).
- **MR:** `get_lte_serving_cells()` from `WAN_LTE_LINK_CFG` + `LTE_NET_STATUS` (same stacks as `get_lte_status`). Band is the modem QMI NAS active-band value mapped to a 3GPP number (122 → B3). Returns the serving LTE anchor (`network_type` 3, including when the link reports LTE+); `[]` when not on LTE, the band is unknown, the channel is 0, or the act reply has no objects. RSRP / RSRQ / RSSI treat firmware `0` as unset. PCI and hex cell ID come from `LTE_CELL_LOCK` only while the lock is off and its EARFCN matches the serving channel; a missing object, empty reply, or HTTP error (incl. 500) latches that probe off for the client lifetime. C3200 / C50 / WR841 raise `NotImplementedError`. ([#303](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/303)).

## [5.46.0] - 2026-12-14

### Added

- **MR / VR:** `get_mesh_nodes()` / `get_mesh_clients()` via cgi OneMesh OIDs (`GET ONEMESH` probe, then `SET ONEMESH_RT` + `GL ONEMESH_TOPO`). Unsupported or empty probe answers latch `_onemesh` off before any `SET`. Classic act clients only; EX / JSON-act heirs keep `NotImplementedError`. Topology rows are normalized with `_to_list` and act newline unescaping. Head node role is `main_router` (same as C6U OneMesh). ([#297](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/297)).
- **EX:** `get_status()` fills `internet_status` (lowercased `connStatusV4`), `conn_type`, `wan_ipv6_enabled`, and `wan_ipv6_addr` from `DEV2_ADT_WAN`. `get_ipv6_status()` is implemented on the EX JSON act path (no longer inherits the MR `WAN_IP_CONN` list crash). IPv6 / `connType` use a separate probe latched by `_ipv6_support` so a missing IPv6 attr does not disable multi-WAN `serviceType` selection. Verified against EX520v field names ([#298](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/298), [#295](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/295)).
- **C6U / SG / AX72 / V1_11:** `reboot_mesh_node(mac)` reboots one EasyMesh satellite via `admin/easymesh_network?form=available_mesh_device_manage` (same wire as the web UI). Lives on `TplinkBaseRouter` only (`AttributeError` elsewhere); C5400X/C1200 raise `NotImplementedError`. Verified on Archer BE600 + BE550 ([#299](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/299), [HA #51](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/51)).

### Fixed

- **V1_11:** `authorize()` fetches the RSA public key on every login. These firmwares (Archer AXE75, AX55) generate a new key pair on boot, so a cached key made every later poll fail and counted toward the web UI lockout. Login errors now report a top-level `errorcode` plus `failureCount` / `attemptsAllowed` / `remainTime` when the firmware sends them ([#296](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/296)).
- **SG:** over HTTPS, a firmware that rejects the encrypted login with `no such callback` and reports `SG CLS L1 STAGE2` / `EU CE RED` (Archer AX72 v1.0 1.4.5) switches that client to a plain form body. HTTP, and certified devices whose encrypted login succeeds, stay on `sign`/`data` ([#267](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/267)).

## [5.45.0] - 2026-12-04

### Added

- **MR / VR:** `get_status()` sets `Status.internet_status` from the enabled `WAN_IP_CONN.connectionStatus` (lowercased: `connected`, `connecting`, `disconnected`, …); missing value stays `None`. Ethernet WAN `ewan_connected` compares that status case-insensitively and tolerates a missing field. ([#289](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/289)).
- **Halo H50G:** `TplinkHaloH50GRouter` for Mercusys Halo H50G (vxWorks-style `?code=7` login + Deco data API). Auto-detected before `TPLinkDecoClient`. Local `admin/wireless?form=wlan` is read-only, so `set_wifi()` raises `NotImplementedError`; reboot reuses the Deco `mac_list` payload (not verified on hardware). ([#290](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/290)).
- **C6U / SG / AX72 / V1_11:** `get_mesh_nodes()` / `get_mesh_clients()` fall back to OneMesh `admin/onemesh_network?form=mesh_topology` when EasyMesh is unavailable (e.g. Archer AX11000). EasyMesh empty lists do not probe OneMesh; each stack has its own latch. `MeshApClients` gains optional link/signal fields; `MeshClient.device_type` is populated when the firmware sends it. ([#292](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/292), [HA #447](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/447)).

## [5.44.0] - 2026-12-01

### Added

- **C6U / SG / AX72 / V1_11:** Security → Device Isolation via `admin/iot_security` — `get_device_isolation()` returns enable flag and isolated devices (`DeviceIsolationStatus` / `IsolatedDevice`); `set_device_isolation(enable)` toggles with `true`/`false` (not LuCI `on`/`off`, which AX55 silently stores as off) and re-reads to confirm. Form URLs omit `operation` so writes work on `TplinkRouterJson` heirs that keep a URL `operation` over the body. Verified on Archer AX55 v2.0 ([HA #463](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/463)).
- **C6U / SG / AX72 / V1_11 / C5400X:** `get_status()` reads Network Map internet reachability from `admin/status?form=internet` into `Status.internet_status` (`connected`, `poor_connected`, …). Unsupported or empty answers latch `_internet_status` off so later polls skip the form. ([#287](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/287)).
- **C80 / C24 / MR515:** `get_status()` maps WAN `internetDnsDetect` (`1`/`0`) to `Status.internet_status` (`connected` / `disconnected`) on both with-wifi and without-wifi paths; missing value stays `None`. ([#288](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/288)).

### Changed

- **C6U / SG / AX72 / V1_11 (breaking):** `get_status()` no longer queries EasyMesh or sets `Device.ap_name` / mesh-derived `Device.signal` on status clients. Use `get_mesh_clients()` and merge by MAC instead. The `_easymesh` latch is now only set by `get_mesh_nodes()` / `get_mesh_clients()`, so routers without EasyMesh are not probed on every status poll. ([#286](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/286), [HA #468](https://github.com/AlexandrErohin/home-assistant-tplink-router/pull/468)).

### Fixed

- **C6U / SG / AX72 / V1_11:** `get_status()` skips BE-series MLO secondary radio rows from `admin/wireless?form=statistics` (locally administered MAC + `UNKNOWN` type while MLO is active), so they no longer inflate `wifi_clients_total` or spawn rotating-MAC trackers; MAC keys are normalized across access-device / game_accelerator / statistics sources; `_map_wire_type` uses `elif` for the `wired` branch. ([HA #416](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/416)).
- **C5400X:** `TplinkC5400XRouter` accepts a plain local password (RSA PKCS#1 v1.5 via `login?form=login`, like the web UI); web-encrypted values (>= 200 chars) still pass through. `get_client()` after a PKCS#1 C1200 login turns on Traffic Monitor enrich when firmware model/hardware looks like C5400X. ([#252](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/252)).
- **Provider:** `get_client()` raises `AuthorizeError` when `username` contains `@` (TP-Link ID email), with a hint to use `admin`/`user` and the local password.
- **C6U / C5400X / C1200:** `request()` reports plain LuCI answers with `errorcode` / `success: false` and no `data` block as `Response with error` (including the `errorcode`), instead of the misleading `Router didn't respond with JSON` ([#159](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/159)).

## [5.43.0] - 2026-11-26

### Added

- **MR515:** `TplinkMR515Router` for Archer MR515 (C80-style protocol + `get_lte_status()`). Detects via an unauthenticated echo of LTE traffic block 139; registered before `TplinkC80Router`. `LTEStatus` gains optional data-limit / billing fields (`data_limit`, `enable_data_limit`, `warning_percent`, `enable_payment_day`, `payment_day`, `adjust_statistics`). ([#283](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/283), [HA #457]((https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/457))).

### Fixed

- **MR (`TPLinkMRClient`):** accept the RSA login key as JSON (`{"ee":...,"nn":...,"seq":...,"ret":0}`) in addition to the inline `var ee="...";` JS vars, and parse `"ret":N` (plain or embedded, e.g. the `/cgi/logout` answer `[cgi]0\n{"ret":0}[error]0`) when `$.ret=N;` is absent. Archer MR600 v5 firmware 1.7.0 Build 260518 uses RSA (not ECC like `TPLinkMR600Client`) but answers in JSON, so no existing client could log in; auto-detection now picks `TPLinkMRClient` for it. ([#281](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/281)). Follow-up: JSON key parse tolerates an act-style wrapper; wrong-password (`ret` 71233) without classic `currAuthTimes` JS vars raises a clear `ClientException` instead of `AssertionError`; README lists MR600 v5.0.
- **C6U (`TplinkRouter`):** `TplinkEncryption.__init__` no longer clears `_headers_request` / `_headers_login` already set by `TplinkBaseRouter` / `TplinkRouterJson` through the MRO. Missing `Referer` / `Origin` / `Content-Type` caused HTTP 403 with an empty body (JSON decode error on `admin/firmware`) on Mercusys MR60X v2.0 and similar classic LuCI firmwares. ([HA #460](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/460), [HA #410](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/410)).
- **RE813XE / RE700X / RE505X / RE705X:** `_request_optional()` latches forms answered with `no such callback` into `_unsupported_forms` (same as repeater status), so `get_status()` stops re-polling missing guest endpoints every cycle. Transient optional errors are still retried. ([HA #459](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/459)).
- **Deco:** `get_status()` treats `admin/wireless?form=wlan` and `admin/network?form=performance` as soft-optional (`ClientError` / connection reset / timeout). A transient X50-5G Lua dispatcher fault on wlan no longer fails the whole poll — clients and LAN identity are still returned, band enables / CPU-mem stay unknown for that cycle, and a warning is logged. ([HA #458](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/458)).
- **C6U / SG:** when merging `smart_network` / `game_accelerator` onto a client already present in the primary access-device lists, `onlineTime` / `online_time` of `0` sets `Device.active = False` (stale wired rows after disconnect via AP, e.g. Archer AX53). ([HA #449](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/449)).
- **Deco (SG):** Mercusys Halo H60XR rejects `sign`/`data` login when `Content-Type` is `application/x-www-form-urlencoded`; use LuCI JSON headers (`application/json`, `Referer`) for login and encrypted requests, like the web UI. Fixes `error_code=1` with correct passwords after [#278](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/278) / PyPI 5.42.0 ([#282](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/282), [HA #437](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/437)).

## [5.42.0] - 2026-11-24

### Fixed

- **C6U / AX72 / SG / V1_11:** `get_status()` parses `wan_ipv4_uptime` to `int | None` (empty / non-numeric become `None`), so a down WAN that answers `""` no longer breaks Home Assistant duration sensors. ([#279](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/279)).
- **C6U (TplinkRouter):** EasyMesh URLs match the other shortened `TplinkRouter` paths (`_url_easymesh_device_list` / `_url_easymesh_sclient_detail` without `operation=`; request data still carries it). When the stored URL already has `operation=read` (base / SG / V1_11), `mac=` is appended to the path as well. Tests: `TplinkRouter` / AX72 mocks expect paths without `&operation=read`; SG / V1_11 keep the embedded form. ([#277](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/277), [HA #447](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/447)).
- **Provider:** `get_client()` no longer returns `TplinkC1200Router` just because its `supports()` could read the RSA key. The check meant to skip it in the auto-detection loop never matched, so any router not claimed by an earlier client got an unverified C1200 client, and the login-checked C1200 fallback and the VR / XDR hint were never reached. ([#276](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/276)).
- **Deco:** `_retry_request()` now retries on any `requests.exceptions.Timeout` (connect *and* read), with exponential backoff, instead of only `ConnectTimeout`. `authorize()` refreshes RSA keys/session state on every attempt and, after exhausted retries, raises `ClientException` with a reboot hint (hung login while the web UI still works is a known Deco firmware stall). Default request timeout is 60s. After a `ClientError` (e.g. session evicted by another admin login), the next request re-authorizes once and retries. Same resilience applied to Deco E4R. ([HA #366](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/366)).

### Added

- **Deco (SG):** `TplinkDecoSGRouter` for Deco / Mercusys Halo units that keep the Deco JSON API (`login?form=keys` / `result` envelopes) but sign requests with MD5(session) + PKCS#1 v1.5 and RSA-encrypted passwords like Deco LuCI. The provider tries it before `TPLinkDecoClient` (classic Deco keeps the cheap keys-only `supports()`). ([#278](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/278), [HA #437](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/437)).

## [5.41.0] - 2026-11-18

### Added

- **C6U / SG / V1_11:** `get_port_status()` returns Internet/LAN link state as `RouterPortStatus` from `admin/status?form=router` (object rows with `name`/`status`/`speed`/`duplex`, as on Archer BE230 v1.2; flat `wan_*` / `lanN_*` keys also accepted). Port 0 is WAN; `unconnected` drops placeholder speeds. ([#274](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/274)).
- **C80 / C24:** Access Control via `advanced bm` — `get_access_control()` / `set_access_control(enable=None, mode=None)` for the switch and blacklist/whitelist mode; `get_blocked_devices()`, `block_device(mac, name='')` and `unblock_device(mac)` manage only the blacklist and do not change enable/mode. ([#271](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/271), [#273](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/273)).
- **C6U / SG:** the same Access Control API as C80 / C24 (`get_access_control()`, `set_access_control(enable=None, mode=None)`, `get_blocked_devices()`, `block_device(mac, name='')`, `unblock_device(mac)`) through `admin/access_control` (`form=enable`, `form=mode`, `form=black_list`). Blocking and unblocking change only the blacklist, never enable or mode, and reload the list to check the router stored the change. Tested on Archer C6 v6.0 (firmware 1.1.0 Build 20251110) ([#275](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/275)).
- Added support for TP-Link XGB834v v1.1. ([#257](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/257)).
- **C6U / SG (EasyMesh):** `get_mesh_clients()` returns per-AP client lists (`MeshApClients` / `MeshClient`) from `mesh_sclient_detail`, so pollers can enrich clients outside `get_status()`. ([#270](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/270)).
- **PGW2440:** `TplinkPGW2440Router` for the TP-Link PGW2440 v1.0 powerline Wi-Fi extender (firmware 1.0.4): Wi-Fi clients, 2.4 / 5 GHz state, firmware, LAN IP / netmask / MAC and `reboot`. The LuCI-style forms are served from the web root (no `/cgi-bin/luci/;stok=`), the session needs no `stok` or cookie, and the classic `sign` / `data` encryption signs with raw RSA (no padding, 64-character blocks, `EncryptionWrapperNoPadding`) and hashes the password alone. `supports()` reads only the unauthenticated `login?form=keys` and `admin/firmware?form=get_firmware_info`, so the provider tries it first without opening a session. `set_wifi` raises `NotImplementedError`.
- **RE235BE:** `TplinkRE235BERouter` for TP-Link RE235BE v1.0 in access point mode. Same status / Wi-Fi / repeater methods as `TplinkRE813XERouter`, over the classic LuCI RSA + AES transport of `TplinkRouter` with the plaintext password. The firmware rejects requests without a `Referer` header (`400 Bad Request`, including `login?form=keys`), and `admin/status?form=all` fails, so no existing client matched it. LAN MAC / IP come from `admin/network?form=status_ipv4` when `lan_ipv4` lacks them. Tried after `TplinkRouter` by the provider.
- **RE365:** `TplinkRE365Router` for TP-Link RE365 v1 (cookie/nonce MD5 login, Wi-Fi client presence, firmware, LAN MAC). `reboot` / `set_wifi` / `get_ipv4_status` raise `NotImplementedError`. ([#266](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/266)).

### Fixed

- **EX:** on EasyMesh controller firmwares such as VX231v 231.0.25, `get_status()` falls back to `DEV2_WIFI_APDEV_ASSOCDEV` / `DEV2_WIFI_APDEV_ETHASSOCDEV` when `DEV2_HOST_ENTRY` is empty, and takes LAN MAC/IP from `DEV2_WIFI_APDEV` when `DEV2_ADT_LAN` has no data; `get_ipv4_status()` / `get_ipv4_dhcp_leases()` use the same fallbacks. Association probes latch off via `_easymesh_assoc_support` after an error or success-without-data so firmwares like EX920 do not re-hit missing OIDs on every empty host-table poll ([#265](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/265), [#264](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/264)).

## [5.40.0] - 2026-11-11

### Added

- **Provider:** opt-in passive-first discovery — `TplinkRouterProvider.discover()` fingerprints SG / AX72 / V1_11 / classic LuCI without credentials; `get_client_safe()` authorizes that one backend at most once and returns a logged-in session. Legacy `get_client()` unchanged ([#256](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/256)).
- **C6U / V1_11 / SG (LuCI clients):** `get_ipv4_reservations_info()` returns the reservations together with the table capacity (`max_rules`, read from the `others` block of the load response) as `IPv4ReservationsInfo` (`used` / `free` / `is_full`). `request()` keeps the `others` block of the last valid response for this ([#261](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/261)).
- **C6U / V1_11 / SG (LuCI clients):** `update_ipv4_reservation(old_macaddr, macaddr=None, ipaddr=None, comment=None, enable=None)` edits a reservation in place with the router's own `update` operation (`key` / `new` / `old` rows, as the web UI sends), so no free slot is needed and the row keeps its position ([#261](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/261)).
- Added TP-LINK RE705X v1.0 to supported router list
- Added TP-LINK TL-WDR7660 3.0.10 to supported router list

### Changed

- **C6U / V1_11 / SG:** `add_ipv4_reservation()` / `delete_ipv4_reservation()` take `verify=True`: the table is checked before an insert (full table, duplicate MAC or IP) and reloaded after insert/update/remove; `ClientException` is raised when the router answered success but did not store the change. Archer AX1800 v1.20 (fw 1.3.6) answers `success: true` to an insert into a full table (64 rules) without saving it. Pass `verify=False` for the previous single-request behavior ([#261](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/261)).
- **C6U / V1_11 / SG:** `add_ipv4_reservation()` / `update_ipv4_reservation()` send the name as both `comment` and `hostname`; Archer AX1800 v1.20 stores an empty name when only `comment` is sent (its web UI uses `hostname`) ([#261](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/261)).

### Fixed

- **SG:** `TplinkRouterSG.supports()` no longer requires `SG CLS L1 STAGE2` / `EU CE RED` in `device_config` — those labels are still used for passive discovery, but US firmwares such as Archer BE600 use the SG scheme without them, so `get_client()` previously skipped SG and burned failed logins on other clients ([#262](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/262)).
- **SG:** login failure reads top-level `errorcode` (and reports `failureCount` / `attemptsAllowed` when present), so lockouts like `exceeded max attempts` are no longer shown as `unknown` ([#262](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/262)).
- **Discovery:** a 512-bit auth key without an SG/CE_RED certification is left unresolved (ambiguous SG vs AX72) instead of selecting `TplinkRouterAX72`, so `get_client_safe` does not mis-login cert-less SG routers ([#262](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/262)).

## [5.39.0] - 2026-11-10

### Added

- **RE813XE / RE700X / RE605X / RE505X:** `get_repeater_status()` returns wireless backhaul state as `RepeaterStatus` (upstream RSSI/PHY rates, BSSID/SSID, internet/IP connection, mesh enable/sync). Forms the firmware answers with `no such callback` are skipped on later calls; other errors are not latched ([#258](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/258)).
- **RE813XE / RE700X / RE605X / RE505X:** `get_status()` fills `Device.rx_rate` / `tx_rate` from client `rxrate` / `txrate` (PHY Mbps, same idea as C6U). `down_speed` / `up_speed` still carry the same values for Home Assistant compatibility ([#259](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/259)).

### Fixed

- **C1200 / C5400X:** `TplinkC1200Router.authorize()` retries local login with PKCS#1 v1.5 padding when zero padding gets `login failed`, so Archer C5400X (and similar firmwares) accept the plain local password via `TplinkRouterProvider` / `TplinkC1200Router` without copying the web-encrypted value ([#251](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/251), [#252](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/252)).
- **C6U / SG:** do not add `smart_network` / `game_accelerator`-only clients whose `onlineTime` is `0` (history rows after disconnect, e.g. Archer AX23). Primary-list clients are unchanged. A brand-new smart-only client that briefly reports `0` may appear on the next poll ([#260](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/260), related [#106](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/106)).

### Changed

- **Docs:** README notes that C5400X plain password works through the provider / `TplinkC1200Router`; web-encrypted password remains required for direct `TplinkC5400XRouter` / RE813XE-style clients.
- **Docs:** `Device.down_speed` / `up_speed` note that on the RE813XE family they currently duplicate PHY Mbps (`rx_rate` / `tx_rate`), unlike C5400X Traffic Monitor bytes/s.

## [5.38.0] - 2026-10-31

### Added

- **C5400X:** large read/write API — second 5 GHz band (`HOST_5G_2` / `GUEST_5G_2`), Smart Connect, Traffic Monitor / per-client speeds, security/HomeCare, USB, WiFi schedule, ports (`RouterPortStatus`), WAN/QoS/speed test, firmware update check, reboot schedule, router time, system log counts, and related dataclasses ([#253](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/253)).
- **EX:** XGB834v v1.1 (TIM Hub Ultra, model `AGGPON`) listed as supported via `TPLinkEXClientGCM` ([#254](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/254)).
- **MR / VR / EX:** `get_dsl_status()` returns DSL sync rates, SNR margin, attenuation and uptime as `DSLStatus` (`WAN_DSL_INTF_CFG` via GL; empty when no active DSL line). EX path is inherited but not hardware-verified ([#246](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/246), [#73](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/73)).
- **RE505X:** RE505X v1.0 listed as supported via `TplinkRE813XERouter` ([#247](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/247)).
- **C6U / V1_11 / SG (new-gen LuCI clients):** IPv4 port forwarding (virtual servers, `admin/nat?form=vs`) support — `get_ipv4_port_forwards()`, `add_ipv4_port_forward()`, `update_ipv4_port_forward()`, `delete_ipv4_port_forward()`. Read is verified on Archer AX23 v2.0 fw 1.1.2 Build 20250814 (SG_L1_S2); insert/update/remove use the same wire format the router's own web UI sends (`insert` with `new=<json>`, `update` with `key`/`new`/`old`, `remove` with `key`/`index`) ([#248](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/248)).

### Changed

- **RE813XE / RE700X / RE505X:** removed public aliases `TplinkRe700XRouter` and `TplinkRE505XRouter`; use `TplinkRE813XERouter`.
- **C5400X / C1200 (follow-up to [#253](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/253)):** Traffic Monitor enrich on `get_status()` is off for C1200 by default (`_status_traffic_enrich`); `get_clients_per_band(status=None)` accepts a ready `Status` to skip an extra poll; `get_port_status()` returns `RouterPortStatus`; LED read is `led_status()` (`get_led()` removed); `clients_*_speed` totals only current `devices`; traffic/`authorize`/USB soft-fail paths use `ClientError`/`ClientException`.
- **EX (follow-up to [#254](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/254)):** `serviceType` / `connStatusV4` / `X_TP_Uptime` moved to a separate `DEV2_ADT_WAN` probe (`_wan_detail_support`, same latch as MR `_ipv6_support`); WAN pick order extended to Connected Internet → any Internet → Connected non-IPTV → legacy last-enabled.

### Fixed

- **C3200:** `supports()` passes `verify=self._verify_ssl` and catches `requests.RequestException` so HTTPS self-signed / network errors return `False` instead of breaking `TplinkRouterProvider.get_client()` ([#255](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/255)).
- **C3200 (follow-up to [#255](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/255)):** `authorize()` sets `SESSION.verify` from `_verify_ssl`; `supports` / login / `_request` use `self.timeout`.
- **EX:** `get_status()` / `get_ipv4_status()` prefer the Connected Internet WAN on multi-WAN firmwares (e.g. XGB834v) instead of the last enabled IPTV VLAN; fill `wan_ipv4_uptime` from `X_TP_Uptime` ([#254](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/254)).
- **C5400X:** writes that need a form body (Content-Type + drop URL keys already in the body; `set_wifi` path/body shape) so insert/remove and enable toggles work ([#228](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/228), [#253](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/253)).
- **C6U / V1_11 / SG:** port-forward follow-ups for [#248](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/248) — `TplinkRouter` shortens `_url_ipv4_port_forwards`; `update` preserves extra row fields; `get` uppercases protocol; spaced port ranges (`8000 - 9000`) accepted; invalid IP rejected on write; `_str2bool` treats `"1"` as true.
- **RE813XE / RE700X / RE505X:** `set_wifi()` includes `psk_cipher` in the enable payload (firmware Lua crash without it); `authorize()` is idempotent when a session from `supports()` is already active; `_str2bool` treats `"1"` as true ([#247](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/247)).

## [5.37.0] - 2026-10-17

### Added

- **MR / VR:** `get_status()` fills `cpu_usage` and `mem_usage` from `DAILY_PROC_STAT` / `DAILY_MEM_STAT` (probe-once latch, same contract as `_ipv6_support`) ([#242](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/242)).

### Changed

- **RE500X / RE505X / RE813XE / RE700X:** routers RE500X/RE505X/RE813XE/RE700X family now accept the **plaintext** password directly ([#245](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/245)).

### Fixed

- **RE813XE / RE700X:** CPU/memory polling recovers after transient failures once `form=perf` has succeeded; network errors never latch; unsupported firmwares are probed once then skipped ([#244](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/244)).

## [5.36.0] - 2026-10-02

### Added

- **RE813XE / RE700X:** `TplinkRE813XERouter` (alias `TplinkRe700XRouter`) for LuCI Wi-Fi extenders/APs (web-encrypted password). Capability probe (`ap_status` works, `status?form=all` does not); RE700X guest/`status_device` endpoints used when present. Registered before `TplinkC5400XRouter` ([#234](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/234), [#95](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/95)).

### Fixed

- **Deco:** `set_wifi` rejects unsupported networks (`IOT_*`, `HOST_MLO*`, `WIRED`, `UNKNOWN`) with `ClientException` instead of silently toggling the 2.4 GHz guest network ([#237](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/237)).
- **TL-SG108E:** `led_status()` / `set_led()` validate the `led` field (exact `0`/`1` or `"0"`/`"1"`) and raise `ClientError` on missing or malformed values instead of `bool(...)` coercion — e.g. quoted `"0"` no longer reads as On ([#238](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/238)).

## [5.35.1] - 2026-09-28

### Fixed

- **Deco:** `get_mesh_nodes()` refetches `device_list` on every call (cached list from `get_firmware()` froze backhaul metrics for pollers) and fills shared `MeshNode.status` from `group_status` so node trackers that expect EasyMesh's `connected` vocabulary work ([#236](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/236)).
- **Deco:** drop the `self.devices` instance cache; `reboot()` / `get_firmware()` / `get_mesh_nodes()` each take a fresh list from `_fetch_devices()`.

## [5.35.0] - 2026-09-22

### Added

- **C6U / SG:** `get_mesh_nodes()` returns EasyMesh nodes as `MeshNode` (topology via `parent_macaddr`, firmware-dependent `signal_level` bars, `support_reboot`); clients without the form raise `NotImplementedError` ([#218](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/218), [HA #212](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/212)).
- **C6U / SG:** `deviceTag: "mlo"` from `game_accelerator` maps to `Connection.HOST_MLO`; host/guest clients only present there (e.g. MLO / 6G) are counted in `wifi_clients_total` / `guest_clients_total`; `mlo_host_*_enable` fills `Status.wifi_mlo_*` ([#233](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/233)).
- **EX / EX920:** `TPLinkEXClientGCMOAEP` — AES-GCM session with RSA-OAEP (SHA-1) login signatures for firmwares whose `tpEncrypt.js` uses `encryptOAEP` (HA [#393](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/393)). Registered in the provider before `TPLinkEXClientGCM`. EX920 v1.0 added to the supported list.
- Added Archer GE800 v1.0 and Archer VR1600v v1 to supported list

### Fixed

- **EX:** `assert len(sign) == 256` rejected valid OAEP signatures (5×128 hex on a 512-bit key); assert now checks whole RSA-block multiples of `len(nn)`.
- **EX:** `req_act()` keeps one result slot per act (`None` when the reply has no `data`), so positional indexes stay stable when firmwares such as EX920 return success-without-data for WIFI / HOST / MEM / PROC; `get_status()` (mem/cpu stay `None`), VPN, reservations and LTE serving cells no longer `IndexError` ([HA #393](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/393)).

## [5.34.0] - 2026-09-16

### Added

- **EX:** IoT / 6G / MLO support — `CLIENT_TYPES` for `X_TP_LanConnType` 5–6/8–10, `Status` band enables (`iot_*`, `wifi_6g_*`, `wifi_mlo_*`), `Connection.HOST_MLO*`, and `set_wifi` via `ioTssidEnable` / `mloEnable`; unknown conn types map to `Connection.UNKNOWN` and still count ([#226](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/226), [HA #362](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/362)).
- **C6U / LuCI:** `set_ewan_connect(enable)` renews/releases the Ethernet WAN DHCP lease via `wan_ipv4_dynamic` (`operation=renew` / `release`); `Status.ewan_connected` from `conn_status` when `wan_ipv4_conntype` is `dhcp` ([#230](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/230)).
- **C80:** `set_ewan_connect(enable)` brings Ethernet WAN up/down via `wan -linkUp` / `wan -linkDown` (`code=0`); `Status.ewan_connected` from WAN block `status` (`None` if the field is absent) ([#227](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/227)).
- Added MR60X 2.0 to supported list

### Fixed

- **MR / VR:** `_merge_response` keeps values that contain `=` (e.g. SMS `content` with a URL query) by splitting each line on the first `=` only ([#231](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/231)).
- **TL-SG108E:** `get_status()` fills `lan_ipv4_addr` from IP settings (`ipStr` / `ip`); lookup is best-effort so a failed IP page does not break port aggregates ([#229](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/229)).
- **RE330 / C80:** when a router rejects an encrypted data body with `00006` (TL-WR844N and similar), retry the same request as plaintext and keep using plaintext for later calls; RE330 also falls back to DHCP-based status when device block `13` is absent ([#59](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/59)).

## [5.33.0] - 2026-09-08

### Added

- **MR / VR:** `set_ewan_connect(enable)` for Ethernet WAN DHCP renew/release; `Status.ewan_connected` from the main `WAN_IP_CONN` status fields (`connectionStatus`, `X_TP_IfName`) ([#224](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/224)).
- **C6U / SG:** `delete_ipv4_reservation(macaddr)` removes a DHCP reservation by MAC (`operation=remove` with router `key` + list `index`); complements `add_ipv4_reservation` ([#220](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/220)).

## [5.32.1] - 2026-09-02

### Fixed

- **C6U / IPv4 reservations:** `get_ipv4_reservations()` treats an empty decrypted object `{}` as no reservations instead of raising `ClientError` (Archer AX73 v2 fw 1.3.1) ([#216](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/216)).
- **C80 / SSL:** do not build an SSL context for HTTP hosts; build HTTPS contexts without `create_default_context()` so Home Assistant no longer logs blocking `load_default_certs` / `set_default_verify_paths` on client construction ([#217](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/217)).

## [5.32.0] - 2026-08-29

### Added

- **TL-SG108E:** `get_port_status()` returns typed per-port status (`PortStatus`): enabled/link, auto-negotiation, configured and negotiated speed/duplex, flow control, LAG membership, and TX/RX packet counters ([#206](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/206)).
- **VR1200v:** `backup_config()` downloads router settings as bytes; shared `ConfigBackupMixin` for the `/cgi/*.bin?` backup path API ([#211](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/211), [#122](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/122)).
- **XDR / R series:** `pppoe_connect()` / `pppoe_disconnect()` to reset flaky PPPoE WAN sessions (e.g. TL-XDR6010) ([#207](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/207), [#80](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/80)).
- **Provider:** info log when `TplinkRouterProvider.get_client()` selects a client after a successful `supports()` check ([#215](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/215)).
- **Docs:** TL-XDR6010 in the supported routers list; README entries for `pppoe_*`, `backup_config`, and `get_port_status` / `PortStatus`.

### Fixed

- **C6U / wifi:** `get_wifi()` no longer crashes when the firmware reports channel as `'auto'`; non-numeric channels map to `None` ([#202](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/202), [#201](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/issues/201)).
- **MR200 LTE:** `get_lte_status()` casts CGI string fields to `int` (and `total_statistics` via `int(float(...))`), so `network_type_info` / `sim_status_info` and arithmetic like `sig_level * 25` work correctly ([#214](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/pull/214)).
- **MR / EX SMS:** embedded `\n` / `\r` in SMS (and USSD on MR) no longer corrupt the act/JSON wire format; MR uses TP-Link `\x11`/`\x12` escaping with decode on read; EX uses `json.dumps` for text fields. Invalid newlines in phone numbers raise `ClientException` ([home-assistant-tplink-router#389](https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/389)).
