from unittest import main, TestCase
from ipaddress import IPv4Address
from macaddress import EUI48
from tplinkrouterc6u.common.dataclass import Firmware, Status, Device
from tplinkrouterc6u.common.dataclass import IPv4Status, IPv4Reservation, IPv4DHCPLease
from tplinkrouterc6u import Connection, ClientException
from tplinkrouterc6u.client.re330 import TplinkRE330Router


IPV4_STATUS_RESPONSE = ('00000\r\nid 1|1,0,0\r\noldAuthKey \r\nsetWzd 1\r\nmode 3\r\nlogLevel 3\r\nfastpath 1\r\n'
                        'mac 0 00-00-00-00-00-01\r\nmac 1 00-00-00-00-00-02\r\nauthKey keykeykey\r\nid 4|1,0,0\r\n'
                        'ip 2.2.2.2\r\nmask 255.255.255.0\r\ngateway 3.3.3.3\r\ndns 0 1.1.1.1\r\n'
                        'dns 1 8.8.8.8\r\nmode 0\r\nid 8|1,0,0\r\nmode 2\r\npoolStart 192.168.1.100\r\n'
                        'poolEnd 192.168.1.199\r\n'
                        'leaseTime 120\r\ndns 0 0.0.0.0\r\ndns 1 0.0.0.0\r\ngateway 0.0.0.0\r\nhostName \r\n'
                        'id 22|1,0,0\r\nenable 1\r\nwirelessWanNoUsed 0\r\nlinkMode 0\r\nlinkType 0\r\nid 23|1,0,0\r\n'
                        'ip 4.4.4.4\r\nmask 255.255.252.0\r\ngateway 5.5.5.5\r\ndns 0 1.1.1.1\r\ndns 1 8.8.8.8\r\n'
                        'status 1\r\ncode 0\r\nupTime 0\r\ninPkts 0\r\ninOctets 0\r\noutPkts 0\r\noutOctets 0\r\n'
                        'inRates 0\r\noutRates 0\r\ndualMode 0\r\ndualIp 0.0.0.0\r\ndualMask 0.0.0.0\r\n'
                        'dualGateway 0.0.0.0\r\ndualDns 0 0.0.0.0\r\ndualDns 1 0.0.0.0\r\ndualCode 0\r\ndualStatus 0')

STATUS_RESPONSE_TEXT = ('00000\r\nid 1|1,0,0\r\noldAuthKey \r\nsetWzd 1\r\nmode 3\r\nlogLevel 3\r\nfastpath 1\r\n'
                        'mac 0 00-00-00-00-00-01\r\nmac 1 00-00-00-00-00-02\r\nauthKey keykeykey\r\nid 4|1,0,0\r\n'
                        'ip 2.2.2.2\r\nmask 255.255.255.0\r\ngateway 3.3.3.3\r\ndns 0 1.1.1.1\r\ndns 1 8.8.8.8\r\n'
                        'mode 0\r\nid 23|1,0,0\r\nip 4.4.4.4\r\nmask 255.255.255.0\r\ngateway 5.5.5.5\r\n'
                        'dns 0 1.1.1.1\r\ndns 1 8.8.8.8\r\nstatus 1\r\ncode 0\r\nupTime 0\r\ninPkts 0\r\ninOctets 0\r\n'
                        'outPkts 0\r\noutOctets 0\r\ninRates 0\r\noutRates 0\r\ndualMode 0\r\ndualIp 0.0.0.0\r\n'
                        'dualMask 0.0.0.0\r\ndualGateway 0.0.0.0\r\ndualDns 0 0.0.0.0\r\ndualDns 1 0.0.0.0\r\n'
                        'dualCode 0\r\ndualStatus 0\r\nid 13|1,0,0\r\nip 0 10.10.10.10\r\nip 1 11.11.11.11\r\n'
                        'ip 2 0.0.0.0\r\nip 3 0.0.0.0\r\nip 4 0.0.0.0\r\nip 5 0.0.0.0\r\nmac 0 00-00-00-00-00-03\r\n'
                        'mac 1 00-00-00-00-00-04\r\nmac 2 00-00-00-00-00-00\r\nmac 3 00-00-00-00-00-00\r\n'
                        'mac 4 00-00-00-00-00-00\r\nmac 5 00-00-00-00-00-00\r\n'
                        'reserved 0 \r\nreserved 1 \r\nreserved 2 \r\nreserved 3 \r\nreserved 4 \r\nreserved 5 \r\n'
                        'bindEntry 0 0\r\nbindEntry 1 0\r\nbindEntry 2 0\r\nbindEntry 3 0\r\nbindEntry 4 0\r\n'
                        'bindEntry 5 0\r\nstaMgtEntry 0 0\r\nstaMgtEntry 1 0\r\nstaMgtEntry 2 0\r\nstaMgtEntry 3 0\r\n'
                        'staMgtEntry 4 0\r\nstaMgtEntry 5 0\r\ntype 0 3\r\ntype 1 1\r\ntype 2 0\r\ntype 3 0\r\n'
                        'type 4 0\r\ntype 5 0\r\nonline 0 1\r\nonline 1 1\r\nonline 2 0\r\nonline 3 0\r\nonline 4 0\r\n'
                        'online 5 0\r\nname 0 ANONYMOUS\r\nname 1 BANANA-12\r\nname 2 \r\nname 3 \r\nname 4 \r\n'
                        'name 5 \r\nDevType 0 OTHER\r\nDevType 1 OTHER\r\nDevType 2 \r\nDevType 3 \r\nDevType 4 \r\n'
                        'DevType 5 \r\nid 33|1,1,0\r\nuUnit 0\r\ncSsidPrefix \r\nuRadiusIp 0.0.0.0\r\n'
                        'uRadiusGKUpdateIntvl 0\r\nuPskGKUpdateIntvl 0\r\nuKeyLength 0 0\r\nuKeyLength 1 0\r\n'
                        'uKeyLength 2 0\r\nuKeyLength 3 0\r\ncKeyVal 0 \r\ncKeyVal 1 \r\ncKeyVal 2 \r\ncKeyVal 3 \r\n'
                        'uRadiusPort 1812\r\nuKeyType 1\r\nuDefaultKey 1\r\nbEnable 1\r\nbBcastSsid 1\r\n'
                        'cSsid SuperWifi\r\nbSecurityEnable 1\r\nuAuthType 3\r\nuWEPSecOpt 3\r\nuRadiusSecOpt 3\r\n'
                        'uPSKSecOpt 2\r\nuRadiusEncryptType 4\r\nuPSKEncryptType 3\r\ncRadiusSecret \r\n'
                        'cPskSecret YouThoughtIdForgetMyKey?\r\nbSecCheck 0\r\nbEnabled 1\r\nbPinEnabled 0\r\n'
                        'cUsrPIN 11100111\r\nbConfigured 0\r\nbIsLocked 0\r\nid 33|2,1,0\r\nuUnit 0\r\ncSsidPrefix \r\n'
                        'uRadiusIp 0.0.0.0\r\nuRadiusGKUpdateIntvl 0\r\nuPskGKUpdateIntvl 0\r\nuKeyLength 0 0\r\n'
                        'uKeyLength 1 0\r\nuKeyLength 2 0\r\nuKeyLength 3 0\r\ncKeyVal 0 \r\ncKeyVal 1 \r\n'
                        'cKeyVal 2 \r\ncKeyVal 3 \r\nuRadiusPort 1812\r\nuKeyType 1\r\nuDefaultKey 1\r\nbEnable 1\r\n'
                        'bBcastSsid 1\r\ncSsid SuperWifi\r\nbSecurityEnable 1\r\nuAuthType 3\r\nuWEPSecOpt 3\r\n'
                        'uRadiusSecOpt 3\r\nuPSKSecOpt 2\r\nuRadiusEncryptType 4\r\nuPSKEncryptType 3\r\n'
                        'cRadiusSecret \r\ncPskSecret YouThoughtIdForgetMyKey?\r\nbSecCheck 0\r\n'
                        'bEnabled 1\r\nbPinEnabled 0\r\ncUsrPIN 11100111\r\nbConfigured 0\r\nbIsLocked 0')


class ResponseMock():
    def __init__(self, text, status_code=0):
        self.text = text
        self.status_code = status_code


class TplinkRE330RouterTest(TplinkRE330Router):
    response = ''

    def _init_session(self) -> None:
        pass

    def request(self, code: int, asyn: int, use_token: bool = False, data: str = None) -> dict | None:

        if code == 2 and (asyn == 0 or asyn == 1):
            if use_token is False:
                if data == '50|1,0,0':
                    return ResponseMock(self.response, 200)
                else:
                    return ResponseMock('blabla\r\nblabla\r\nblabla\r\nauthinfo1\r\nauthinfo2')
            elif use_token is True:
                return ResponseMock(self.response)
        if code == 1 and asyn == 0 and use_token is True:
            return ResponseMock(self.response if self.response else '00000')
        if code == 7 and asyn == 1:
            if use_token is False:
                return ResponseMock('00007\r\n00004\r\n00002\r\n'
                                    'BC97577E65233B3E1137C61091D64176C334E52AD78FFBDDABC826B685435E'
                                    '9D3DE83FE70C2AC62D6B13BD8EADA10B5623F9354DA0E99636A4F5519CA2DC2DC3\r\n'
                                    '12345656\r\n00000')
            elif use_token is True:
                return ResponseMock('00000')
        elif code == 16 and asyn == 0:
            if use_token is False:
                return ResponseMock('00000\r\n010001\r\nBC97577E65233B3E1137C61091D64176C334E52AD78FFBDDABC826B685435E'
                                    '9D3DE83FE70C2AC62D6B13BD8EADA10B5623F9354DA0E99636A4F5519CA2DC2DC3\r\n12345656')
            elif use_token is True:
                return ResponseMock('00000')
        elif code == 7 and asyn == 0:
            return ResponseMock('00000')
        if code == 0 and asyn == 0 and use_token is True:
            # Plain-instruction channel (EasyMesh instructions, get_repeater_status)
            return ResponseMock(self.response if self.response else '00000')

        raise ClientException()

    def set_encrypted_response(self, response_text) -> None:
        self.response = self._encrypt_body(response_text).split('data=')[1]


class TestTPLinkClient(TestCase):

    def test_supports(self) -> None:
        response = ('00000\r\nid 50|1,0,0\r\ncurrentLanguage\r\n'
                    'languageList bg_BG,cs_CZ,de_DE,en_US,es_ES,es_LA,fr_FR,hu_HU,it_IT,ja_JP,ko_KR,nl_NL,pl_PL,pt_BR,'
                    'pt_PT,ro_RO,ru_RU,sk_SK,tr_TR,uk_UA,vi_VN,zh_TW\r\nsetByUser 0')

        client = TplinkRE330RouterTest('', '')
        client.response = response
        supports = client.supports()
        self.assertTrue(supports)

    def test_authorize(self) -> None:
        client = TplinkRE330RouterTest('', '')
        client.authorize()

        encryption = client._encryption
        self.assertEqual(encryption.ee_rsa, '010001')
        self.assertEqual(encryption.nn_rsa, 'BC97577E65233B3E1137C61091D64176C334E52AD78FFBDDABC826B685435E9D3DE83FE70C'
                                            '2AC62D6B13BD8EADA10B5623F9354DA0E99636A4F5519CA2DC2DC3')
        self.assertEqual(encryption.seq, '12345656')

    def test_get_firmware(self) -> None:
        response = ('00000\r\nid 0|1,0,0\r\nfullName TP-Link%20Wireless%20Extender%20RE330\r\nfacturer TP-Link\r\n'
                    'modelName RE330\r\nmodelVer 1\r\nsoftVer 1.0.23%20Build%20230418%20Rel.60395n\r\n'
                    'hardVer %20RE330%201.0\r\nprodId 0x3300001\r\ncloudShouldActive 1\r\ncountryId 0x0\r\n'
                    'specialId 0x5545\r\ncountryCode 0x4544\r\nmainVer 0x5a010017\r\nminorVer 0x1\r\noemId 0x1\r\n'
                    'deviceId 8002A1F018FA0C879DB62FA981FB0D1D231D490F\r\n'
                    'hardwareId 5E055ADC85F0800C6C3044E5A3180E2A\r\nfirmwareId FFFFFFFFFFFFFFFFFFFF033001004555\r\n'
                    'oem_id B30DDAF6C31C08B9C50A48B0B9168003\r\nfacturerType 0')

        client = TplinkRE330RouterTest('', '')
        client.authorize()

        client.set_encrypted_response(response)

        firmware = client.get_firmware()

        self.assertIsInstance(firmware, Firmware)
        self.assertEqual(firmware.hardware_version, ' RE330 1.0')
        self.assertEqual(firmware.model, 'RE330')
        self.assertEqual(firmware.firmware_version, '1.0.23 Build 230418 Rel.60395n')

    def test_get_ipv4_status(self) -> None:

        client = TplinkRE330RouterTest('', '')
        client.authorize()

        client.set_encrypted_response(IPV4_STATUS_RESPONSE)

        ipv4_status: IPv4Status = client.get_ipv4_status()

        self.assertIsInstance(ipv4_status, IPv4Status)
        self.assertEqual(ipv4_status.wan_macaddress, EUI48('00-00-00-00-00-02'))
        self.assertEqual(ipv4_status._wan_ipv4_ipaddr, IPv4Address('4.4.4.4'))
        self.assertEqual(ipv4_status._wan_ipv4_gateway, IPv4Address('5.5.5.5'))
        self.assertEqual(ipv4_status._wan_ipv4_conntype, 'Dynamic IP')
        self.assertEqual(ipv4_status._wan_ipv4_netmask, IPv4Address('255.255.252.0'))
        self.assertEqual(ipv4_status._wan_ipv4_pridns, IPv4Address('1.1.1.1'))
        self.assertEqual(ipv4_status._wan_ipv4_snddns, IPv4Address('8.8.8.8'))
        self.assertEqual(ipv4_status._lan_macaddr, EUI48('00-00-00-00-00-01'))
        self.assertEqual(ipv4_status._lan_ipv4_ipaddr, IPv4Address('2.2.2.2'))
        self.assertEqual(ipv4_status.lan_ipv4_dhcp_enable, False)
        self.assertEqual(ipv4_status._lan_ipv4_netmask, IPv4Address('255.255.255.0'))

    def test_get_ipv4_reservations(self) -> None:
        response = ('00000\r\nid 12|1,0,0\r\nip 0 192.168.0.112\r\nip 1 0.0.0.0\r\nmac 0 00-00-00-00-00-00\r\n'
                    'mac 1 00-00-00-00-00-01\r\nreserved 0\r\nreserved 1\r\nbindEntry 0 0\r\nbindEntry 1 0\r\n'
                    'staMgtEntry 0 0\r\nstaMgtEntry 1 1\r\nname 0 Galaxy-S21\r\nname 1 Camera\r\nreserved_name 0\r\n'
                    'reserved_name 1\r\nblocked 0 0\r\nblocked 1 0\r\nupLimit 0 0\r\nupLimit 1 0\r\ndownLimit 0 0'
                    '\r\ndownLimit 1 0\r\nqosEntry 0 0\r\nqosEntry 1 0\r\npriTime 0 0\r\npriTime 1 0\r\n'
                    'dhcpsEntry 0 1\r\ndhcpsEntry 1 0\r\ndhcpsEnable 0 1\r\ndhcpsEnable 1 0\r\nslEnable 0 0\r\n'
                    'slEnable 1 0\r\nstart 0 0\r\nstart 1 0\r\nend 0 0\r\nend 1 0\r\nday 0 0\r\nday 1 0\r\n'
                    'startMin 0 0\r\nstartMin 1 0\r\nendMin 0 0\r\nendMin 1 0\r\ndevType 0 0\r\ndevType 1 0\r\n'
                    'reserved2 0 0\r\nreserved2 1 0\r\ndisable 1')

        client = TplinkRE330RouterTest('', '')
        client.authorize()

        client.set_encrypted_response(response)

        ipv4_reservations: list[IPv4Reservation] = client.get_ipv4_reservations()
        ipv4_reservation: IPv4Reservation = ipv4_reservations[0]

        self.assertIsInstance(ipv4_reservation, IPv4Reservation)
        self.assertEqual(ipv4_reservation.macaddress, EUI48('00-00-00-00-00-00'))
        self.assertEqual(ipv4_reservation.ipaddress, IPv4Address('192.168.0.112'))
        self.assertEqual(ipv4_reservation.hostname, 'Galaxy-S21')
        self.assertEqual(ipv4_reservation.enabled, True)

    def test_get_dhcp_leases(self) -> None:
        response = ('00000\r\nid 9|1,0,0\r\nhostName 0 Galaxy-S21\r\nhostName 1 iPhone\r\nhostName 2 PC\r\n'
                    'hostName 3 Laptop\r\nmac 0 00-00-00-00-00-00\r\nmac 1 00-00-00-00-00-01\r\n'
                    'mac 2 00-00-00-00-00-02\r\nmac 3 00-00-00-00-00-03\r\nreserved 0\r\nreserved 1'
                    '\r\nreserved 2\r\nreserved 3\r\nstate 0 5\r\nstate 1 5\r\nstate 2 5\r\nstate 3 5'
                    '\r\nip 0 192.168.0.112\r\nip 1 192.168.0.101\r\nip 2 192.168.0.245\r\nip 3 192.168.0.186'
                    '\r\nexpires 0 4294967295\r\nexpires 1 3669\r\nexpires 2 4025\r\nexpires 3 4202')

        client = TplinkRE330RouterTest('', '')
        client.authorize()

        client.set_encrypted_response(response)

        dhcp_leases: list[IPv4DHCPLease] = client.get_dhcp_leases()

        self.assertIsInstance(dhcp_leases[0], IPv4DHCPLease)
        self.assertEqual(dhcp_leases[0].macaddress, EUI48('00-00-00-00-00-00'))
        self.assertEqual(dhcp_leases[0].ipaddress, IPv4Address('192.168.0.112'))
        self.assertEqual(dhcp_leases[0].hostname, 'Galaxy-S21')
        self.assertEqual(dhcp_leases[0].lease_time, 'expires 4294967295')

        self.assertIsInstance(dhcp_leases[1], IPv4DHCPLease)
        self.assertEqual(dhcp_leases[1].macaddress, EUI48('00-00-00-00-00-01'))
        self.assertEqual(dhcp_leases[1].ipaddress, IPv4Address('192.168.0.101'))
        self.assertEqual(dhcp_leases[1].hostname, 'iPhone')
        self.assertEqual(dhcp_leases[1].lease_time, 'expires 3669')

    def test_get_status(self) -> None:
        client = TplinkRE330RouterTest('', '')
        client.authorize()

        client.set_encrypted_response(STATUS_RESPONSE_TEXT)
        status = client.get_status()

        self.assertIsInstance(status, Status)
        self.assertEqual(status.wan_macaddr, '00-00-00-00-00-02')
        self.assertIsInstance(status.wan_macaddress, EUI48)
        self.assertEqual(status.lan_macaddr, '00-00-00-00-00-01')
        self.assertIsInstance(status.lan_macaddress, EUI48)
        self.assertEqual(status.wan_ipv4_addr, '4.4.4.4')
        self.assertIsInstance(status.lan_ipv4_address, IPv4Address)
        self.assertEqual(status.lan_ipv4_addr, '2.2.2.2')
        self.assertEqual(status.wan_ipv4_gateway, '5.5.5.5')
        self.assertIsInstance(status.wan_ipv4_address, IPv4Address)
        self.assertEqual(status.wired_total, 0)
        self.assertEqual(status.wifi_clients_total, 2)
        self.assertEqual(status.guest_clients_total, 0)
        self.assertEqual(status.clients_total, 2)
        self.assertEqual(status.iot_clients_total, 0)
        self.assertFalse(status.guest_2g_enable)
        self.assertFalse(status.guest_5g_enable)
        self.assertFalse(status.iot_2g_enable)
        self.assertFalse(status.iot_5g_enable)
        self.assertTrue(status.wifi_2g_enable)
        self.assertTrue(status.wifi_5g_enable)
        self.assertEqual(status.wan_ipv4_uptime, 0)
        self.assertEqual(status.mem_usage, None)
        self.assertEqual(status.cpu_usage, None)
        self.assertEqual(len(status.devices), 2)

        device = status.devices[0]
        self.assertIsInstance(device, Device)
        self.assertEqual(device.type, Connection.HOST_5G)
        self.assertEqual(device.macaddr, '00-00-00-00-00-03')
        self.assertIsInstance(device.macaddress, EUI48)
        self.assertEqual(device.ipaddr, '10.10.10.10')
        self.assertIsInstance(device.ipaddress, IPv4Address)
        self.assertEqual(device.hostname, 'ANONYMOUS')
        self.assertEqual(device.up_speed, 0)
        self.assertEqual(device.down_speed, 0)
        self.assertEqual(device.active, True)

        device = status.devices[1]
        self.assertIsInstance(device, Device)
        self.assertEqual(device.type, Connection.HOST_2G)
        self.assertEqual(device.macaddr, '00-00-00-00-00-04')
        self.assertIsInstance(device.macaddress, EUI48)
        self.assertEqual(device.ipaddr, '11.11.11.11')
        self.assertIsInstance(device.ipaddress, IPv4Address)
        self.assertEqual(device.hostname, 'BANANA-12')
        self.assertEqual(device.up_speed, 0)
        self.assertEqual(device.down_speed, 0)
        self.assertEqual(device.active, True)

    def test_get_led_status(self) -> None:
        client = TplinkRE330RouterTest('', '')
        client.authorize()

        client.set_encrypted_response('00000\r\nid 112|1,0,0\r\nenable 1')
        led_status = client.get_led_status()
        self.assertEqual(led_status, True)

        client.set_encrypted_response('00000\r\nid 112|1,0,0\r\nenable 0')
        led_status = client.get_led_status()
        self.assertEqual(led_status, False)

    def test_get_firmware_falls_back_to_plaintext_on_00006(self) -> None:
        # Real WR844N response from #59: encrypted body → 00006; plain body → firmware block.
        firmware_plain = (
            '00000\r\nid 0|1,0,0\r\nfullName 300Mbps%20Wi-Fi%20Router\r\nfacturer TP-Link\r\n'
            'modelName TL-WR844N\r\nmodelVer 1.0\r\n'
            'softVer 1.15.20%20Build%20260611%20Rel.30987n(4555)\r\n'
            'hardVer TL-WR844N%201.0\r\nprodId 0x8440001\r\n'
        )

        class PlainFallbackClient(TplinkRE330RouterTest):
            def request(self, code: int, asyn: int, use_token: bool = False, data: str = None):
                if code == 2 and asyn == 1 and use_token:
                    if isinstance(data, str) and data.startswith('sign='):
                        return ResponseMock('00006\r\n')
                    if data == '0|1,0,0':
                        return ResponseMock(firmware_plain)
                return super().request(code, asyn, use_token, data)

        client = PlainFallbackClient('', '')
        client.authorize()
        self.assertFalse(client._plain_data)

        firmware = client.get_firmware()

        self.assertTrue(client._plain_data)
        self.assertEqual(firmware.model, 'TL-WR844N')
        self.assertEqual(firmware.hardware_version, 'TL-WR844N 1.0')
        self.assertEqual(firmware.firmware_version, '1.15.20 Build 260611 Rel.30987n(4555)')

    def test_get_status_without_wifi_via_dhcp_block(self) -> None:
        status_plain = (
            '00000\r\nid 1|1,0,0\r\nauthKey token\r\nreserved\r\nsetWzd 1\r\nmode 4\r\n'
            'mac 0 40-ae-30-af-c8-72\r\nmac 1 40-ae-30-af-c8-73\r\nwanMacType 0\r\n'
            'id 4|1,0,0\r\nip 192.168.2.1\r\nmask 255.255.255.0\r\nmode 0\r\n'
            'smartIp 0\r\ngateway 0.0.0.0\r\n'
            'id 9|1,0,0\r\nhostName 0 LGwebOSTV\r\nhostName 1 Kaspars\r\n'
            'hostName 2 Redmi-Note-13-Pro-5G\r\nhostName 3\r\n'
            'mac 0 60-75-6c-a1-4a-82\r\nmac 1 70-08-10-0b-c6-24\r\n'
            'mac 2 d6-02-54-6b-67-c4\r\nmac 3 00-00-00-00-00-00\r\n'
            'ip 0 192.168.2.100\r\nip 1 192.168.2.101\r\nip 2 192.168.2.102\r\nip 3 0.0.0.0\r\n'
            'state 0 5\r\nstate 1 5\r\nstate 2 5\r\nstate 3 0\r\n'
            'expires 0 4979\r\nexpires 1 5514\r\nexpires 2 6296\r\nexpires 3 0\r\n'
            'id 0|1,0,0\r\nmodelName TL-WR844N\r\nhardVer TL-WR844N%201.0'
        )

        class NoWifiClient(TplinkRE330RouterTest):
            def request(self, code: int, asyn: int, use_token: bool = False, data: str = None):
                if code == 2 and asyn == 1 and use_token:
                    if isinstance(data, str) and data.startswith('sign='):
                        return ResponseMock('00006\r\n')
                    return ResponseMock(status_plain)
                return super().request(code, asyn, use_token, data)

        client = NoWifiClient('http://192.168.0.68', '')
        client.authorize()

        status = client.get_status()

        self.assertTrue(client._plain_data)
        self.assertFalse(client._wifi_request)
        self.assertEqual(status.lan_macaddr, '40-AE-30-AF-C8-72')
        self.assertEqual(status.wan_macaddr, '40-AE-30-AF-C8-73')
        self.assertEqual(status.lan_ipv4_addr, '192.168.2.1')
        self.assertEqual(status.wan_ipv4_addr, '192.168.0.68')
        self.assertEqual(status.conn_type, 'Router/AP')
        self.assertEqual(status.clients_total, 3)
        self.assertEqual(status.devices[0].hostname, 'LGwebOSTV')
        self.assertEqual(status.devices[0].ipaddr, '192.168.2.100')

    HOST_NETWORK_BLOCKS = (
        '00000\r\nid 32|1,0,0\r\nuChannel 3\r\nbBridgeEnabled 1\r\n'
        'cBridgedSsid My%20Home%20WiFi\r\ncBridgedBssid 03-00-00-00-00-11\r\n'
        'uSecurityType 4\r\nuNodeId 1001\r\nbSupportEasymesh 1\r\n'
        'id 32|2,0,0\r\nuChannel 153\r\nbBridgeEnabled 1\r\n'
        'cBridgedSsid My%20Home%20WiFi\r\ncBridgedBssid 03-00-00-00-00-12\r\n'
        'uSecurityType 4\r\nuNodeId 1001\r\nbSupportEasymesh 1'
    )

    def _repeater_client(self, responses: dict, calls: list | None = None) -> object:
        class Client(TplinkRE330RouterTest):
            # get_repeater_status() sends each instruction on the code=0 channel;
            # route them by instruction text like the real firmware does.
            responses_dict = responses

            def _post_data(self, text: str, code: int = 2, asyn: int = 1) -> str:
                if calls is not None:
                    calls.append(text)
                return self.responses_dict.get(text, '00009')

        client = Client('', '')
        client.authorize()
        return client

    def test_get_repeater_status(self) -> None:
        # Live capture, RE300 2.0 fw 1.0.50 Build 250916 / RE315 1.0 fw 1.0.50:
        # connected, wireless backhaul. SSID has a space (percent-encoded).
        client = self._repeater_client({
            'wlan emesh get meshEnable': '00000\r\nenable 1',
            'wlan emesh get status': '00000\r\nstatus 1\r\ntype 1',
            'wlan getRootApRssi 2g': '00000\r\n56',
            'wlan getRootApRssi 5g': '00000\r\n48',
            'main lan -gwlinkstatus': '00000\r\n1',
            'wlan getWirelessMac 2g': '00000\r\n02-00-00-00-20-51',
            'wlan getWirelessMac 5g': '00000\r\n02-00-00-00-20-52',
            'wlan channel 2g': '00000\r\n3',
            'wlan channel 5g': '00000\r\n153',
            'wlan emesh get frontNodeInfo': '00000\r\nip 0.0.0.0\r\nmac 00-00-00-00-00-00',
            '32|1,0,0#32|2,0,0': self.HOST_NETWORK_BLOCKS,
        })

        status = client.get_repeater_status()

        self.assertTrue(status.mesh_enable)
        self.assertEqual(status.mesh_sync_status, '1')
        self.assertEqual(status.backhaul_type, 'wireless')
        self.assertEqual(status.rssi_2g, -56)
        self.assertEqual(status.rssi_5g, -48)
        self.assertEqual(status.internet_status, 'connected')
        # Uplink identity, as reported by the firmware (web UI: router icon).
        self.assertEqual(status.ssid_2g, 'My Home WiFi')
        self.assertEqual(status.ssid_5g, 'My Home WiFi')
        self.assertEqual(status.bssid_2g, '03-00-00-00-00-11')
        self.assertEqual(status.bssid_5g, '03-00-00-00-00-12')
        self.assertEqual(status.bssid_5g_macaddress, EUI48('03-00-00-00-00-12'))
        self.assertEqual(status.upstream_node_id, 1001)
        self.assertEqual(status.radio_mac_2g, '02-00-00-00-20-51')
        self.assertEqual(status.radio_mac_5g, '02-00-00-00-20-52')
        self.assertEqual(status.channel_2g, 3)
        self.assertEqual(status.channel_5g, 153)
        # Wireless backhaul: no front (wired upstream) node.
        self.assertIsNone(status.front_node_ip)
        self.assertIsNone(status.front_node_mac)
        # Fields this firmware family does not report stay None.
        self.assertIsNone(status.connection_2g)
        self.assertIsNone(status.connection_5g)
        self.assertIsNone(status.rx_rate_2g)
        self.assertIsNone(status.tx_rate_5g)
        self.assertTrue(client._wlan_emesh)
        self.assertTrue(client._repeater_status)

    def test_get_repeater_status_wired_backhaul(self) -> None:
        client = self._repeater_client({
            'wlan emesh get meshEnable': '00000\r\nenable 1',
            'wlan emesh get status': '00000\r\nstatus 1\r\ntype 2',
            'wlan getRootApRssi 2g': '00000\r\n0',
            'wlan getRootApRssi 5g': '00000\r\n0',
            'main lan -gwlinkstatus': '00000\r\n1',
            'wlan getWirelessMac 2g': '00000\r\n02-00-00-00-20-51',
            'wlan getWirelessMac 5g': '00000\r\n02-00-00-00-20-52',
            'wlan channel 2g': '00000\r\n3',
            'wlan channel 5g': '00000\r\n153',
            'wlan emesh get frontNodeInfo': '00000\r\nip 192.168.0.1\r\nmac 02-00-00-00-00-01',
            '32|1,0,0#32|2,0,0': '00000\r\nid 32|1,0,0\r\nid 32|2,0,0',
        })

        status = client.get_repeater_status()

        self.assertEqual(status.backhaul_type, 'wired')
        self.assertEqual(status.mesh_sync_status, '1')
        # Wired backhaul: the front (upstream) node is reported.
        self.assertEqual(status.front_node_ip, '192.168.0.1')
        self.assertEqual(status.front_node_mac, '02-00-00-00-00-01')
        # Wireless-only readings are empty (firmware 0 → None, not 0 dBm).
        self.assertIsNone(status.rssi_2g)
        self.assertIsNone(status.rssi_5g)
        self.assertEqual(status.internet_status, 'connected')

    def test_get_repeater_status_older_firmware(self) -> None:
        # RE315 1.0 fw 1.0.10 Build 220531: 'wlan emesh' instructions answer
        # a bare error code, only the RSSI / gateway / radio instructions exist.
        calls: list[str] = []
        client = self._repeater_client({
            'wlan getRootApRssi 2g': '00000\r\n62',
            'wlan getRootApRssi 5g': '00000\r\n52',
            'main lan -gwlinkstatus': '00000\r\n1',
            'wlan getWirelessMac 2g': '00000\r\n02-00-00-00-20-61',
            'wlan getWirelessMac 5g': '00000\r\n02-00-00-00-20-62',
            'wlan channel 2g': '00000\r\n3',
            'wlan channel 5g': '00000\r\n153',
            '32|1,0,0#32|2,0,0': (
                '00000\r\nid 32|1,0,0\r\nuChannel 0\r\nbBridgeEnabled 1\r\n'
                'cBridgedSsid example-home\r\ncBridgedBssid 03-00-00-00-10-21\r\n'
                'uSecurityType 4\r\nuNodeId 1002\r\n'
                'id 32|2,0,0\r\nuChannel 0\r\nbBridgeEnabled 1\r\n'
                'cBridgedSsid example-home\r\ncBridgedBssid 03-00-00-00-10-22\r\n'
                'uSecurityType 4\r\nuNodeId 1002'
            ),
        }, calls=calls)

        status = client.get_repeater_status()

        self.assertIsNone(status.mesh_enable)
        self.assertIsNone(status.mesh_sync_status)
        self.assertIsNone(status.backhaul_type)
        self.assertEqual(status.rssi_2g, -62)
        self.assertEqual(status.rssi_5g, -52)
        self.assertEqual(status.internet_status, 'connected')
        self.assertEqual(status.radio_mac_2g, '02-00-00-00-20-61')
        self.assertEqual(status.channel_5g, 153)
        # Uplink identity is reported by this firmware too (block 32).
        self.assertEqual(status.upstream_node_id, 1002)
        self.assertEqual(status.bssid_2g, '03-00-00-00-10-21')
        self.assertIsNone(status.front_node_ip)
        self.assertFalse(client._wlan_emesh)
        self.assertTrue(client._repeater_status)

        calls.clear()
        client.get_repeater_status()
        self.assertTrue(all(not text.startswith('wlan emesh') for text in calls))
        self.assertTrue(any('getRootApRssi' in text for text in calls))

    def test_get_repeater_status_missing_radio_mac_stays_none(self) -> None:
        client = self._repeater_client({
            'wlan emesh get meshEnable': '00000\r\nenable 1',
            'wlan emesh get status': '00000\r\nstatus 1\r\ntype 1',
            'wlan getRootApRssi 2g': '00000\r\n40',
            'wlan getRootApRssi 5g': '00000\r\n40',
            'main lan -gwlinkstatus': '00000\r\n1',
            'wlan channel 2g': '00000\r\n1',
            'wlan channel 5g': '00000\r\n36',
            'wlan emesh get frontNodeInfo': '00000\r\nip 0.0.0.0\r\nmac 00-00-00-00-00-00',
            '32|1,0,0#32|2,0,0': '00000\r\nid 32|1,0,0\r\nid 32|2,0,0',
        })

        status = client.get_repeater_status()
        self.assertIsNone(status.radio_mac_2g)
        self.assertIsNone(status.radio_mac_5g)

    def test_get_repeater_status_unsupported_latches(self) -> None:
        # WR844N / units without repeater instructions: every answer is a bare error.
        calls: list[str] = []
        client = self._repeater_client({}, calls=calls)

        status = client.get_repeater_status()
        self.assertIsNone(status.mesh_enable)
        self.assertIsNone(status.rssi_2g)
        self.assertIsNone(status.radio_mac_2g)
        self.assertFalse(client._wlan_emesh)
        self.assertFalse(client._repeater_status)
        first_poll = len(calls)

        client.get_repeater_status()
        self.assertEqual(len(calls), first_poll)


class TestTplinkRE330RouterSslContext(TestCase):

    def test_http_host_does_not_mount_legacy_adapter(self) -> None:
        from requests.adapters import HTTPAdapter
        from tplinkrouterc6u.common.tls import LegacyHTTPSAdapter

        client = TplinkRE330Router('http://192.168.0.1', 'password', verify_ssl=True)
        self.assertIs(client._session.verify, True)
        adapter = client._session.get_adapter('https://192.168.0.1')
        self.assertIsInstance(adapter, HTTPAdapter)
        self.assertNotIsInstance(adapter, LegacyHTTPSAdapter)

    def test_http_host_respects_verify_ssl_false(self) -> None:
        client = TplinkRE330Router('http://192.168.0.1', 'password', verify_ssl=False)
        self.assertIs(client._session.verify, False)

    def test_https_host_mounts_legacy_renegotiation(self) -> None:
        import ssl

        from tplinkrouterc6u.common.tls import LegacyHTTPSAdapter

        client = TplinkRE330Router('https://192.168.0.1', 'password', verify_ssl=False)
        self.assertIs(client._session.verify, False)
        adapter = client._session.get_adapter('https://192.168.0.1')
        self.assertIsInstance(adapter, LegacyHTTPSAdapter)
        if hasattr(ssl, 'OP_LEGACY_SERVER_CONNECT'):
            self.assertTrue(adapter.ssl_context.options & ssl.OP_LEGACY_SERVER_CONNECT)
        self.assertEqual(adapter.ssl_context.verify_mode, ssl.CERT_NONE)

    def test_https_request_does_not_raise_typeerror(self) -> None:
        from unittest.mock import Mock

        client = TplinkRE330Router(
            'https://127.0.0.1:1', 'password', logger=Mock(), verify_ssl=False, timeout=1)
        with self.assertRaises(ClientException) as ctx:
            client.request(2, 0, data='50|1,0,0')
        self.assertNotIn('SSLContext', str(ctx.exception))
        self.assertIn('Network error', str(ctx.exception))


if __name__ == '__main__':
    main()
