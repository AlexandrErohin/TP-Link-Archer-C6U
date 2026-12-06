"""Mercusys Halo mesh with the vxWorks-style ``?code=N`` login (e.g. Halo H50G fw 1.1.x).

The data API is the Deco one (``admin/device?form=device_list``, ``admin/client?form=client_list``,
``admin/wireless?form=wlan`` ...), so all parsing is inherited from TPLinkDecoClient. Only the
transport differs:

login (same handshake as the web UI, ``modules/login/localLogin/controllers.js``)
  1. ``POST /?code=2&asyn=1``        -> ``00007`` challenge; line 3 = key, line 4 = dictionary
  2. id = securityEncode(key, MD5(password), dictionary)   (C80 securityEncode)
  3. ``POST /?code=16&asyn=0`` ``enable``; then ``get`` -> RSA exponent, modulus, sequence
  4. ``POST /?code=7&asyn=0&id=<id>``  body RSA(password)          -> ``00000``
  5. ``POST /?code=16&asyn=0&id=<id>`` ``set RSA(k=<aes key>&i=<aes iv>)``

data
  ``POST /admin/<module>?form=<form>&id=<id>`` with body ``sign=<RSA(aes&s=seq+len)>&data=<AES(json)>``;
  the reply is AES-encrypted JSON ``{"error_code": 0, "result": {...}}``.
"""

from hashlib import md5
from json import loads, JSONDecodeError
from logging import Logger
from urllib.parse import quote

from requests import Session
from requests.exceptions import RequestException

from tplinkrouterc6u.client.c80 import TplinkC80Router
from tplinkrouterc6u.client.deco import TPLinkDecoClient
from tplinkrouterc6u.common.encryption import EncryptionWrapper
from tplinkrouterc6u.common.exception import ClientException, ClientError
from tplinkrouterc6u.common.package_enum import Connection


class TplinkHaloH50GRouter(TPLinkDecoClient):
    ROUTER_NAME = 'Mercusys Halo (code=7 login)'
    _CONTENT_TYPE = 'application/x-www-form-urlencoded; charset=UTF-8'
    # Served by the web UI; only this login flow hashes the password with MD5 before securityEncode.
    _LOGIN_SCRIPT = '/modules/login/localLogin/controllers.js'

    def __init__(self, host: str, password: str, username: str = 'admin', logger: Logger = None,
                 verify_ssl: bool = True, timeout: int = TPLinkDecoClient._DEFAULT_TIMEOUT) -> None:
        super().__init__(host, password, username, logger, verify_ssl, timeout)
        self._session = Session()
        if self._verify_ssl is False:
            self._session.verify = False
        self._aes = EncryptionWrapper()
        self._token = ''
        self._nn = ''
        self._ee = ''
        self._seq = 0

    def supports(self) -> bool:
        try:
            response = self._session.post(f'{self.host}/?code=2&asyn=1', timeout=self.timeout)
            lines = response.text.splitlines()
            if len(lines) < 5 or lines[0] != '00007':
                return False
            script = self._session.get(f'{self.host}{self._LOGIN_SCRIPT}', timeout=self.timeout)
            return (script.status_code == 200 and '?code=7' in script.text
                    and 'encrypt.MD5(' in script.text)
        except Exception:
            return False

    def _authorize_fresh(self) -> None:
        self._reset_session()
        self._aes = EncryptionWrapper()

        lines = self._code_request(2, 1, raise_for_status=False).text.splitlines()
        if len(lines) < 5:
            raise ClientException(f'{self.ROUTER_NAME} - unexpected login challenge')
        key, dictionary = lines[3], lines[4]
        password_hash = md5(self.password.encode()).hexdigest()
        self._token = quote(TplinkC80Router._encrypt_password(key, password_hash, dictionary), safe='!()*')

        self._code_request(16, 0, data='enable')
        lines = self._code_request(16, 0, data='get').text.splitlines()
        if len(lines) < 4 or lines[0] != '00000':
            raise ClientException(f'{self.ROUTER_NAME} - invalid response for RSA keys')
        self._ee, self._nn, self._seq = lines[1], lines[2], int(lines[3])

        response = self._code_request(7, 0, True, EncryptionWrapper.rsa_encrypt(self.password, self._nn, self._ee),
                                      raise_for_status=False)
        if not response.text.startswith('00000'):
            raise ClientException(f'{self.ROUTER_NAME} - login failed, check the local password '
                                  f'(HTTP {response.status_code})')

        aes_key = EncryptionWrapper.rsa_encrypt(self._aes._get_aes_string(), self._nn, self._ee)
        if not self._code_request(16, 0, True, f'set {aes_key}').text.startswith('00000'):
            raise ClientException(f'{self.ROUTER_NAME} - AES key exchange failed')
        self._logged = True

    def set_wifi(self, wifi: Connection, enable: bool) -> None:
        # admin/wireless?form=wlan answers any operation (write/set/update) with error_code 0 and the
        # unchanged config: the local web API is read-only for Wi-Fi, the app changes it over TMP.
        raise NotImplementedError(
            f'{self.ROUTER_NAME} - Wi-Fi can only be changed from the Mercusys app')

    def _reset_session(self) -> None:
        super()._reset_session()
        self._token = ''
        self._nn = ''
        self._ee = ''
        self._seq = 0

    def logout(self) -> None:
        if self._logged:
            try:
                self._request_with_reauth('admin/system?form=logout', '{"operation":"logout"}', True)
            except Exception:
                pass
        self._reset_session()

    def _request_with_reauth(self, path: str, data: str, ignore_response: bool = False,
                             ignore_errors: bool = False) -> dict | None:
        if not self._logged:
            self.authorize()
        try:
            return self._data_request(path, data, ignore_response, ignore_errors)
        except ClientError:
            # The Halo keeps one admin session; the app or web UI logging in evicts ours.
            self.authorize()
            return self._data_request(path, data, ignore_response, ignore_errors)

    def _data_request(self, path: str, data: str, ignore_response: bool, ignore_errors: bool) -> dict | None:
        encrypted = self._aes.aes_encrypt(data)
        body = f'sign={self._signature(len(encrypted))}&data={encrypted}'
        url = f'{self.host}/{path.lstrip("/")}&id={self._token}'
        try:
            response = self._session.post(url, data=body, timeout=self.timeout,
                                          headers={'Content-Type': self._CONTENT_TYPE})
        except RequestException as e:
            raise ClientException(f'{self.ROUTER_NAME} - {path} - network error: {e}') from e
        if response.status_code in (401, 403):
            self._logged = False
            raise ClientError(f'{self.ROUTER_NAME} - {path} - session rejected (HTTP {response.status_code})')
        if ignore_response:
            return None

        text = response.text.strip()
        try:
            text = text if text.startswith('{') else self._aes.aes_decrypt(text)
            payload = loads(text) if text else {}
        except (ValueError, JSONDecodeError) as e:
            raise ClientError(f'{self.ROUTER_NAME} - {path} - undecodable response') from e

        if not self._is_valid_response(payload):
            if ignore_errors:
                return payload
            raise ClientException(f'{self.ROUTER_NAME} - {path} - error response: {payload}')
        return payload.get(self._data_block, payload.get('data'))

    def _signature(self, data_len: int) -> str:
        text = f'{self._aes._get_aes_string()}&s={self._seq + data_len}'
        return ''.join(EncryptionWrapper.rsa_encrypt(text[pos:pos + 53], self._nn, self._ee)
                       for pos in range(0, len(text), 53))

    def _code_request(self, code: int, asyn: int, use_token: bool = False, data: str | None = None,
                      raise_for_status: bool = True):
        url = f'{self.host}/?code={code}&asyn={asyn}'
        if use_token:
            url += f'&id={self._token}'
        try:
            response = self._session.post(url, data=data, timeout=self.timeout)
        except RequestException as e:
            raise ClientException(f'{self.ROUTER_NAME} - network error: {e}') from e
        if raise_for_status and response.status_code != 200:
            raise ClientException(f'{self.ROUTER_NAME} - code={code} returned HTTP {response.status_code}')
        return response
