"""
TP-Link router client for the SG encryption scheme (SHA256 + OAEP + HMAC).

Many of these firmwares advertise SG_L1_S2 / CE_RED in device_config
(e.g. Archer BE3600), but some regional builds use the same crypto without
those labels (e.g. Archer BE600 US). supports() therefore tries a real login
rather than requiring a certification string.

Scheme details:
  1. SHA256 hash instead of MD5 for authentication
  2. PKCS1-OAEP RSA padding for login signature encryption
  3. HMAC-SHA256 for non-login request signatures
  4. Dynamic hash replacement: SHA256(encrypted_data) per request

Fixes: https://github.com/AlexandrErohin/home-assistant-tplink-router/issues/220
"""

import hmac
import json
from re import search
from hashlib import sha256
from base64 import b64encode, b64decode
from random import randint
from secrets import token_urlsafe
from logging import Logger
from urllib.parse import quote, parse_qsl, urlencode

from Crypto.PublicKey.RSA import construct
from Crypto.Cipher import PKCS1_OAEP, PKCS1_v1_5, AES
from Crypto.Util.Padding import pad, unpad
from binascii import hexlify
from requests import post

from tplinkrouterc6u.client.c6u import TplinkBaseRouter
from tplinkrouterc6u.common.exception import ClientException, ClientError, SessionExpired

# These labels also appear on encrypted SG firmwares whose login still succeeds;
# a certification match alone must not switch the client to plaintext.
SG_CERTIFICATIONS = ['SG CLS L1 STAGE2', 'EU CE RED']

SIGNATURE_OFFSET = 53
AES_KEY_LEN = 16
# BE-series write handlers expect a form dict. Read encoding leaves '/' in the
# Base64 ciphertext. insert/remove/reboot used to take that path because only
# write/save/update counted as writes.
_READ_OPERATIONS = frozenset(('read', 'load', 'list', 'loadDevice'))


class TplinkRouterSG(TplinkBaseRouter):
    """
    Client for TP-Link routers with SG_L1_S2 / CE_RED certification.

    These routers use SHA256 + OAEP + HMAC-SHA256 instead of the standard
    MD5 + PKCS1_v1_5 + RSA encryption scheme.

    A GDPR firmware (Archer AX72 v1.0 1.4.5) rejects that envelope over HTTPS
    with ``no such callback``. After that rejection and a matching
    certification, later logins and requests on this instance use a plain
    form body. HTTP stays encrypted.
    """

    def __init__(self, host: str, password: str, username: str = 'admin',
                 logger: Logger = None, verify_ssl: bool = True,
                 timeout: int = 30) -> None:
        super().__init__(host, password, username, logger, verify_ssl, timeout)
        self._aes_key = ''
        self._aes_iv = ''
        self._hash = ''
        self._seq = 0
        self._nn = ''
        self._ee = ''
        self._pwdNN = ''
        self._pwdEE = ''
        self._data_block = 'data'
        # GDPR firmwares over HTTPS reject sign/data and expect a plain form
        # body. Latched for the life of this client after one such rejection.
        self._plain_body = False
        self._json_reservations = False

    def supports(self) -> bool:
        """Check if this router uses the SG encryption scheme.

        Certification strings (SG CLS L1 STAGE2 / EU CE RED) are a strong
        positive hint for passive discovery, but some firmwares use the same
        crypto without those labels (e.g. Archer BE600 US). A successful
        authorize() already identifies the scheme; a wrong scheme fails and
        the provider moves on.
        """
        if len(self.password) > 125:
            return False
        try:
            self.authorize()
        except Exception:
            return False
        try:
            self.logout()
        except Exception:
            # get_client() returns this instance for a later authorize().
            # A failed logout must not drop a proven SG login: TplinkRouter
            # would then claim the same login?form=keys firmware.
            self._stok = ''
            self._sysauth = ''
            self._logged = False
        return True

    def _check_sg_certification(self) -> bool:
        """Check if the router has SG_L1_S2 or CE_RED certification.

        Used by passive discovery as a high-confidence fingerprint. Not a
        hard requirement for supports() — see authorize()-based detection.
        """
        url = '{}/cgi-bin/luci/;stok=/device_config?form=config'.format(self.host)
        response = post(
            url, data='operation=read',
            headers=self._headers_login,
            timeout=self.timeout, verify=self._verify_ssl,
        )
        try:
            data = response.json()
            certs = data.get('data', {}).get('certification', [])
            return any(c in SG_CERTIFICATIONS for c in certs)
        except Exception:
            return False

    def _generate_aes_key(self) -> None:
        """Generate random AES key and IV (16 random digits, matching JS behavior)."""
        self._aes_key = ''.join([str(randint(0, 9)) for _ in range(AES_KEY_LEN)])
        self._aes_iv = ''.join([str(randint(0, 9)) for _ in range(AES_KEY_LEN)])

    def _aes_encrypt(self, data: str) -> str:
        """AES-CBC encrypt with PKCS7 padding."""
        cipher = AES.new(self._aes_key.encode(), AES.MODE_CBC, self._aes_iv.encode())
        return b64encode(cipher.encrypt(pad(data.encode(), AES.block_size))).decode()

    def _aes_decrypt(self, data: str) -> str:
        """AES-CBC decrypt with PKCS7 unpadding."""
        cipher = AES.new(self._aes_key.encode(), AES.MODE_CBC, self._aes_iv.encode())
        return unpad(cipher.decrypt(b64decode(data)), AES.block_size).decode()

    @staticmethod
    def _rsa_v15_encrypt(data: str, n_hex: str, e_hex: str) -> str:
        """RSA encrypt with PKCS1 v1.5 padding (used for password encryption)."""
        key = construct((int(n_hex, 16), int(e_hex, 16)))
        cipher = PKCS1_v1_5.new(key)
        result = hexlify(cipher.encrypt(data.encode())).decode()
        key_len = len(n_hex)
        return result.zfill(key_len) if len(result) < key_len else result

    @staticmethod
    def _rsa_oaep_encrypt(data: str, n_hex: str, e_hex: str) -> str:
        """RSA encrypt with PKCS1-OAEP padding (used for login signature)."""
        key = construct((int(n_hex, 16), int(e_hex, 16)))
        cipher = PKCS1_OAEP.new(key)
        result = hexlify(cipher.encrypt(data.encode())).decode()
        key_len = len(n_hex)
        return result.zfill(key_len) if len(result) < key_len else result

    def _get_aes_formatted_key(self) -> str:
        return 'k={}&i={}'.format(self._aes_key, self._aes_iv)

    def _request_pwd_keys(self) -> None:
        """Get RSA public key for password encryption."""
        url = '{}/cgi-bin/luci/;stok=/login?form=keys'.format(self.host)
        response = post(
            url, params={'operation': 'read'},
            timeout=self.timeout, verify=self._verify_ssl,
        )
        try:
            data = response.json()
            self._pwdNN = data['data']['password'][0]
            self._pwdEE = data['data']['password'][1]
        except Exception as e:
            error = ('TplinkRouterSG - Failed to get password keys: {}'.format(e))
            if self._logger:
                self._logger.debug(error)
            raise ClientException(error)

    def _request_auth_keys(self) -> None:
        """Get sequence number and RSA public key for data encryption."""
        url = '{}/cgi-bin/luci/;stok=/login?form=auth'.format(self.host)
        response = post(
            url, params={'operation': 'read'},
            timeout=self.timeout, verify=self._verify_ssl,
        )
        try:
            data = response.json()
            self._seq = data['data']['seq']
            self._nn = data['data']['key'][0]
            self._ee = data['data']['key'][1]
        except Exception as e:
            error = ('TplinkRouterSG - Failed to get auth keys: {}'.format(e))
            if self._logger:
                self._logger.debug(error)
            raise ClientException(error)

    def _build_login_signature(self, data_len: int) -> str:
        """Build RSA-OAEP encrypted signature for login requests."""
        sign_str = '{}&h={}&s={}'.format(
            self._get_aes_formatted_key(), self._hash, self._seq + data_len)
        sign = ''
        # OAEP overhead (SHA-1, pycryptodome's default hash for PKCS1_OAEP.new())
        # is 2*hLen+2 = 42 bytes, unlike PKCS1v1.5's 11-byte overhead. The fixed
        # SIGNATURE_OFFSET (53, sized for PKCS1v1.5) overflows small auth keys
        # (e.g. 512-bit, max OAEP payload 22 bytes), raising "Plaintext is too
        # long." on every login attempt. Cap at SIGNATURE_OFFSET rather than
        # always using the OAEP-safe max: for keys large enough that 53 never
        # overflowed (e.g. 1024-bit, max payload 86 bytes), this keeps the
        # exact legacy chunking unchanged, in case some firmware's signature
        # parsing is sensitive to the resulting block size/count.
        rsa_byte_len = len(self._nn) // 2
        oaep_step = min(SIGNATURE_OFFSET, rsa_byte_len - 2 * 20 - 2)
        for i in range(0, len(sign_str), oaep_step):
            chunk = sign_str[i:i + oaep_step]
            sign += self._rsa_oaep_encrypt(chunk, self._nn, self._ee)
        return sign

    def _get_login_payload(self, encrypted_pwd: str) -> str:
        """Plain-text login body before AES encryption (subclasses may use JSON)."""
        return 'operation=login&password={}&confirm=true'.format(encrypted_pwd)

    def _build_request_signature(self, data_len: int) -> str:
        """Build HMAC-SHA256 signature for non-login requests."""
        sign_str = 'h={}&s={}'.format(self._hash, self._seq + data_len)
        aes_key = self._get_aes_formatted_key()
        sign = ''
        for i in range(0, len(sign_str), SIGNATURE_OFFSET):
            chunk = sign_str[i:i + SIGNATURE_OFFSET]
            h = hmac.new(aes_key.encode(), chunk.encode(), sha256)
            sign += h.hexdigest()
        return sign

    @staticmethod
    def _is_plain_no_such_callback(resp) -> bool:
        """True for a plaintext login refusal, not an encrypted ``data`` blob."""
        if not isinstance(resp, dict) or resp.get('success') is not False:
            return False
        if resp.get('errorcode') != 'no such callback':
            return False
        data = resp.get('data')
        return not (isinstance(data, str) and data)

    @staticmethod
    def _login_failure_message(payload: dict) -> str:
        """errorcode may sit at the top level, with lockout counters in data."""
        error_data = payload.get('data') or {}
        if not isinstance(error_data, dict):
            error_data = {}
        errorcode = (payload.get('errorcode')
                     or error_data.get('errorcode')
                     or 'unknown')
        detail = ''
        if 'failureCount' in error_data or 'attemptsAllowed' in error_data:
            detail = ' (failureCount={}, attemptsAllowed={})'.format(
                error_data.get('failureCount'),
                error_data.get('attemptsAllowed'))
        return 'TplinkRouterSG - Login failed: {}{}'.format(errorcode, detail)

    def _cannot_authorize(self, response, error) -> ClientException:
        message = ('TplinkRouterSG - Cannot authorize! Error - {}; Response - {}'
                   .format(error, response.text[:200] if response.text else ''))
        if self._logger:
            self._logger.debug(message)
        return ClientException(message)

    def _apply_login_session(self, payload: dict, response) -> None:
        self._stok = payload['data']['stok']
        if 'set-cookie' in response.headers:
            regex_result = search(
                r'sysauth=([^;]+)', response.headers['set-cookie'])
            if regex_result:
                self._sysauth = regex_result.group(1)
        self._logged = True

    def _authorize_plain(self) -> None:
        """RSA password in a plain form body. No sign/data and no confirm=true."""
        self._request_pwd_keys()
        encrypted_pwd = self._rsa_v15_encrypt(self.password, self._pwdNN, self._pwdEE)
        url = '{}/cgi-bin/luci/;stok=/login?form=login'.format(self.host)
        body = 'operation=login&password={}'.format(encrypted_pwd)
        response = post(
            url, data=body, headers=self._headers_login,
            timeout=self.timeout, verify=self._verify_ssl,
        )
        try:
            resp = response.json()
        except Exception as error:
            raise self._cannot_authorize(response, error)
        if not isinstance(resp, dict) or not resp.get('success'):
            payload = resp if isinstance(resp, dict) else {}
            raise ClientException(self._login_failure_message(payload))
        try:
            self._apply_login_session(resp, response)
        except Exception as error:
            raise self._cannot_authorize(response, error)

    def authorize(self) -> None:
        """Authorize using SHA256 + OAEP, or a plain form body once latched."""
        if self._plain_body:
            self._authorize_plain()
            return

        self._request_pwd_keys()
        self._request_auth_keys()

        # SG hashes username+password with SHA256; classic LuCI uses MD5.
        self._hash = sha256((self.username + self.password).encode()).hexdigest()

        self._generate_aes_key()

        # Password stays PKCS#1 v1.5; OAEP is only for the login signature.
        encrypted_pwd = self._rsa_v15_encrypt(self.password, self._pwdNN, self._pwdEE)

        login_data = self._get_login_payload(encrypted_pwd)
        encrypted_data = self._aes_encrypt(login_data)

        sign = self._build_login_signature(len(encrypted_data))

        url = '{}/cgi-bin/luci/;stok=/login?form=login'.format(self.host)
        body = 'sign={}&data={}'.format(sign, quote(encrypted_data))
        response = post(
            url, data=body, headers=self._headers_login,
            timeout=self.timeout, verify=self._verify_ssl,
        )

        try:
            resp = response.json()
        except Exception as error:
            raise self._cannot_authorize(response, error)

        # GDPR over HTTPS cannot read operation from a sign/data body. Confirm
        # the certification before leaving the encrypted scheme: the same
        # labels also mark encrypted SG firmwares whose login still succeeds.
        if self._is_plain_no_such_callback(resp):
            if self.host.startswith('https://') and self._check_sg_certification():
                self._plain_body = True
                self._authorize_plain()
                return
            raise ClientException(self._login_failure_message(resp))

        try:
            decrypted = json.loads(self._aes_decrypt(resp['data']))

            if not decrypted.get('success'):
                raise ClientException(self._login_failure_message(decrypted))

            self._apply_login_session(decrypted, response)

        except ClientException:
            raise
        except Exception as error:
            raise self._cannot_authorize(response, error)

    @staticmethod
    def _merge_path_and_body_params(path: str, data: str) -> tuple[str, str]:
        """Reconcile form params that appear in both the path query and body.

        With Content-Type set, the router parses the decrypted body and rejects
        duplicate query keys. Exact path/body pairs are dropped from the body
        (path wins). Differing values for the same key keep the body value and
        strip the key from the path (needed for writes like set_vpn, where the
        URL still embeds operation=read from the base client).
        """
        if '?' not in path:
            return path, data

        base, qs = path.split('?', 1)
        path_params = parse_qsl(qs, keep_blank_values=True)
        body_params = parse_qsl(data, keep_blank_values=True)
        path_dict = dict(path_params)

        new_body: list[tuple[str, str]] = []
        conflict_keys: set[str] = set()
        for key, value in body_params:
            if key not in path_dict:
                new_body.append((key, value))
            elif path_dict[key] == value:
                continue
            else:
                new_body.append((key, value))
                conflict_keys.add(key)

        new_path_params = [
            (key, value) for key, value in path_params
            if key not in conflict_keys
        ]
        new_path = base
        if new_path_params:
            new_path = '{}?{}'.format(base, urlencode(new_path_params))
        return new_path, urlencode(new_body)

    @staticmethod
    def _plain_path_and_body(path: str, data: str) -> tuple[str, str]:
        """Keep ``form`` in the URL and move ``operation`` into the body.

        The GDPR web UI sends the form name in the query and the operation in
        the body. A duplicate ``operation`` in both places is rejected.
        """
        base, _, query = path.partition('?')
        path_params = parse_qsl(query, keep_blank_values=True)
        body_params = parse_qsl(data, keep_blank_values=True)
        body_keys = {key for key, _ in body_params}
        for key, value in path_params:
            if key == 'operation' and key not in body_keys:
                body_params.insert(0, (key, value))
                body_keys.add(key)
        kept = [(key, value) for key, value in path_params
                if key not in body_keys and key != 'operation']
        new_path = base if not kept else '{}?{}'.format(base, urlencode(kept))
        return new_path, urlencode(body_params)

    @staticmethod
    def _operation_from_request(path: str, data: str) -> str | None:
        """Body operation wins. After merge a duplicated value may remain only on the path."""
        for source in (data, path.partition('?')[2]):
            if not source:
                continue
            operation = dict(parse_qsl(source, keep_blank_values=True)).get('operation')
            if operation:
                return operation
        return None

    @staticmethod
    def _response_excerpt(response) -> str:
        text = response.text[:200] if getattr(response, 'text', None) else ''
        status = getattr(response, 'status_code', None)
        if isinstance(status, int):
            return 'HTTP {} {}'.format(status, text).strip()
        return text

    def _request_plain(self, path: str, data: str,
                       ignore_response: bool = False,
                       ignore_errors: bool = False) -> dict | None:
        path, body = self._plain_path_and_body(path, data)
        url = '{}/cgi-bin/luci/;stok={}/{}'.format(self.host, self._stok, path)
        headers = self._headers_request.copy()
        headers['Content-Type'] = 'application/x-www-form-urlencoded'
        response = post(
            url, data=body, headers=headers,
            cookies={'sysauth': self._sysauth},
            timeout=self.timeout, verify=self._verify_ssl,
        )
        if ignore_response:
            return None
        try:
            resp = response.json()
        except Exception as error:
            message = ('TplinkRouterSG - Unknown response - {}; Request {} - Response {}'
                       .format(error, path, self._response_excerpt(response)))
            if self._logger:
                self._logger.debug(message)
            raise ClientError(message)
        if isinstance(resp, dict) and self._is_valid_response(resp):
            self._remember_envelope(resp)
            return resp.get(self._data_block, resp)
        # Expiry raises even with ignore_errors: callers re-login only on SessionExpired.
        if self._is_session_expired(resp):
            self._raise_session_expired(path, resp)
        if ignore_errors:
            return resp
        message = ('TplinkRouterSG - Response with error; Request {} - Response {}'
                   .format(path, self._response_excerpt(response)))
        if self._logger:
            self._logger.debug(message)
        raise ClientError(message)

    def request(self, path: str, data: str,
                ignore_response: bool = False,
                ignore_errors: bool = False) -> dict | None:
        """Make an authenticated request using HMAC-SHA256 signatures.

        Once ``_plain_body`` is latched, the same call sends a form body and
        reads plain JSON instead.
        """
        if self._logged is False:
            raise Exception('Not authorised')

        if self._plain_body:
            return self._request_plain(path, data, ignore_response, ignore_errors)

        path, data = self._merge_path_and_body_params(path, data)
        # Decide after the merge: a duplicated operation can remain only in the query.
        operation = self._operation_from_request(path, data)
        is_write = bool(operation) and operation not in _READ_OPERATIONS

        return self._request_encrypted(path, data, 'form' if is_write else 'query', ignore_response, ignore_errors)

    def _request_json(self, path: str, payload: dict) -> dict | None:
        """Send ``payload`` as JSON inside a JSON envelope.

        The BE550 v2.0 web UI does this for the endpoints it calls with a ``/v2`` prefix. The
        prefix only selects the encoding and is removed before sending, so it is not part of ``path``.
        """
        if self._logged is False:
            raise Exception('Not authorised')
        return self._request_encrypted(path, json.dumps(payload, separators=(',', ':')), 'json')

    def _request_encrypted(self, path: str, data: str, encoding: str,
                           ignore_response: bool = False,
                           ignore_errors: bool = False) -> dict | None:
        encrypted_data = self._aes_encrypt(data)

        # HMAC is keyed from SHA256 of the ciphertext, not the login password hash.
        self._hash = sha256(encrypted_data.encode()).hexdigest()

        sign = self._build_request_signature(len(encrypted_data))

        url = '{}/cgi-bin/luci/;stok={}/{}'.format(self.host, self._stok, path)

        hdrs = self._headers_request.copy()
        if encoding == 'json':
            body = json.dumps({'sign': sign, 'data': encrypted_data})
            hdrs['Content-Type'] = 'application/json'
        elif encoding == 'form':
            body = {'sign': sign, 'data': encrypted_data}
            hdrs['Content-Type'] = 'application/x-www-form-urlencoded'
        else:
            body = 'sign={}&data={}'.format(sign, quote(encrypted_data))
            hdrs['Content-Type'] = 'application/x-www-form-urlencoded'

        response = post(
            url, data=body, headers=hdrs,
            cookies={'sysauth': self._sysauth},
            timeout=self.timeout, verify=self._verify_ssl,
        )

        if ignore_response:
            return None

        resp = None
        decrypted = None
        decrypted_text = None
        try:
            resp = response.json()
            raw = resp.get('data') if isinstance(resp, dict) else None
            if isinstance(resp, dict) and not (isinstance(raw, str) and raw):
                # Nothing to decrypt. A plaintext answer is not authenticated in this mode, so it
                # never counts as data: expiry raises (callers re-login only on SessionExpired,
                # even with ignore_errors) and with ignore_errors an error envelope is returned.
                if self._is_session_expired(resp):
                    self._raise_session_expired(path, resp)
                if ignore_errors and (resp.get('success') is False
                                      or resp.get('errorcode') not in (None, 0, '0')):
                    return resp
                raise ValueError('no encrypted data block')
            decrypted_text = self._aes_decrypt(resp['data'])
            decrypted = json.loads(decrypted_text)

            if self._is_valid_response(decrypted):
                self._remember_envelope(decrypted)
                return decrypted.get(self._data_block, decrypted)
            elif (self._is_session_expired(decrypted)
                  or self._is_session_expired(resp)):
                self._raise_session_expired(path, decrypted if decrypted else resp)
            elif ignore_errors:
                return decrypted
        except SessionExpired:
            raise
        except Exception as e:
            error = ('TplinkRouterSG - Unknown response - {}; Request {} - Response {}'
                     .format(e, path, self._response_excerpt(response)))
            if decrypted_text:
                error += ' Decrypted response - {}'.format(decrypted_text)
            elif isinstance(resp, dict) and resp.get('data'):
                try:
                    error += ' Decrypted response - {}'.format(self._aes_decrypt(resp['data']))
                except Exception:
                    pass
            if (self._is_session_expired(resp)
                    or self._is_session_expired(decrypted)):
                self._raise_session_expired(path, resp if resp is not None else decrypted)
            if self._logger:
                self._logger.debug(error)
            raise ClientError(error)

        error = ('TplinkRouterSG - Response with error; Request {} - Response {}'
                 .format(path, self._response_excerpt(response)))
        if self._logger:
            self._logger.debug(error)
        raise ClientError(error)

    def _accepts_json(self, path: str) -> bool:
        """Probe with a read, so a firmware that only knows forms never gets a JSON write."""
        try:
            table = self._request_json(path, {'operation': 'load'})
        except SessionExpired:
            raise
        except ClientError:
            return False
        # Same empty-table shapes as reservation load: [] / {} / {"list": [...]}.
        # {} is an empty table on some firmware, not a JSON refusal.
        try:
            self._as_list(table, 'list', 'IPv4 reservation')
        except ClientError:
            return False
        return True

    def _insert_ipv4_reservation(self, path: str, row: dict) -> None:
        """Archer BE550 v2.0 (1.3.3) answers a form insert with HTTP 500 and stores nothing.

        Only a yes from the probe is remembered. A passing router error can look like a refusal,
        and remembering it would keep a BE550 on the form until the client is recreated.
        """
        if self._plain_body:
            return super()._insert_ipv4_reservation(path, row)
        if not self._json_reservations and not self._accepts_json(path):
            return super()._insert_ipv4_reservation(path, row)
        self._json_reservations = True
        # The web UI generates the key and the router stores it with the row.
        new = {'key': token_urlsafe(16)[:21], 'hostname': row['hostname'], 'ip': row['ip'],
               'mac': row['mac'], 'enable': row['enable']}
        self._request_json(path, {'operation': 'insert', 'new': [new], 'index': 0})

    def _is_valid_response(self, data: dict) -> bool:
        return 'success' in data and data['success']
