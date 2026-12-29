import re
from base64 import b64encode
from datetime import datetime, timedelta
from hashlib import md5
from time import sleep
from requests import Response
from tplinkrouterc6u.client.ex import TPLinkEXClient
from tplinkrouterc6u.client.mr import TPLinkMRClientBase
from tplinkrouterc6u.common.backup import ConfigBackupMixin
from tplinkrouterc6u.common.dataclass import DSLStatus
from tplinkrouterc6u.common.exception import ClientException


class TplinkVR1200vRouter(ConfigBackupMixin, TPLinkEXClient):
    def get_dsl_status(self) -> DSLStatus:
        """Keep VR1200v on its established WAN_DSL_INTF_CFG DSL reader."""
        return TPLinkMRClientBase.get_dsl_status(self)

    def authorize(self) -> None:
        if self._token is not None and self._authorized_at >= (datetime.now() - timedelta(seconds=3)):
            return
        self._token = None

        self._nn, self._ee, self._seq = self._req_rsa_key()

        # VR1200v returns unencrypted $.ret=0; the standard _req_login decrypt path crashes on it.
        login_data = ('{"data":{"UserName":"%s","Passwd":"%s","Action": "1","stack":"0,0,0,0,0,0",'
                      '"pstack":"0,0,0,0,0,0"},"operation":"cgi","oid":"/cgi/login"}') % (
            b64encode(bytes(self.username, "utf-8")).decode("utf-8"),
            b64encode(bytes(self.password, "utf-8")).decode("utf-8")
        )

        sign, data = self._prepare_data(login_data, True)
        request_data = f"sign={sign}\r\ndata={data}\r\n"
        url = f"{self.host}/cgi_gdpr?9"

        (code, response) = self._request(url, data_str=request_data)

        # Login may return plaintext $.ret=0; before any AES body is present.
        ret_code = None
        if "$.ret=" in response:
            ret_code = self._parse_ret_val(response)
        else:
            response = self._encryption.aes_decrypt(response)
            ret_code = self._parse_ret_val(response)

        if ret_code != self.HTTP_RET_OK:
            raise ClientException(f"VR1200v Login failed. Error code: {ret_code}")

        self._token = self._req_token()
        self._authorized_at = datetime.now()

        # Subsequent requests hash MD5(username + token), not the login password hash.
        self._hash = md5(f"{self.username}{self._token}".encode('utf-8')).hexdigest()

    def _request(self, url, method='POST', data_str=None, encrypt=False, is_login=False):
        """
        Overrides the _request method to handle the specific AES response body parsing of VR1200v
        """
        headers = self.HEADERS.copy()

        # Firmware rejects Referer without a trailing slash.
        headers['Referer'] = f"{self.host}/"

        if self._token is not None:
            headers['TokenID'] = self._token

        if encrypt:
            sign, data = self._prepare_data(data_str, is_login)
            data = f"sign={sign}\r\ndata={data}\r\n"
        else:
            data = data_str

        retry = 0
        r = Response()

        while retry < self.REQUEST_RETRIES:
            if method == 'POST':
                r = self.req.post(url, data=data, headers=headers, timeout=self.timeout, verify=self._verify_ssl)
            elif method == 'GET':
                r = self.req.get(url, data=data, headers=headers, timeout=self.timeout, verify=self._verify_ssl)
            else:
                raise Exception('Unsupported method ' + str(method))

            if (r.status_code not in [500, 406]
                    and '<title>500 Internal Server Error</title>' not in r.text
                    and '<title>406 Not Acceptable</title>' not in r.text):
                break

            sleep(0.1)
            retry += 1

        if encrypt and (r.status_code == 200) and (r.text != ''):
            b64_match = re.search(r'([a-zA-Z0-9+/=]{15,})', r.text)
            if b64_match:
                return r.status_code, self._encryption.aes_decrypt(b64_match.group(1))
            return r.status_code, r.text
        else:
            return r.status_code, r.text

    def _backup_get(self, path: str) -> bytes:
        """Download the configuration backup using the VR1200v token auth."""
        if self._token is None:
            raise ClientException('Not authorized')

        headers = self.HEADERS.copy()
        headers['Referer'] = '{}/'.format(self.host)
        headers['TokenID'] = self._token

        response = self.req.get(
            '{}{}'.format(self.host, path),
            headers=headers, timeout=self.timeout, verify=self._verify_ssl)
        if response.status_code != 200:
            raise ClientException('Backup failed, status code: {}'.format(response.status_code))

        return response.content
