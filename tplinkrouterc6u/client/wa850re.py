"""TP-Link TL-WA850RE client implementation for tplinkrouterc6u.

Same JSON API and cookie/nonce MD5 login as the RE365, but served from ``/data/``
instead of ``/webpages/data/``. Two differences matter here: ``lang.json`` and
``login.type.json`` answer before login, so the device is recognised without
sending a password, and ``firmware.set.json`` carries no model name.
"""
from __future__ import annotations

from logging import Logger

from tplinkrouterc6u.client.re365 import TplinkRE365Router, _login_hash
from tplinkrouterc6u.common.dataclass import Firmware, Status
from tplinkrouterc6u.common.exception import AuthorizeError, ClientException


class TplinkWA850RERouter(TplinkRE365Router):
    """Wi-Fi client presence, firmware and LAN MAC for the TL-WA850RE.

    Use the local web password (plaintext); the firmware has no username.
    ``get_ipv4_status`` / ``reboot`` / ``set_wifi`` raise ``NotImplementedError``.
    """

    _MODELS = ("TL-WA850RE",)

    def __init__(self, host: str, password: str, username: str = "admin",
                 logger: Logger | None = None, verify_ssl: bool = True,
                 timeout: int = 30) -> None:
        super().__init__(host, password, username, logger, verify_ssl, timeout)
        self._session.headers.update({
            "Referer": f"{self.host}/",
            "User-Agent": "Mozilla/5.0 (tplinkrouterc6u WA850RE)",
        })
        self._model = ""

    def _post(self, resource: str, data: dict) -> dict:
        """POST form data to /data/ and validate the response envelope."""
        response = self._session.post(
            f"{self.host}/data/{resource}", data=data, timeout=self.timeout)
        response.raise_for_status()

        try:
            result = response.json()
        except ValueError as exc:
            raise ClientException(f"WA850RE {resource}: invalid JSON response") from exc
        if not isinstance(result, dict):
            raise ClientException(f"WA850RE {resource}: unexpected response format")

        if result.get("success") is True and result.get("timeout") is not True:
            return result

        errorcode = result.get("errorcode", "unknown")
        if resource == "login.json":
            details = result.get("data")
            attempts = ""
            if isinstance(details, dict) and "attemptsAllowed" in details:
                attempts = f", attempts left: {details['attemptsAllowed']}"
            raise AuthorizeError(f"WA850RE: login rejected ({errorcode}{attempts})")
        # An expired or missing session is {"success": false, "errorcode": "timeout"}.
        if errorcode == "timeout" or result.get("timeout") is True:
            self._authorized = False
            raise ClientException(f"WA850RE {resource}: session expired")
        raise ClientException(f"WA850RE {resource}: API error (code={errorcode})")

    def supports(self) -> bool:
        """Recognise the device from its pre-login model name; sends no password."""
        try:
            return self._read_data("lang.json").get("model") in self._MODELS
        except Exception as exc:
            if self._logger:
                self._logger.debug("WA850RE detection failed: %s", exc)
            return False

    def authorize(self) -> None:
        """Log in with the nonce the device issues in lang.json."""
        if self._authorized:
            return

        self._session.cookies.clear()
        try:
            # A device that was never set up treats the first login as "set password".
            if self._read_data("login.type.json").get("isSetup") is not True:
                raise ClientException(
                    "WA850RE: finish the initial setup in the web interface first")

            self._session.get(f"{self.host}/", timeout=self.timeout).raise_for_status()
            lang = self._read_data("lang.json")
            # Same order as the web page: the cookie wins, lang.json is the fallback.
            nonce = self._session.cookies.get("COOKIE") or lang.get("cookie")
            if not nonce:
                raise ClientException("WA850RE: login nonce missing")
            self._model = str(lang.get("model") or "")

            self._post("login.json", {
                "operation": "login",
                "encoded": _login_hash(self.password, nonce),
                "nonce": nonce,
            })
            self._authorized = True
        except Exception:
            self._authorized = False
            self._session.cookies.clear()
            raise

    def get_status(self) -> Status:
        """Return the RE365 status without 5 GHz: this model only has a 2.4 GHz radio."""
        status = super().get_status()
        status.wifi_5g_enable = None
        return status

    def get_firmware(self) -> Firmware:
        """Read firmware details; the model name comes from lang.json."""
        self.authorize()
        data = self._read_data("firmware.set.json")
        try:
            return Firmware(
                hardware_version=data["hardware_version"],
                model=data.get("model") or self._model,
                firmware_version=data["firmware_version"],
            )
        except KeyError as exc:
            raise ClientException(
                f"WA850RE firmware.set.json: missing field {exc.args[0]!r}") from exc

    def logout(self) -> None:
        """Request logout and always discard the local session state."""
        if not self._authorized:
            return
        try:
            self._session.post(
                f"{self.host}/data/logout.json",
                data={"operation": "write"},
                timeout=self.timeout,
            ).raise_for_status()
        finally:
            self._authorized = False
            self._session.cookies.clear()

    def get_ipv4_status(self):
        raise NotImplementedError("WA850RE IP status not implemented")

    def reboot(self) -> None:
        raise NotImplementedError("WA850RE reboot not implemented")

    def set_wifi(self, wifi, enable: bool) -> None:
        raise NotImplementedError("WA850RE Wi-Fi control not implemented")
