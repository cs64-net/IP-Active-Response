"""What a vendor client receives, and the base class with the shared HTTP rules."""

import ipaddress
import time
from dataclasses import dataclass, field

import requests

from clients.base_client import BaseDeviceClient, ProbeResult
from clients.errors import DeviceError
from clients.http_errors import AUTH_STATUSES, error_kind, probe_call

TIMEOUT = 20  # seconds per request
RATE_LIMIT_RETRIES = 3
MAX_WAIT = 10  # seconds before one retry


@dataclass
class Connection:
    """One device, with credentials in clear. Never store, render or log it."""

    hostname: str
    port: int = None
    object_name: str = ""
    block_method: str = ""
    settings: dict = field(default_factory=dict, repr=False)
    secrets: dict = field(default_factory=dict, repr=False)

    @property
    def auto_deploy(self) -> bool:
        return bool(self.settings.get("auto_deploy"))


class VendorClient(BaseDeviceClient):
    """Subclasses implement ``check``, ``add_rules_bulk`` and ``remove_rules_bulk``.

    The bulk methods must always name the outcome of every address in
    ``success``, ``skipped`` or ``failed`` (``{"ip", "error"}`` dicts), or raise
    ``DeviceError``. The application reads an empty result as success.
    """

    verify_tls = True  # the application sets this from the connection settings

    def __init__(self, connection: Connection):
        self.connection = connection
        self.session = requests.Session()

    def check(self) -> None:
        """Make one authenticated read; raise on any failure."""
        raise NotImplementedError

    def probe(self) -> ProbeResult:
        return probe_call(self.check, "Connection check failed")

    def check_health(self) -> bool:
        return self.probe().kind is None

    @property
    def base_url(self) -> str:
        host = self.connection.hostname
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        port = f":{self.connection.port}" if self.connection.port else ""
        return f"https://{host}{port}"

    def request(self, method: str, path: str, *, expect=(200,), **kwargs):
        """Send one request and return the response if its status is in *expect*.

        Redirects are not followed, so credentials stay with the device. A 429
        is retried after the delay the device names. Anything else raises a
        ``DeviceError`` of the matching kind.
        """
        url = path if path.startswith("https://") else self.base_url + path
        kwargs.setdefault("timeout", TIMEOUT)
        for attempt in range(RATE_LIMIT_RETRIES + 1):
            try:
                response = self.session.request(
                    method, url, verify=self.verify_tls, allow_redirects=False, **kwargs)
            except requests.RequestException as exc:
                raise DeviceError(error_kind(exc),
                                  f"{method} {path}: {type(exc).__name__}") from exc
            if response.status_code != 429 or attempt == RATE_LIMIT_RETRIES:
                break
            try:
                wait = float(response.headers.get("Retry-After", 2 ** attempt))
            except ValueError:
                wait = 2 ** attempt
            time.sleep(min(max(wait, 0), MAX_WAIT))
        if response.status_code not in expect:
            kind = "auth" if response.status_code in AUTH_STATUSES else "rejected"
            raise DeviceError(kind, f"{method} {path} returned {response.status_code}: "
                                    f"{self._masked(response.text)[:200]}")
        return response

    def _masked(self, text: str) -> str:
        """*text* without the secrets, which some devices echo in an error."""
        for secret in self.connection.secrets.values():
            if secret:
                text = text.replace(str(secret), "***")
        return text

    def json(self, response, kind=dict):
        """The JSON body as a *kind*; an unreadable reply confirms nothing."""
        try:
            value = response.json()
        except ValueError:
            value = None
        if not isinstance(value, kind):
            raise DeviceError("rejected", "The device sent an unreadable reply.")
        return value


def network(value: str) -> str:
    """An address or range in one spelling: ``192.0.2.1`` becomes ``192.0.2.1/32``."""
    return str(ipaddress.ip_network(str(value).strip(), strict=False))
