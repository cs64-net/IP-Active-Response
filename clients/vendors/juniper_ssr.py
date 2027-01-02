"""Juniper Session Smart Router managed by Juniper Mist (WAN Assurance).

The addresses are the subnets of one organisation application (API name
"service", type ``custom``) that this application creates. An administrator
names it as the destination of a Block application policy in the WAN Edge
template or hub profile. Policies, templates, networks and routes are never read
or changed. A service policy has action ``allow`` or ``deny``.

Routers managed by a Session Smart Conductor without Mist are not covered: no
official documentation of the conductor's configuration paths was found. Mist
gateway templates have no discard route (their extra routes take a next hop
only), so there is no route method.

Endpoints, below ``/api/v1/orgs/{org_id}``: GET and POST ``/services``, GET and
PUT ``/services/{service_id}``. A PUT sends the application's whole record, so
the record is read first, its other values and addresses are sent back, and it
is read again to confirm. Nothing is deleted: a policy may name the application.
Authentication: ``Authorization: Token <API token>``.
Hosts: the Mist cloud hosts listed in the OpenAPI document, chosen in the form.
Pagination: ``limit`` (at most 1000) and ``page``; ``X-Page-Total`` and
``X-Page-Limit`` headers.
Rate limits: 5000 calls an hour per token, then 429.
Limits: no number of addresses for an application is documented; a refusal is
reported for each address.
IPv6: the API schema lists IPv4 and IPv6 subnets.

Take-effect: Mist is cloud managed and updates gateways itself, but the API
documents no way to tell that a particular change has reached a router (gateway
statistics have ``config_status`` without documented values, and a site can stop
or delay pushes). Every change is therefore reported as staged, and there is no
reconciliation, which would report it as in force.

Assumptions: names follow the portal's rule for application policy names (32
letters, digits, ``_`` or ``-``). A list without any address is not known to be
safe, so ``0.0.0.0/32``, which the application settings guide calls a
placeholder address, stays in an otherwise empty application.

Sources:
https://github.com/mistsys/mist_openapi/blob/master/mist.openapi.json (version 2611.1.5)
https://networkingdocs.hpe.com/documentation/us/en/software/mist/mist-wan/topics/topic-map/application-configuration.html
https://networkingdocs.hpe.com/documentation/us/en/software/mist/mist-wan/topics/topic-map/wan-edge-application-policy.html
https://networkingdocs.hpe.com/documentation/us/en/software/mist/automation-integration/topics/concept/rest-api-pagination.html
Checked: 2027-01-02
Logo: simpleicons.org 16.42.0, CC0 (the Juniper mark, as juniper_srx.svg).
"""

import logging
import re

from clients.errors import DeviceError
from clients.http_errors import http_error
from clients.vendors import BlockMethod, Field, ObjectName, VendorSpec
from clients.vendors._client import VendorClient, network

logger = logging.getLogger(__name__)

HOSTS = tuple(f"api{region}.mist.com" for region in (
    "", ".gc1", ".ac2", ".gc2", ".gc4", ".eu", ".gc3", ".ac6", ".gc6", ".ac5", ".gc5", ".gc7"))
MARK = "ipar: managed by IP Active Response"
PLACEHOLDER = "0.0.0.0/32"
PAGE_SIZE = 1000
MAX_PAGES = 100
_UUID = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
_READ_ONLY = ("id", "org_id", "created_time", "modified_time")


def _parsed(value):
    """The network of an address in the list, or None (a variable, say)."""
    try:
        return network(value)
    except ValueError:
        return None


def _addresses(record) -> set:
    """The networks the application record blocks."""
    found = {_parsed(a) for a in record["addresses"]} if record else set()
    return found - {None, PLACEHOLDER}


class JuniperSsrClient(VendorClient):

    # ── Transport ──

    def _url(self, tail: str = "") -> str:
        host = self.connection.settings.get("region") or HOSTS[0]
        organisation = str(self.connection.settings.get("organization_id") or "")
        if host not in HOSTS:
            raise DeviceError("config", "Unknown Mist cloud.")
        if not re.fullmatch(_UUID, organisation):
            raise DeviceError("config", "The organization ID must be a UUID.")
        return f"https://{host}/api/v1/orgs/{organisation}/services{tail}"

    def _call(self, method: str, url: str, **kwargs):
        headers = {"Authorization": f"Token {self.connection.secrets['api_token']}",
                   "Accept": "application/json"}
        return self.request(method, url, headers=headers, **kwargs)

    # ── Reading ──

    def _services(self) -> list:
        records = []
        for page in range(1, MAX_PAGES + 1):
            response = self._call("GET", self._url(),
                                  params={"limit": PAGE_SIZE, "page": page})
            batch = self.json(response, list)
            if not all(isinstance(r, dict) and r.get("id") for r in batch):
                raise DeviceError("rejected", "Mist sent an incomplete list.")
            records += batch
            try:
                total = response.headers.get("X-Page-Total")
                total = None if total is None else int(total)
                size = int(response.headers.get("X-Page-Limit") or PAGE_SIZE)
            except ValueError:
                raise DeviceError("rejected", "Mist sent unreadable page headers.") from None
            if total is None:
                if len(batch) < size:
                    return records
            elif len(records) >= total:
                return records
            elif not batch:
                raise DeviceError("rejected", "Mist sent fewer records than it counted.")
        raise DeviceError("rejected", "Mist listed too many pages.")

    def _own(self):
        """The application's record, None if there is none yet."""
        name = self.connection.object_name
        named = [r for r in self._services() if r.get("name") == name]
        if not named:
            return None
        record = named[0]
        if len(named) > 1 or record.get("description") != MARK or record.get("type") != "custom":
            raise DeviceError("config", f"The Mist application {name} was not created by this "
                                        "application; choose another name.")
        # Never written empty, so a missing list is an incomplete read
        addresses = record.get("addresses")
        if not isinstance(addresses, list) or not all(isinstance(a, str) for a in addresses):
            raise DeviceError("rejected", f"Mist sent {name} without a readable address list.")
        return {**record, "addresses": addresses}

    def check(self):
        self._own()

    # ── Writing ──

    def _write(self, record, addresses: list):
        """Create or replace. A refusal shows when the record is read again."""
        try:
            if record is None:
                self._call("POST", self._url(), json={
                    "name": self.connection.object_name, "description": MARK,
                    "type": "custom", "addresses": addresses})
            else:
                body = {k: v for k, v in record.items() if k not in _READ_ONLY}
                self._call("PUT", self._url(f"/{record['id']}"),
                           json={**body, "addresses": addresses})
        except DeviceError as error:
            if error.kind != "rejected":
                raise
            logger.warning("Mist application %s was not written: %s",
                           self.connection.object_name, error)

    def _change(self, ip_addresses, adding: bool) -> dict:
        results = {"success": [], "skipped": [], "failed": []}
        pending = {}  # network -> addresses as given
        try:
            record = self._own()  # before anything is written
            present = _addresses(record)
            for ip in ip_addresses:
                entry = network(ip)
                if entry == PLACEHOLDER:
                    results["failed"].append(
                        {"ip": ip, "error": "This address is the empty-list placeholder."})
                elif (entry in present) == adding:
                    results["skipped"].append(ip)
                else:
                    pending.setdefault(entry, []).append(ip)
            if pending:
                current = record["addresses"] if record else []
                if adding:
                    addresses = [a for a in current if _parsed(a) != PLACEHOLDER] + list(pending)
                else:
                    addresses = [a for a in current if _parsed(a) not in pending] or [PLACEHOLDER]
                self._write(record, addresses)
                now = _addresses(self._own())
                for entry, ips in pending.items():
                    if (entry in now) == adding:
                        results["success"] += ips
                    else:
                        results["failed"] += [{"ip": ip, "error":
                            "Mist did not make the change."} for ip in ips]
        except DeviceError as error:
            # Nothing goes in the error's lists: the application would show it
            # as in force, and these changes are only ever staged
            raise http_error(error, "Change failed")
        results["notes"] = self._notes(results)
        return results

    def _notes(self, results) -> dict:
        note = (f"staged: saved in Mist application '{self.connection.object_name}'; it applies "
                "where a Block policy names it, once Mist has updated the router (not checked)")
        return dict.fromkeys(results["success"] + results["skipped"], note)

    def add_rules_bulk(self, ip_addresses):
        return self._change(ip_addresses, True)

    def remove_rules_bulk(self, ip_addresses):
        return self._change(ip_addresses, False)


SPEC = VendorSpec(
    device_type="juniper_ssr",
    label="Juniper SSR (Mist)",
    summary="Blocked application via Juniper Mist API",
    api_name="Juniper Mist API",
    doc_sources=(
        "https://github.com/mistsys/mist_openapi/blob/master/mist.openapi.json",
        "https://networkingdocs.hpe.com/documentation/us/en/software/mist/mist-wan/topics/"
        "topic-map/application-configuration.html",
        "https://networkingdocs.hpe.com/documentation/us/en/software/mist/mist-wan/topics/"
        "topic-map/wan-edge-application-policy.html",
    ),
    block_methods=(BlockMethod("address_group", "Custom application"),),
    create_client=JuniperSsrClient,
    fields=(
        Field("region", "Mist cloud", "select", default=HOSTS[0], fixed=True,
              choices=tuple((h, h) for h in HOSTS),
              help="The API host matching the cloud you sign in to."),
        Field("organization_id", "Organization ID", required=True, fixed=True,
              pattern=_UUID, max_length=36),
        Field("api_token", "API token", "password", secret=True, required=True,
              help="An organization API token with write access. Changes are shown as "
                   "staged: whether a router has received them is not checked."),
    ),
    object_name=ObjectName("Application", maximum=32,
                           reference="name it as the destination of a Block application "
                                     "policy in each WAN Edge template or hub profile"),
    host=None,
    port=None,
    cloud=True,
    tls_optional=False,
    icon="bi-cloud",
)
