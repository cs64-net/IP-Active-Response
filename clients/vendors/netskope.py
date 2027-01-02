"""Netskope client: one destination profile through the REST API v2.

The application owns one destination profile with an exact match type. An
address is a line ``192.0.2.1``, a range a line ``CIDR:198.51.100.0/24``. An
administrator references the profile in a Real-time Protection or Cloud Firewall
policy whose action is block. Policies, URL lists and other profiles are never
changed.

Endpoints, below ``https://<tenant>/api/v2/profiles/destinations``:
* ``GET`` with ``limit`` (at most 100), ``offset`` and ``fields``: the reply is
  ``{"total_count", "elements"}``.
* ``GET /{id}?details=true``: one profile with ``name``, ``description``,
  ``type`` (``insensitive``, ``sensitive``, ``regex``), ``values``,
  ``values_count`` and ``status`` (``applied``, ``pending-create``,
  ``pending-update``, ``pending-delete``).
* ``POST ?interactive=true`` with ``name``, ``description``, ``type`` and
  ``values`` (201 or 202), and ``PATCH /{id}?interactive=true`` with ``type``
  and the whole ``values`` list (200 or 202). ``interactive=true`` leaves the
  change pending; the default, false, would put it in force at once. The
  ``/{id}/values`` append call is not used: it takes 10 values at a time and
  adds duplicates.
* ``POST /deploy`` with ``{"ids": [id], "change_note"}``: the reply lists the
  IDs in ``applied``. It can take two minutes.
Authentication: the ``Netskope-Api-Token`` header, with a REST API v2 token that
has read and write access to ``/api/v2/profiles/destinations``. The token is
sent only to a host under goskope.com, netskope.com or boomskope.com.
Apply: off by default, so changes stay pending until an Admin applies them in
Netskope. If it is on, only this profile's ID is sent to ``deploy``; that also
applies pending edits made by hand to the profile.
Limits: 1,000 destination profiles and 300,000 destinations in a tenant;
100,000 destinations and 10 MB in a profile. The profile limits are applied
here; a refusal for a tenant limit is reported for each address.
Rate limits: set per tenant and shown on the REST API v2 page (a third-party
connector states 4 requests a second per endpoint). 429 is retried.
IPv6: the documented destination syntax is IPv4 only, so IPv6 is not supported.

Netskope's documentation site describes the limits, the syntax and the token.
The calls were read from Netskope's Terraform provider (list, read, create,
update) and from the NetskopeV2 integration in demisto/content (deploy, and the
``applied`` reply); the API reference itself needs a tenant. The integration
sends the token as a Bearer token to these paths, while the provider and the
documentation use ``Netskope-Api-Token``, which is used here. Not tested on a
tenant.

Sources:
https://docs.netskope.com/en/destination-profile
https://docs.netskope.com/en/adding-network-targets-to-destination-profiles
https://docs.netskope.com/en/rest-api-v2-overview-312207
https://github.com/netskopeoss/terraform-provider-netskope/blob/main/internal/sdk/destinationprofile.go
https://github.com/netskopeoss/terraform-provider-netskope/blob/main/internal/sdk/models/shared/destinationprofileitem.go
https://github.com/netskopeoss/terraform-provider-netskope/blob/main/internal/sdk/models/operations/listdestinationprofiles.go
https://github.com/demisto/content/blob/master/Packs/NetskopeV2/Integrations/NetskopeV2/NetskopeV2.py
https://github.com/demisto/content/blob/master/Packs/NetskopeV2/Integrations/NetskopeV2/NetskopeV2.yml
https://github.com/netskopeoss/netskope-py-sdk/blob/main/src/netskope/_config.py (tenant domains)
https://www.sumologic.com/help/docs/send-data/hosted-collectors/cloud-to-cloud-integration-framework/netskope-source/
Checked: 2027-01-02
Logo: none; no freely licensed Netskope logo was found.
"""

import ipaddress
import logging
import re
from urllib.parse import quote

from clients.errors import DeviceError
from clients.http_errors import http_error
from clients.vendors import BlockMethod, Deploy, Field, ObjectName, VendorSpec
from clients.vendors._client import VendorClient, network

logger = logging.getLogger(__name__)

PATH = "/api/v2/profiles/destinations"
OWNER = "ip-active-response"  # description of the profile the application created
TENANT = r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:goskope|netskope|boomskope)\.com"
MAX_VALUES = 100_000
MAX_BYTES = 10_000_000
PAGE_SIZE = 100
MAX_PAGES = 20  # a tenant holds 1,000 profiles
DEPLOY_TIMEOUT = 125  # seconds
EXACT_TYPES = ("insensitive", "sensitive")
CIDR = "CIDR:"


def _line(entry: str) -> str:
    address, prefix = entry.split("/")
    return address if prefix == "32" else CIDR + entry


def _entry(line: str):
    """The network a line stands for, else None (domains, ports, paths, ranges)."""
    text = line.strip()
    try:
        if text.upper().startswith(CIDR):
            text = text[len(CIDR):]
            return network(text) if "/" in text else None
        # Without the prefix, "/24" would be a path, not a prefix length
        return None if "/" in text else network(str(ipaddress.IPv4Address(text)))
    except ValueError:
        return None


def _entries(values: list) -> set:
    return {entry for entry in map(_entry, values) if entry}


class NetskopeClient(VendorClient):

    # ── Transport ──

    @property
    def base_url(self) -> str:
        host = self.connection.hostname.strip().lower()
        if not re.fullmatch(TENANT, host):
            raise DeviceError(
                "config", "The hostname must be a Netskope tenant, such as "
                          "example.goskope.com; the API token was not sent.")
        return f"https://{host}"

    def _call(self, method: str, path: str = "", **kwargs):
        headers = {"Netskope-Api-Token": self.connection.secrets["token"],
                   "Accept": "application/json"}
        return self.request(method, PATH + path, headers=headers, **kwargs)

    # ── Reading ──

    def _find(self):
        """The ID of the profile with the configured name, or None."""
        found, seen = [], 0
        for _ in range(MAX_PAGES):
            page = self.json(self._call("GET", params={
                "limit": PAGE_SIZE, "offset": seen, "fields": "name"}))
            elements, total = page.get("elements"), page.get("total_count")
            if (not isinstance(elements, list) or not isinstance(total, int)
                    or not all(isinstance(e, dict) and e.get("id") and e.get("name")
                               for e in elements)):
                raise DeviceError("rejected", "Netskope sent an incomplete profile list.")
            found += [str(e["id"]) for e in elements
                      if e["name"] == self.connection.object_name]
            seen += len(elements)
            if seen >= total:
                break
            if not elements:
                raise DeviceError("rejected", "Netskope sent a truncated profile list.")
        else:
            raise DeviceError("rejected", "Netskope listed too many profiles.")
        if len(found) > 1:
            raise DeviceError("config", "Several destination profiles have this name.")
        return found[0] if found else None

    def _profile(self):
        """The application's profile with its pending changes, or None.

        Raises if the profile of that name is not one the application may change.
        """
        key = self._find()
        if key is None:
            return None
        name = self.connection.object_name
        profile = self.json(self._call(
            "GET", f"/{quote(key, safe='')}", params={"details": "true"}))
        if profile.get("name") != name or str(profile.get("id")) != key:
            raise DeviceError("rejected", "Netskope sent a different profile.")
        if profile.get("description") != OWNER:
            raise DeviceError(
                "config", f"Destination profile {name} was not created by this "
                          "application; choose another name.")
        if profile.get("status") == "pending-delete":
            raise DeviceError("config", f"Destination profile {name} is marked for deletion.")
        if profile.get("type") not in EXACT_TYPES:
            raise DeviceError("config", f"Destination profile {name} is not an exact match "
                                        "profile.")
        count = profile.get("values_count")
        values = profile.get("values", [] if count == 0 else None)
        if (not isinstance(values, list) or not all(isinstance(v, str) for v in values)
                or (isinstance(count, int) and len(values) < count)):
            raise DeviceError("rejected", f"Netskope did not list every value of {name}.")
        return {"id": key, "type": profile["type"], "values": values,
                "status": profile.get("status")}

    def check(self):
        self._profile()

    def list_entries(self):
        profile = self._profile()
        return _entries(profile["values"]) if profile else set()

    # ── Writing ──

    def _create(self, values: list):
        self._call("POST", params={"interactive": "true", "details": "false"},
                   expect=(201, 202),
                   json={"name": self.connection.object_name, "description": OWNER,
                         "type": "insensitive", "values": values})

    def _replace(self, profile: dict, values: list):
        self._call("PATCH", f"/{quote(profile['id'], safe='')}",
                   params={"interactive": "true", "details": "false"},
                   expect=(200, 202), json={"type": profile["type"], "values": values})

    def _write(self, profile, values: list):
        """Save as pending. Returns the refusal, if any; the next read decides."""
        try:
            if profile is None:
                self._create(values)
            else:
                self._replace(profile, values)
        except DeviceError as error:
            if error.kind != "rejected":
                raise
            logger.warning("The destination profile was not saved: %s", error)
            return str(error)
        return None

    def _deploy(self, profile):
        """Apply this profile's pending changes, including an earlier run's."""
        if not (self.connection.auto_deploy and profile and profile["status"] != "applied"):
            return
        reply = self.json(self._call(
            "POST", "/deploy", timeout=DEPLOY_TIMEOUT,
            json={"ids": [profile["id"]], "change_note": "IP Active Response"}))
        applied = reply.get("applied")
        if not isinstance(applied, list) or profile["id"] not in map(str, applied):
            raise DeviceError("rejected", "Netskope did not confirm that the profile "
                                          "was applied.")

    def _failure(self, error: DeviceError, results: dict) -> DeviceError:
        if self.connection.auto_deploy:  # nothing is confirmed to be in force
            results["success"], results["skipped"] = [], []
        return http_error(error, "Change failed", results)

    def add_rules_bulk(self, ip_addresses):
        results = {"success": [], "skipped": [], "failed": []}
        pending = {}  # network -> addresses as given
        try:
            profile = self._profile()  # read before anything is written
            values = list(profile["values"]) if profile else []
            present = _entries(values)
            lines = [v for v in values if v.strip() and not v.startswith(("#", ";"))]
            room = MAX_VALUES - len(lines)
            size = sum(len(v.encode()) + 1 for v in values)
            new = []
            for ip in ip_addresses:
                entry = network(ip)
                if ipaddress.ip_network(entry).version != 4:
                    results["failed"].append({"ip": ip, "error": "IPv6 is not supported."})
                elif entry in present:
                    results["skipped"].append(ip)
                elif entry in pending:
                    pending[entry].append(ip)
                elif room <= 0 or size + len(_line(entry)) + 1 > MAX_BYTES:
                    results["failed"].append({"ip": ip, "error":
                        f"The destination profile is full ({MAX_VALUES} destinations "
                        "or 10 MB)."})
                else:
                    room -= 1
                    size += len(_line(entry)) + 1
                    pending[entry] = [ip]
                    new.append(_line(entry))
            if new:
                refusal = self._write(profile, values + new)
                profile = self._profile()
                now = _entries(profile["values"]) if profile else set()
                for entry, ips in pending.items():
                    if entry in now:
                        results["success"] += ips
                    else:
                        results["failed"] += [
                            {"ip": ip, "error": refusal or "The profile does not hold "
                                                           "the address."} for ip in ips]
            self._deploy(profile)
        except DeviceError as error:
            raise self._failure(error, results)
        return results

    def remove_rules_bulk(self, ip_addresses):
        results = {"success": [], "skipped": [], "failed": []}
        pending = {}
        try:
            profile = self._profile()
            values = list(profile["values"]) if profile else []
            present = _entries(values)
            for ip in ip_addresses:
                entry = network(ip)
                if entry in present:
                    pending.setdefault(entry, []).append(ip)
                else:
                    results["skipped"].append(ip)
            if pending:
                refusal = self._write(
                    profile, [v for v in values if _entry(v) not in pending])
                profile = self._profile()
                if profile is None:
                    raise DeviceError("rejected", "The destination profile is gone.")
                now = _entries(profile["values"])
                for entry, ips in pending.items():
                    if entry not in now:
                        results["success"] += ips
                    else:
                        results["failed"] += [
                            {"ip": ip, "error": refusal or "The profile still holds "
                                                           "the address."} for ip in ips]
            self._deploy(profile)
        except DeviceError as error:
            raise self._failure(error, results)
        return results


SPEC = VendorSpec(
    device_type="netskope",
    label="Netskope",
    summary="Destination profile via REST API v2",
    api_name="Netskope REST API v2",
    doc_sources=(
        "https://docs.netskope.com/en/destination-profile",
        "https://docs.netskope.com/en/rest-api-v2-overview-312207",
        "https://github.com/netskopeoss/terraform-provider-netskope/blob/main/"
        "internal/sdk/destinationprofile.go",
    ),
    block_methods=(BlockMethod("address_group", "Destination profile", limit=MAX_VALUES),),
    create_client=NetskopeClient,
    fields=(
        Field("token", "REST API v2 token", "password", secret=True, required=True,
              max_length=512,
              help="With read and write access to /api/v2/profiles/destinations."),
    ),
    object_name=ObjectName(
        "Destination profile", maximum=100,
        reference="reference it in a Real-time Protection or Cloud Firewall block policy"),
    host="Tenant hostname",
    port=None,
    cloud=True,
    tls_optional=False,
    ipv6=False,
    deploy=Deploy("Apply destination profile changes", affects_unrelated=True),
    supports_reconcile=True,
    icon="bi-cloud",
)
