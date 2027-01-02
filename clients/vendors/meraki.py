"""Cisco Meraki MX client: policy object groups through the Dashboard API v1.

Each address is a network policy object of type ``cidr``; the objects are held
in policy object groups of the organisation. Firewall rules are never read or
changed (a rule update replaces the whole rule list), so an administrator
references the groups in a deny L3 rule.

Endpoints, below ``/api/v1/organizations/{organizationId}/policyObjects``:
GET and POST on the collection, DELETE ``/{policyObjectId}``, GET and POST on
``/groups`` and PUT ``/groups/{policyObjectGroupId}``. A group PUT replaces its
``objectIds``, so the group is read first and read again to confirm the change.
Authentication: ``Authorization: Bearer <API key>``.
Hosts: api.meraki.com, or the Canada, China, India or US FedRAMP host, chosen in
the form. Redirects and next-page links (shard hosts such as n123.meraki.com)
are followed only over HTTPS within the chosen region's domain, so the key goes
to no other host.
Pagination: RFC 5988 ``Link`` header; ``perPage`` up to 5000 objects, 1000 groups.
Rate limits: 10 requests a second per organisation; 429 with ``Retry-After``.
Limits: 150 objects in a group. Meraki's API reference does not state that
number; it comes from the Cisco community and the script below, and is applied
here. A limit on objects or groups per organisation was not found; a refusal is
reported for each address.
IPv6: policy objects do not support it.

Policy objects and groups have no description, so the names mark ownership:
objects are ``ipar_<address>_<prefix>`` with ``.`` and ``:`` written as ``-``,
and groups are ``<name>_ipar_<number>``. Nothing else is changed.

Sources:
https://developer.cisco.com/meraki/api-v1/getting-started/
https://developer.cisco.com/meraki/api-v1/pagination/
https://developer.cisco.com/meraki/api-v1/rate-limit/
https://developer.cisco.com/meraki/api-v1/create-organization-policy-objects-group/
https://github.com/meraki/openapi/blob/master/openapi/spec3.json (version 1.77.0)
https://documentation.meraki.com/SASE_and_SD-WAN/MX/Design_and_Configure/Configuration_Guides/Firewall_and_Traffic_Shaping/Network_Objects_Configuration_Guide
https://documentation.meraki.com/SASE_and_SD-WAN/MX/Design_and_Configure/Configuration_Guides/Firewall_and_Traffic_Shaping/IPv6_Support_on_MX_Security_and_SDWAN_Platforms_Security
https://community.cisco.com/t5/routing-and-sd-wan/maximum-number-of-policy-object-per-acl/td-p/5539644
https://github.com/clintmann/meraki_policy_objects/blob/main/create_policy_objects.py
Checked: 2027-01-02
Logo: https://commons.wikimedia.org/wiki/File:Meraki_Logo_2016_transparent.svg,
public domain (below the threshold of originality); a Cisco trademark.
"""

import ipaddress
import logging
import re
from urllib.parse import urljoin, urlsplit

from clients.errors import DeviceError
from clients.http_errors import http_error
from clients.vendors import BlockMethod, Field, ObjectName, VendorSpec
from clients.vendors._client import VendorClient, network

logger = logging.getLogger(__name__)

# region -> (API host, the domain redirects may stay in)
REGIONS = {
    "global": ("api.meraki.com", "meraki.com"),
    "canada": ("api.meraki.ca", "meraki.ca"),
    "china": ("api.meraki.cn", "meraki.cn"),
    "india": ("api.meraki.in", "meraki.in"),
    "fedramp": ("api.gov-meraki.com", "gov-meraki.com"),
}
GROUP_SIZE = 150
MAX_GROUPS = 20
MAX_PAGES = 100
MAX_REDIRECTS = 3
OBJECT_PREFIX = "ipar_"
GROUP_MARK = "_ipar_"
_REDIRECTS = (301, 302, 307, 308)
_GROUP_CATEGORY = "NetworkObjectGroup"


def _object_name(entry: str) -> str:
    return OBJECT_PREFIX + entry.replace(".", "-").replace(":", "-").replace("/", "_")


def _entry(record):
    """The network of a policy object the application created, else None."""
    if record.get("category") != "network" or record.get("type") != "cidr":
        return None
    try:
        entry = network(record["cidr"])
    except (KeyError, ValueError):
        return None
    return entry if record.get("name") == _object_name(entry) else None


def _ids(values) -> list:
    return [str(v) for v in values]


class MerakiClient(VendorClient):

    # ── Transport ──

    def _region(self):
        region = REGIONS.get(self.connection.settings.get("region") or "global")
        if region is None:
            raise DeviceError("config", "Unknown Meraki region.")
        return region

    def _trusted(self, url: str) -> str:
        """*url* rebuilt from checked parts; raises unless it is a Meraki host."""
        domain = self._region()[1]
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            parts = port = None
        if (parts is None or parts.scheme != "https" or "@" in parts.netloc
                or port not in (None, 443)
                or not re.fullmatch(rf"(?:[a-z0-9-]+\.)+{re.escape(domain)}",
                                    parts.hostname or "")):
            raise DeviceError("rejected", "Meraki pointed to an unexpected address; "
                                          "the API key was not sent there.")
        query = f"?{parts.query}" if parts.query else ""
        return f"https://{parts.hostname}{parts.path}{query}"

    def _call(self, method: str, url: str, status: int = 200, **kwargs):
        headers = {"Authorization": f"Bearer {self.connection.secrets['api_key']}",
                   "Accept": "application/json"}
        for _ in range(MAX_REDIRECTS + 1):
            url = self._trusted(url)
            response = self.request(method, url, headers=headers,
                                    expect=(status, *_REDIRECTS), **kwargs)
            if response.status_code == status:
                return response
            location = response.headers.get("Location")
            if not location:
                break
            url = urljoin(url, location)
            kwargs.pop("params", None)  # the new address carries its own query
        raise DeviceError("rejected", "Meraki redirected without reaching the resource.")

    def _url(self, path: str = "") -> str:
        organisation = str(self.connection.settings.get("organization_id") or "")
        if not re.fullmatch(r"[0-9]{1,32}", organisation):
            raise DeviceError("config", "The organisation ID must be a number.")
        return (f"https://{self._region()[0]}/api/v1/organizations/{organisation}"
                f"/policyObjects{path}")

    # ── Reading ──

    def _list(self, path: str, per_page: int) -> list:
        url, params, records = self._url(path), {"perPage": per_page}, []
        for _ in range(MAX_PAGES):
            response = self._call("GET", url, params=params)
            page = self.json(response, list)
            if not all(isinstance(r, dict) and r.get("id") and r.get("name") for r in page):
                raise DeviceError("rejected", "Meraki sent an incomplete list.")
            records += page
            following = response.links.get("next")
            if not following:
                return records
            url, params = urljoin(response.url, following["url"]), None
        raise DeviceError("rejected", "Meraki listed too many pages.")

    def _groups(self) -> dict:
        """number -> the application's group of that number."""
        pattern = re.escape(self.connection.object_name + GROUP_MARK) + r"([1-9][0-9]*)"
        groups = {}
        for group in self._list("/groups", 1000):
            match = re.fullmatch(pattern, group["name"])
            if not match:
                continue
            if (group.get("category") != _GROUP_CATEGORY
                    or not isinstance(group.get("objectIds"), list)):
                raise DeviceError("config", f"Policy object group {group['name']} is not a "
                                            "network object group; choose another name.")
            groups[int(match.group(1))] = group
        return groups

    def _objects(self) -> dict:
        """name -> policy object."""
        return {o["name"]: o for o in self._list("", 5000)}

    @staticmethod
    def _present(objects, groups) -> dict:
        """network -> ``(object, group number)`` of the owned objects in our groups."""
        by_id = {str(o["id"]): o for o in objects.values()}
        found = {}
        for number, group in groups.items():
            for member in _ids(group["objectIds"]):
                entry = _entry(by_id.get(member, {}))
                if entry:
                    found[entry] = (by_id[member], number)
        return found

    def check(self):
        self._groups()

    def list_entries(self):
        groups = self._groups()
        return set(self._present(self._objects(), groups)) if groups else set()

    # ── Writing ──

    def _create_group(self, number: int) -> dict:
        name = f"{self.connection.object_name}{GROUP_MARK}{number}"
        group = self.json(self._call(
            "POST", self._url("/groups"), 201,
            json={"name": name, "category": _GROUP_CATEGORY, "objectIds": []}))
        if not group.get("id") or group.get("name") != name:
            raise DeviceError("rejected", "Meraki did not confirm the new group.")
        return {**group, "objectIds": []}

    def _create_object(self, entry: str) -> dict:
        record = self.json(self._call(
            "POST", self._url(), 201,
            json={"name": _object_name(entry), "category": "network",
                  "type": "cidr", "cidr": entry}))
        if not record.get("id") or _entry(record) != entry:
            raise DeviceError("rejected", "Meraki did not confirm the new policy object.")
        return record

    def _write_group(self, group: dict, members: list):
        """Replace the members. A refusal shows when the groups are read again."""
        try:
            self._call("PUT", self._url(f"/groups/{group['id']}"),
                       json={"name": group["name"], "objectIds": members})
        except DeviceError as error:
            if error.kind != "rejected":
                raise
            logger.warning("Group %s was not updated: %s", group["name"], error)

    def _members_now(self) -> set:
        return {m for g in self._groups().values() for m in _ids(g["objectIds"])}

    def add_rules_bulk(self, ip_addresses):
        results = {"success": [], "skipped": [], "failed": []}
        pending = {}  # network -> addresses as given
        try:
            groups, objects = self._groups(), self._objects()  # before anything is written
            present = self._present(objects, groups)
            wanted = int(self.connection.settings.get("groups") or 1)
            room = sum(max(GROUP_SIZE - len(groups[n]["objectIds"]), 0) if n in groups
                       else GROUP_SIZE for n in range(1, wanted + 1))
            ready = {}  # network -> policy object id
            for ip in ip_addresses:
                entry = network(ip)
                name = _object_name(entry)
                if ipaddress.ip_network(entry).version != 4:
                    results["failed"].append({"ip": ip, "error": "IPv6 is not supported."})
                elif entry in present:
                    results["skipped"].append(ip)
                elif entry in pending:
                    pending[entry].append(ip)
                elif name in objects and _entry(objects[name]) != entry:
                    results["failed"].append({"ip": ip, "error":
                        f"Policy object {name} exists and was changed or was not "
                        "created by this application."})
                elif room <= 0:
                    results["failed"].append({"ip": ip, "error":
                        f"The {wanted} group(s) are full ({GROUP_SIZE} objects each)."})
                else:
                    try:
                        record = objects.get(name) or self._create_object(entry)
                    except DeviceError as error:
                        if error.kind != "rejected":
                            raise
                        results["failed"].append({"ip": ip, "error": str(error)})
                        continue
                    room -= 1
                    pending[entry] = [ip]
                    ready[entry] = str(record["id"])
            if pending:
                queue = list(ready.values())
                # All configured groups are made at once, so that one rule can name them
                for number in range(1, wanted + 1):
                    if number not in groups:
                        groups[number] = self._create_group(number)
                for number in range(1, wanted + 1):
                    members = _ids(groups[number]["objectIds"])
                    free = max(GROUP_SIZE - len(members), 0)
                    added, queue = queue[:free], queue[free:]
                    if added:
                        self._write_group(groups[number], members + added)
                now = self._members_now()
                for entry, ips in pending.items():
                    if ready[entry] in now:
                        results["success"] += ips
                    else:
                        results["failed"] += [
                            {"ip": ip, "error": "No group holds the address."} for ip in ips]
        except DeviceError as error:
            raise http_error(error, "Change failed", results)
        return results

    def remove_rules_bulk(self, ip_addresses):
        results = {"success": [], "skipped": [], "failed": []}
        pending, unused = {}, {}  # object id -> addresses / policy object
        try:
            groups, objects = self._groups(), self._objects()
            present = self._present(objects, groups)
            for ip in ip_addresses:
                entry = network(ip)
                record = objects.get(_object_name(entry))
                if entry in present:
                    record = present[entry][0]
                    pending.setdefault(str(record["id"]), []).append(ip)
                else:
                    results["skipped"].append(ip)
                if record and _entry(record) == entry:
                    unused[str(record["id"])] = record
            if pending:
                for group in groups.values():
                    members = _ids(group["objectIds"])
                    kept = [m for m in members if m not in pending]
                    if kept != members:
                        self._write_group(group, kept)
                now = self._members_now()
                for member, ips in pending.items():
                    if member not in now:
                        results["success"] += ips
                    else:
                        results["failed"] += [
                            {"ip": ip, "error": "A group still holds the address."}
                            for ip in ips]
                        unused.pop(member, None)
        except DeviceError as error:
            raise http_error(error, "Change failed", results)
        ours = {str(g["id"]) for g in groups.values()}
        self._delete_objects([o for o in unused.values()
                              if set(_ids(o.get("groupIds") or [])) <= ours])
        return results

    def _delete_objects(self, records: list):
        """Best effort: the addresses are already out of the groups.

        An object that stays (a rule may use it) is reused by a later block.
        """
        for record in records:
            try:
                self._call("DELETE", self._url(f"/{record['id']}"), 204)
            except DeviceError as error:
                logger.warning("Policy object %s was left in Meraki: %s",
                               record["name"], error)
                if error.kind != "rejected":
                    return


SPEC = VendorSpec(
    device_type="meraki",
    label="Cisco Meraki MX",
    summary="Policy object groups via Dashboard API",
    api_name="Meraki Dashboard API v1",
    doc_sources=(
        "https://developer.cisco.com/meraki/api-v1/getting-started/",
        "https://developer.cisco.com/meraki/api-v1/create-organization-policy-objects-group/",
        "https://github.com/meraki/openapi/blob/master/openapi/spec3.json",
    ),
    block_methods=(BlockMethod("address_group", "Policy object groups", limit=GROUP_SIZE),),
    create_client=MerakiClient,
    fields=(
        Field("region", "Dashboard region", "select", default="global", fixed=True,
              choices=(("global", "Global (api.meraki.com)"),
                       ("canada", "Canada (api.meraki.ca)"),
                       ("china", "China (api.meraki.cn)"),
                       ("india", "India (api.meraki.in)"),
                       ("fedramp", "US FedRAMP (api.gov-meraki.com)"))),
        Field("organization_id", "Organization ID", required=True, fixed=True,
              pattern=r"[0-9]{1,32}", max_length=32),
        Field("api_key", "API key", "password", secret=True, required=True,
              help="Of an organization administrator, with API access enabled."),
        Field("groups", "Number of groups", "number", default=1,
              minimum=1, maximum=MAX_GROUPS,
              help=f"Each group holds {GROUP_SIZE} addresses. Reference every group in "
                   "a deny rule, including any you add later."),
    ),
    object_name=ObjectName("Policy object group", maximum=64, suffix=f"{GROUP_MARK}{MAX_GROUPS}",
                           derived=rf"{GROUP_MARK}\d+",
                           reference=f"reference every group named after it with "
                                     f"'{GROUP_MARK}<number>' in a deny L3 firewall rule"),
    host=None,
    port=None,
    cloud=True,
    tls_optional=False,
    ipv6=False,
    batch_size=100,
    supports_reconcile=True,
    icon="bi-cloud",
)
