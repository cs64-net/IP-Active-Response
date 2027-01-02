"""SonicWall (SonicOS 7) client: address groups through the SonicOS API.

Endpoints, all under ``https://<firewall>/api/sonicos``:
``POST /auth`` with ``{"override": bool}`` and ``DELETE /auth`` (log out);
``GET`` and ``POST /address-objects/ipv4`` and ``/ipv6`` with
``{"address_objects": [{"ipv4": {"name", "zone", "host": {"ip"}}}]}``
(``network: {"subnet", "mask"}`` or ``range: {"begin", "end"}`` instead of
``host``); ``DELETE /address-objects/<family>/name/<name>``; ``GET`` and
``POST /address-groups/<family>`` and ``PUT /address-groups/<family>/name/<name>``
with ``{"address_groups": [{"ipv4": {"name", "address_object": {"ipv4":
[{"name"}]}}}]}``; ``GET`` and ``POST /config/pending``; and, only if the Admin
allows taking over, ``POST /start-management`` and ``POST /config-mode``.
Authentication: HTTP Basic on ``POST /auth``, then the session of that login.
The SonicOS API and "RFC-2617 HTTP Basic Access authentication" must be turned
on (Device > Settings > Administration > Audit / SonicOS API), and the account
needs full administrator rights.
Confirmation: every change needs ``status.success`` true in the reply.

Commit: ``POST``, ``PUT`` and ``DELETE`` only stage changes until
``POST /config/pending``. Staged changes are discarded when the session ends, so
there is no way to leave them on the firewall as "staged". The commit applies
whatever is pending, so the client writes only if nothing is pending after login
and commits only if everything pending is its own. It never discards pending
changes, and by default does not take configuration mode from another
administrator. The built-in ``admin`` needs no take over when nobody else is
configuring; other administrators need it (see the non-config users page).

Ownership: the API documents no comment or tag on these objects. The
application's objects are named ``IPAR_<address>``, and its groups contain the
marker object ``IPAR_owner`` (``IPAR_owner6``), which holds a documentation
address. A group without the marker is never changed. The marker takes one of
the group's member places and also keeps the group from being empty.
IPv6 goes into a second group, ``<name>_v6``. IPv6 networks are written as
address ranges, because the documented form of an IPv6 mask was not confirmed.

Limits: 1,000 objects in an address group, nested groups included (SonicWall
knowledge base). The number of address objects depends on the model; the
firewall's refusal is reported per address. No request rate or page size is
documented. The 31 character group name limit is this application's own
cautious choice.

Not confirmed by SonicWall's text, checked at run time by reading the group
again after the commit: that ``PUT`` replaces the member list (third-party
code, second to last URL). Request shapes were also compared with a copy of the
SonicOS 7.0.1 OpenAPI file (last URL) and SonicWall's own tool, as parts of
sonicwall.com could not be read (the field names and the group limit come
from search excerpts of SonicWall's pages).

Sources:
https://www.sonicwall.com/support/technical-documentation/docs/sonicos-7-0-0-0-api/Content/SonicOS_API_Guide/API_Config_Pending/about-modifying-configuration-api.htm
https://www.sonicwall.com/support/technical-documentation/docs/sonicos-7-0-0-0-api/Content/SonicOS_API_Guide/API_Config_Pending/get-pending-changes.htm
https://www.sonicwall.com/support/technical-documentation/docs/sonicos-7-0-0-0-api/Content/SonicOS_API_Guide/API_Config_Pending/post-pending-changes.htm
https://www.sonicwall.com/support/technical-documentation/docs/sonicos-7-0-0-0-api/Content/SonicOS_API_Guide/API_NonConfig_Users/non-config-users.htm
https://www.sonicwall.com/support/knowledge-base/what-is-the-maximum-and-optimal-address-object-group-size/210610153801983
https://github.com/sonicwall/sonicos-automation/blob/main/sonicos/api.py
https://github.com/fbolivar/cksoc/blob/main/sonicwall/block_ip.py
https://github.com/generalsle1n/SonicWallGen7/blob/main/api/openapi.yaml
Checked: 2027-01-02
Logo: https://cdn.jsdelivr.net/npm/simple-icons/icons/sonicwall.svg, CC0
"""

import ipaddress
import logging
from contextlib import contextmanager
from urllib.parse import quote

import requests

from clients.errors import DeviceError
from clients.http_errors import http_error
from clients.vendors import BlockMethod, Deploy, Field, ObjectName, VendorSpec
from clients.vendors._client import VendorClient, network

logger = logging.getLogger(__name__)

API = "/api/sonicos"
PREFIX = "IPAR_"
MAX_MEMBERS = 1000
V6_SUFFIX = "_v6"
# family -> (marker object, the documentation address it holds)
MARKERS = {"ipv4": ("IPAR_owner", "192.0.2.255/32"),
           "ipv6": ("IPAR_owner6", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff/128")}


def _family(entry: str) -> str:
    return f"ipv{ipaddress.ip_network(entry).version}"


def _object_name(entry: str) -> str:
    address, prefix = entry.split("/")
    if int(prefix) != ipaddress.ip_network(entry).max_prefixlen:
        address = f"{address}_{prefix}"
    return PREFIX + address.replace(":", "-")


def _object_body(name: str, entry: str, zone: str) -> dict:
    value = ipaddress.ip_network(entry)
    record = {"name": name, "zone": zone}
    if value.num_addresses == 1:
        record["host"] = {"ip": str(value.network_address)}
    elif value.version == 4:
        record["network"] = {"subnet": str(value.network_address), "mask": str(value.netmask)}
    else:
        record["range"] = {"begin": str(value.network_address),
                           "end": str(value.broadcast_address)}
    return {"address_objects": [{_family(entry): record}]}


def _value(record: dict):
    """The network an address object holds, or None if it cannot be told."""
    try:
        if record.get("host"):
            return network(record["host"]["ip"])
        if record.get("network"):
            return network(f"{record['network']['subnet']}/"
                           f"{record['network']['mask'].lstrip('/')}")
        if record.get("range"):
            ends = (ipaddress.ip_address(record["range"][k]) for k in ("begin", "end"))
            parts = list(ipaddress.summarize_address_range(*ends))
            return str(parts[0]) if len(parts) == 1 else None
    except (AttributeError, KeyError, TypeError, ValueError):
        pass
    return None


def _members(group, family: str) -> list:
    if group is None:
        return []
    return [m["name"] for m in (group.get("address_object") or {}).get(family, [])]


def _member_count(group) -> int:
    return sum(len(items) for key in ("address_object", "address_group")
               for items in ((group or {}).get(key) or {}).values())


class SonicWallClient(VendorClient):

    # ── Session and transport ──

    def _call(self, method: str, path: str, **kwargs) -> dict:
        return self.json(self.request(method, API + path, **kwargs))

    def _change(self, method: str, path: str, **kwargs):
        """A call that is confirmed only by ``status.success``."""
        status = self._call(method, path, **kwargs).get("status")
        if not isinstance(status, dict) or status.get("success") is not True:
            try:
                reason = str(status["info"][0]["message"])[:200]
            except (KeyError, IndexError, TypeError):
                reason = "no reason given"
            raise DeviceError("rejected", f"{method} {path} was not confirmed: {reason}")

    @contextmanager
    def _login(self, configure: bool = False):
        """One API session. Logging out discards what was not committed."""
        take_over = configure and bool(self.connection.settings.get("take_over"))
        self.session = requests.Session()
        self._change("POST", "/auth", json={"override": take_over}, auth=(
            self.connection.settings["username"].encode(),
            self.connection.secrets["password"].encode()))
        try:
            if take_over:
                self._change("POST", "/start-management")
                self._change("POST", "/config-mode")
            yield
        finally:
            try:
                self._change("DELETE", "/auth")
            except DeviceError as error:
                logger.warning("SonicOS logout failed: %s", error)

    # ── Reading ──

    def _list(self, kind: str, family: str) -> dict:
        """``name -> record`` of the address objects or groups of a family."""
        key = kind.replace("-", "_")
        try:
            return {item[family]["name"]: item[family]
                    for item in self._call("GET", f"/{kind}/{family}")[key]}
        except (KeyError, TypeError):
            raise DeviceError("rejected",
                              f"The firewall did not list its {family} {kind}.") from None

    def _objects(self, family: str) -> dict:
        return {name: _value(record)
                for name, record in self._list("address-objects", family).items()}

    def _group_name(self, family: str) -> str:
        return self.connection.object_name + (V6_SUFFIX if family == "ipv6" else "")

    def _own_group(self, groups: dict, family: str):
        """The application's group, or None. Raises if the name is someone else's."""
        group = groups.get(self._group_name(family))
        if group is not None and MARKERS[family][0] not in _members(group, family):
            raise DeviceError(
                "config", f"Address group {self._group_name(family)} was not created by "
                          "this application; choose another name.")
        return group

    def _require_nothing_pending(self):
        if self._call("GET", "/config/pending") != {}:
            raise DeviceError(
                "config", "The firewall has uncommitted changes. Commit or discard them, "
                          "so that they are not applied together with this one.")

    def check(self):
        with self._login():
            self._own_group(self._list("address-groups", "ipv4"), "ipv4")

    def list_entries(self):
        entries = set()
        with self._login():
            for family, (marker, _) in MARKERS.items():
                objects = self._objects(family)
                group = self._own_group(self._list("address-groups", family), family)
                entries |= {objects[name] for name in _members(group, family)
                            if name != marker and objects.get(name)
                            and _object_name(objects[name]) == name}
        return entries

    # ── Writing ──

    def _add_object(self, name: str, entry: str):
        self._change("POST", f"/address-objects/{_family(entry)}",
                     json=_object_body(name, entry, self.connection.settings["zone"]))

    def _write_group(self, family: str, group, names: list):
        """Create the group, or replace its members of this family."""
        name = self._group_name(family)
        record = {"name": name,
                  "address_object": {**((group or {}).get("address_object") or {}),
                                     family: [{"name": n} for n in names]}}
        if group and group.get("address_group"):
            record["address_group"] = group["address_group"]
        path = f"/address-groups/{family}"
        if group is not None:
            path += f"/name/{quote(name, safe='')}"
        self._change("PUT" if group is not None else "POST", path,
                     json={"address_groups": [{family: record}]})

    def _commit(self, written: set):
        """Commit, if everything that is pending is an object this call wrote."""
        pending = self._call("GET", "/config/pending")
        try:
            names = {(item.get("ipv4") or item.get("ipv6"))["name"]
                     for key, items in pending.items()
                     if key in ("address_objects", "address_groups") for item in items}
            foreign = (names - written
                       or set(pending) - {"address_objects", "address_groups"})
        except (AttributeError, KeyError, TypeError):
            foreign = True
        if foreign:
            raise DeviceError(
                "config", "The firewall has uncommitted changes that this application "
                          "did not make; nothing was committed.")
        self._change("POST", "/config/pending")

    def add_rules_bulk(self, ip_addresses):
        results = {"success": [], "skipped": [], "failed": []}
        wanted = {}  # family -> [(address as given, normalised)]
        for ip in ip_addresses:
            entry = network(ip)
            wanted.setdefault(_family(entry), []).append((ip, entry))
        try:
            with self._login(configure=True):
                self._require_nothing_pending()
                state = {}  # everything is read before anything is written
                for family in wanted:
                    objects = self._objects(family)
                    groups = self._list("address-groups", family)
                    state[family] = objects, self._own_group(groups, family)
                written, changed = set(), {}  # family -> object name -> addresses
                for family, (objects, group) in state.items():
                    new = self._stage(family, wanted[family], objects, group, results, written)
                    if new:
                        changed[family] = new
                if changed:
                    self._commit(written)
                    for family, new in changed.items():
                        group = self._own_group(self._list("address-groups", family), family)
                        present = set(_members(group, family))
                        for name, ips in new.items():
                            if name in present:
                                results["success"] += ips
                            else:
                                results["failed"] += [
                                    {"ip": ip, "error": "The group does not hold the address."}
                                    for ip in ips]
        except DeviceError as error:
            raise http_error(error, "Change failed", results)
        return results

    def _stage(self, family, addresses, objects, group, results, written) -> dict:
        """Stage one family's new objects and group; ``object name -> addresses``."""
        marker, marked = MARKERS[family]
        members = _members(group, family)
        room = MAX_MEMBERS - (_member_count(group) if group is not None else 1)
        new = {}
        for ip, entry in addresses:
            name = _object_name(entry)
            if name in objects and objects[name] != entry:
                results["failed"].append({"ip": ip, "error":
                    f"Address object {name} exists and holds another address."})
            elif name in members:
                results["skipped"].append(ip)
            elif name in new:
                new[name].append(ip)
            elif room <= 0:
                results["failed"].append({"ip": ip, "error":
                    f"An address group holds at most {MAX_MEMBERS} objects."})
            else:
                if name not in objects:
                    try:
                        self._add_object(name, entry)
                    except DeviceError as error:
                        if error.kind != "rejected":
                            raise
                        results["failed"].append({"ip": ip, "error": str(error)})
                        continue
                    written.add(name)
                room -= 1
                new[name] = [ip]
        if new:
            names = members + list(new)
            if group is None:
                if marker not in objects:
                    self._add_object(marker, marked)
                    written.add(marker)
                elif objects[marker] != marked:
                    raise DeviceError(
                        "config", f"Address object {marker} was not created by this "
                                  "application.")
                names = [marker] + names
            self._write_group(family, group, names)
            written.add(self._group_name(family))
        return new

    def remove_rules_bulk(self, ip_addresses):
        results = {"success": [], "skipped": [], "failed": []}
        wanted = {}
        for ip in ip_addresses:
            entry = network(ip)
            wanted.setdefault(_family(entry), []).append((ip, entry))
        try:
            with self._login(configure=True):
                self._require_nothing_pending()
                state = {family: (self._objects(family), self._own_group(
                    self._list("address-groups", family), family)) for family in wanted}
                changed, unused, written = {}, [], set()
                for family, (objects, group) in state.items():
                    members = _members(group, family)
                    gone = {}  # object name -> addresses as given
                    for ip, entry in wanted[family]:
                        name = _object_name(entry)
                        ours = objects.get(name) == entry
                        if name not in members:
                            results["skipped"].append(ip)
                        elif not ours:
                            results["failed"].append({"ip": ip, "error":
                                f"Address object {name} was changed on the firewall."})
                            continue
                        else:
                            gone.setdefault(name, []).append(ip)
                        if ours:
                            unused.append((family, name))
                    if gone:
                        self._write_group(family, group,
                                          [m for m in members if m not in gone])
                        written.add(self._group_name(family))
                        changed[family] = gone
                if changed:
                    self._commit(written)
                    for family, gone in changed.items():
                        group = self._own_group(self._list("address-groups", family), family)
                        present = set(_members(group, family))
                        for name, ips in gone.items():
                            if name not in present:
                                results["success"] += ips
                            else:
                                results["failed"] += [
                                    {"ip": ip, "error": "The group still holds the address."}
                                    for ip in ips]
                self._delete_objects(list(dict.fromkeys(unused)))
        except DeviceError as error:
            raise http_error(error, "Change failed", results)
        return results

    def _delete_objects(self, candidates: list):
        """Best effort: the addresses are already out of the group.

        An object that stays is reused by a later block.
        """
        if not candidates:
            return
        try:
            used = {name for family in MARKERS
                    for group in self._list("address-groups", family).values()
                    for kind in MARKERS for name in _members(group, kind)}
            written = set()
            for family, name in candidates:
                if name in used:
                    continue
                try:
                    self._change("DELETE",
                                 f"/address-objects/{family}/name/{quote(name, safe='')}")
                    written.add(name)
                except DeviceError as error:
                    if error.kind != "rejected":
                        raise
                    logger.warning("Address object %s was left on the firewall: %s",
                                   name, error)
            if written:
                self._commit(written)
        except DeviceError as error:
            logger.warning("Unused address objects were left on the firewall: %s", error)


SPEC = VendorSpec(
    device_type="sonicwall",
    label="SonicWall",
    summary="Address group via SonicOS API",
    api_name="SonicOS API",
    doc_sources=(
        "https://www.sonicwall.com/support/technical-documentation/docs/sonicos-7-0-0-0-api/"
        "Content/SonicOS_API_Guide/API_Config_Pending/about-modifying-configuration-api.htm",
        "https://github.com/sonicwall/sonicos-automation/blob/main/sonicos/api.py",
    ),
    block_methods=(BlockMethod("address_group", "Address group", limit=MAX_MEMBERS - 1),),
    create_client=SonicWallClient,
    fields=(
        Field("username", "Administrator", required=True,
              help="Needs full rights. Turn on the SonicOS API with RFC-2617 Basic "
                   "authentication."),
        Field("password", "Password", "password", secret=True, required=True),
        Field("zone", "Zone of new address objects", default="WAN", required=True,
              max_length=63),
        Field("take_over", "Take over configuration mode", "checkbox", default=False,
              help="Needed for administrators other than the built-in admin. It preempts "
                   "whoever is configuring the firewall, who may lose uncommitted changes."),
    ),
    object_name=ObjectName("Address group", maximum=31, suffix=V6_SUFFIX, derived=V6_SUFFIX,
                           reference="reference it (and the _v6 group) in a deny access rule"),
    # The commit runs only while nothing but the application's changes is pending
    deploy=Deploy("Commit pending configuration", affects_unrelated=False),
    batch_size=100,
    supports_reconcile=True,
    icon="bi-shield-lock",
)
