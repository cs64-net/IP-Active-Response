"""Aruba AOS-CX client (REST API).

Object groups use /rest/v10.10 (AOS-CX 10.10 or later). Blackhole routes use
/rest/v10.17, the first version that documents a static route ``name``.

Endpoints:
    POST /login, POST /logout
    GET, POST /system/acl_object_groups
    PUT /system/acl_object_groups/{name},{ipv4|ipv6}
    GET, POST /system/vrfs/{vrf}/static_routes
    DELETE /system/vrfs/{vrf}/static_routes/{prefix}
    POST /system/vrfs/{vrf}/static_routes/{prefix}/static_nexthops
    PUT /fullconfigs/startup-config?from=/rest/{version}/fullconfigs/running-config
Authentication: login with the header ``x-use-csrf-token: true``, then the session
cookie and the returned ``X-Csrf-Token``. The credentials are sent as a form body,
as HPE's pyaoscx SDK does, so that the password is not in the URL. The user must
be in the administrators group and the REST access mode must be read-write.
Limits: six concurrent sessions per user (48 per switch), so every operation logs
out. Group names have up to 64 characters. No entry limit is documented; a group
the switch cannot program reports the state ``rejected``.

Entries are written as address/mask, hosts included: the 10.10 reference also
accepts a bare address, the latest one lists only address/mask and says that an
invalid format is accepted without an error.

Ownership. An ACL object group has no description field, so the application's
groups are recognised by entry sequence numbers of 4000000000 and up (kept in the
configuration; the CLI range ends at 4294967295), or by a ``cfg_version`` in a
reserved band (covers an empty group; the switch may not keep it over a restart).
A blackhole route is created with the name OWNER_NAME, and its next hop has type
``nullroute`` and the tag OWNER_TAG. A named route without a next hop is an
unfinished one of ours. Any other route is left alone.

Sources:
    https://developer.arubanetworks.com/aoscx/docs/introduction.md
    https://developer.arubanetworks.com/aoscx/docs/api-versioning.md
    https://developer.arubanetworks.com/aoscx/docs/api-methods-features.md
    https://developer.arubanetworks.com/aoscx/v10.10/reference/get_system-acl-object-groups.md
    https://developer.arubanetworks.com/aoscx/v10.10/reference/post_system-acl-object-groups.md
    https://developer.arubanetworks.com/aoscx/v10.10/reference/put_system-acl-object-groups-acl-object-group-name-acl-object-group-object-type.md
    https://developer.arubanetworks.com/aoscx/reference/put_system-acl-object-groups-acl-object-group-name-acl-object-group-object-type.md
    https://developer.arubanetworks.com/aoscx/v10.10/reference/put_fullconfigs-to.md
    https://developer.arubanetworks.com/aoscx/v10.17/reference/get_system-vrfs-vrf-name-static-routes.md
    https://developer.arubanetworks.com/aoscx/v10.17/reference/post_system-vrfs-vrf-name-static-routes.md
    https://developer.arubanetworks.com/aoscx/v10.17/reference/post_system-vrfs-vrf-name-static-routes-static-route-prefix-static-nexthops.md
    https://developer.arubanetworks.com/aoscx/v10.17/reference/get_system-vrfs-vrf-name-static-routes-static-route-prefix-static-nexthops-static-nexthop-id.md
    https://developer.arubanetworks.com/aoscx/v10.17/reference/delete_system-vrfs-vrf-name-static-routes-static-route-prefix.md
    https://developer.arubanetworks.com/aoscx/v10.17/reference/put_fullconfigs-to.md
    https://github.com/aruba/pyaoscx/blob/master/pyaoscx/session.py
    https://github.com/aruba/pyaoscx/blob/master/pyaoscx/static_route.py
    https://github.com/aruba/pyaoscx/blob/master/pyaoscx/static_nexthop.py
    https://arubanetworking.hpe.com/techdocs/AOS-CX/10.13/HTML/acls_6300-6400-8100-8360/Content/Chp_ACLs/ACLs_cmds/obj-gro-ip-add.htm
        (sequence number range; read as a search excerpt, the site refuses
        automated requests)
Checked: 2027-01-02
Logo: https://github.com/homarr-labs/dashboard-icons/blob/main/svg/aruba.svg,
    Apache-2.0; a trademark of HPE, used only to identify the device type
"""

import ipaddress
import secrets
import time
from contextlib import contextmanager
from urllib.parse import quote

from clients.errors import DeviceError
from clients.http_errors import http_error
from clients.vendors import BlockMethod, Field, ObjectName, VendorSpec
from clients.vendors._client import VendorClient, network

GROUP_API = "/rest/v10.10"
ROUTE_API = "/rest/v10.17"
GROUPS = f"{GROUP_API}/system/acl_object_groups"
FAMILIES = {4: "ipv4", 6: "ipv6"}
FIRST_SEQUENCE = 4_000_000_000
LAST_SEQUENCE = 4_294_967_295
VERSION_BASE = 4_000_000_000_000_000
VERSION_SPAN = 1_000_000_000_000
OWNER_NAME = "IP_ACTIVE_RESPONSE"
OWNER_TAG = 1_229_341_011
PENDING = ("in_progress", "rejected", "canceled")
SETTLE_READS = 4


def _incomplete():
    return DeviceError("rejected", "The switch sent an incomplete reply.")


def _entry(value):
    """A group entry (address, or address/mask) as a network, or None if unusable."""
    address, _, mask = str(value).strip().partition("/")
    try:
        if ":" in mask:  # IPv6 mask in address notation
            bits = int(ipaddress.IPv6Address(mask))
            length = bin(bits).count("1")
            if bits != ((1 << length) - 1) << (128 - length):
                return None
            mask = str(length)
        return network(f"{address}/{mask}" if mask else address)
    except ValueError:
        return None


def _spelled(entry):
    """The documented spelling: address/mask."""
    value = ipaddress.ip_network(entry)
    return f"{value.network_address}/{value.netmask}"


def _owned(group):
    version = group.get("cfg_version")
    if isinstance(version, int) and VERSION_BASE <= version < VERSION_BASE + VERSION_SPAN:
        return True
    sequences = group["cfg_addresses"]
    return bool(sequences) and all(int(s) >= FIRST_SEQUENCE for s in sequences)


def _state(group):
    return (group.get("status") or {}).get("state")


class ArubaCxClient(VendorClient):

    @property
    def _routes(self):
        return self.connection.block_method == "null_route"

    @property
    def _api(self):
        return ROUTE_API if self._routes else GROUP_API

    @property
    def _vrf_path(self):
        vrf = quote(self.connection.settings.get("vrf") or "default", safe="")
        return f"{ROUTE_API}/system/vrfs/{vrf}"

    @property
    def _routes_path(self):
        return f"{self._vrf_path}/static_routes"

    @contextmanager
    def _login(self):
        response = self.request(
            "POST", f"{self._api}/login", headers={"x-use-csrf-token": "true"},
            data={"username": self.connection.settings["username"],
                  "password": self.connection.secrets["password"]})
        token = response.headers.get("X-Csrf-Token")
        if not token:
            raise DeviceError("rejected", "The switch did not confirm the login.")
        self.session.headers["x-csrf-token"] = token
        try:
            yield
        finally:
            try:
                self.request("POST", f"{self._api}/logout")
            except DeviceError:
                pass  # the switch expires idle sessions
            self.session.headers.pop("x-csrf-token", None)
            self.session.cookies.clear()

    def check(self):
        with self._login():
            path = self._routes_path if self._routes else GROUPS
            self.json(self.request("GET", path))

    def list_entries(self):
        with self._login():
            if self._routes:
                return self._read_routes()[0]
            found = set()
            for group in self._read_groups().values():
                # Until a change is applied, the data path holds the old entries
                key = "cur_addresses" if _state(group) in PENDING else "cfg_addresses"
                found |= {_entry(v) for v in (group.get(key) or {}).values()} - {None}
            return found

    def add_rules_bulk(self, ip_addresses):
        return self._bulk(ip_addresses, adding=True)

    def remove_rules_bulk(self, ip_addresses):
        return self._bulk(ip_addresses, adding=False)

    def _bulk(self, ips, adding):
        results = {"success": [], "skipped": [], "failed": []}
        save = bool(self.connection.settings.get("save_config"))
        try:
            with self._login():
                change = self._change_routes if self._routes else self._change_groups
                change(ips, adding, results)
                # Also when all were skipped: an earlier save may have failed
                if save:
                    self.request("PUT", f"{self._api}/fullconfigs/startup-config",
                                 params={"from": f"{self._api}/fullconfigs/running-config"})
        except DeviceError as error:
            if save:  # not applied for good until the configuration is saved
                results["success"], results["skipped"] = [], []
            raise http_error(error, "Change failed", results)
        return results

    # Object groups

    def _read_groups(self):
        """The application's groups as ``{"ipv4"|"ipv6": group}``."""
        reply = self.json(self.request("GET", GROUPS, params={"depth": 2}))
        found = {}
        for group in reply.values():
            if not (isinstance(group, dict) and isinstance(group.get("name"), str)
                    and isinstance(group.get("object_type"), str)):
                raise _incomplete()
            if (group["name"] != self.connection.object_name
                    or group["object_type"] not in FAMILIES.values()):
                continue
            entries = group.get("cfg_addresses", False)
            if entries is None:
                group["cfg_addresses"] = entries = {}
            if not (isinstance(entries, dict) and all(s.isdigit() for s in entries)):
                raise _incomplete()
            if not _owned(group):
                raise DeviceError("config", f"The object group '{group['name']}' was not "
                                            "created by this application; choose another name.")
            found[group["object_type"]] = group
        return found

    def _change_groups(self, ips, adding, results):
        groups = self._read_groups()  # both are checked before anything is written
        for version, family in FAMILIES.items():
            wanted = [ip for ip in ips if ipaddress.ip_network(network(ip)).version == version]
            if wanted:
                self._change_group(family, groups.get(family), wanted, adding, results)

    def _change_group(self, family, group, ips, adding, results):
        entries = dict(group["cfg_addresses"]) if group else {}
        present = {_entry(v) for v in entries.values()}
        last = max([FIRST_SEQUENCE - 10, *(int(s) for s in entries)])
        changed, done, skipped = set(), [], []
        for ip in ips:
            entry = network(ip)
            if (entry in present) == adding:
                (done if entry in changed else skipped).append(ip)
                continue
            if adding:
                last += 10
                if last > LAST_SEQUENCE:
                    raise DeviceError("capacity", "No sequence numbers are left in the group.")
                entries[str(last)] = _spelled(entry)
                present.add(entry)
            else:
                entries = {s: v for s, v in entries.items() if _entry(v) != entry}
                present.discard(entry)
            changed.add(entry)
            done.append(ip)

        # A group the switch has not applied is sent again
        if changed or (group and _state(group) in PENDING):
            self._write_group(family, group, entries)
        results["success"] += done
        results["skipped"] += skipped

    def _write_group(self, family, group, entries):
        name = self.connection.object_name
        version = VERSION_BASE + secrets.randbelow(VERSION_SPAN)
        body = {"cfg_addresses": entries, "cfg_version": version}
        if group:
            body["vsx_sync"] = group.get("vsx_sync") or []  # PUT replaces every attribute
            self.request("PUT", f"{GROUPS}/{quote(name, safe='')},{family}",
                         expect=(200, 204), json=body)
        else:
            self.request("POST", GROUPS, expect=(201,),
                         json={"name": name, "object_type": family, **body})
        wanted = {s: _entry(v) for s, v in entries.items()}
        for attempt in range(SETTLE_READS):
            written = self._read_groups().get(family)
            if (not written or written.get("cfg_version") != version
                    or {s: _entry(v) for s, v in written["cfg_addresses"].items()} != wanted):
                raise DeviceError("rejected", "The switch did not confirm the object group.")
            if _state(written) not in PENDING:
                return
            if attempt < SETTLE_READS - 1:
                time.sleep(1)
        if _state(written) == "in_progress":
            raise DeviceError("rejected", "The switch has not finished applying the group.")
        raise DeviceError("capacity", "The switch could not apply the object group: "
                                      f"{str(written['status'].get('message', ''))[:200]}")

    # Blackhole routes

    def _read_routes(self):
        """``(ours, foreign, unfinished)`` sets of prefixes."""
        reply = self.json(self.request("GET", self._routes_path, params={"depth": 3}))
        ours, foreign, unfinished = set(), set(), set()
        for route in reply.values():
            if not (isinstance(route, dict) and isinstance(route.get("prefix"), str)
                    and "static_nexthops" in route):
                raise _incomplete()
            hops = route["static_nexthops"] or {}
            if not (isinstance(hops, dict) and all(
                    isinstance(h, dict) and "type" in h for h in hops.values())):
                raise _incomplete()
            named = route.get("name") == OWNER_NAME
            if named and not hops:
                unfinished.add(network(route["prefix"]))
            elif named and all(h["type"] == "nullroute" and h.get("tag") == OWNER_TAG
                               for h in hops.values()):
                ours.add(network(route["prefix"]))
            else:
                foreign.add(network(route["prefix"]))
        return ours, foreign, unfinished

    def _change_routes(self, ips, adding, results):
        ours, foreign, unfinished = self._read_routes()
        for ip in ips:
            entry = network(ip)
            # An unfinished route blocks nothing, but removing has to delete it
            if (entry in ours if adding else entry not in ours | unfinished):
                results["skipped"].append(ip)
                continue
            if adding and entry in foreign:
                results["failed"].append({"ip": ip, "error": "A route for this prefix that "
                                          "this application did not create already exists."})
                continue
            path = f"{self._routes_path}/{quote(entry, safe='')}"
            try:
                if adding:
                    if entry not in unfinished:
                        family = FAMILIES[ipaddress.ip_network(entry).version]
                        self.request("POST", self._routes_path, expect=(201,), json={
                            "prefix": entry, "vrf": self._vrf_path,
                            "address_family": family, "name": OWNER_NAME})
                    self.request("POST", f"{path}/static_nexthops", expect=(201,),
                                 json={"id": 0, "type": "nullroute", "tag": OWNER_TAG})
                    unfinished.discard(entry)
                    ours.add(entry)
                else:
                    self.request("DELETE", path, expect=(204,))
                    unfinished.discard(entry)
                    ours.discard(entry)
                results["success"].append(ip)
            except DeviceError as error:
                if error.kind != "rejected":
                    raise
                results["failed"].append({"ip": ip, "error": str(error)})


SPEC = VendorSpec(
    device_type="aruba_cx",
    label="Aruba AOS-CX",
    summary="Address object group or blackhole routes via REST API",
    api_name="AOS-CX REST API",
    doc_sources=(
        "https://developer.arubanetworks.com/aoscx/docs/introduction.md",
        "https://developer.arubanetworks.com/aoscx/v10.10/reference/"
        "get_system-acl-object-groups.md",
        "https://developer.arubanetworks.com/aoscx/v10.17/reference/"
        "post_system-vrfs-vrf-name-static-routes.md",
    ),
    block_methods=(
        BlockMethod("address_group", "Address object group"),
        BlockMethod("null_route", "Blackhole routes (AOS-CX 10.17 or later)",
                    uses_object=False),
    ),
    create_client=ArubaCxClient,
    fields=(
        Field("username", "Username", required=True),
        Field("password", "Password", "password", secret=True, required=True),
        Field("vrf", "VRF (blackhole routes)", default="default", fixed=True,
              routes_only=True,
              pattern=r"[A-Za-z0-9_-]+", max_length=32),
        Field("save_config", "Save the running configuration", "checkbox", default=False,
              help="Keeps blocks over a restart. Saving also keeps any other unsaved "
                   "changes on the switch."),
    ),
    object_name=ObjectName("Address object group", maximum=64),
    supports_reconcile=True,
)
