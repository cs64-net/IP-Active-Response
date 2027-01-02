"""VyOS 1.4 (sagitta) and 1.5 (circinus) client for the HTTPS REST API.

Endpoints: every call is an HTTPS POST of the form fields ``data`` (JSON) and
``key``. The reply is ``{"success": bool, "data": ..., "error": ...}``.

- ``/retrieve`` ``{"op": "exists" | "showConfig", "path": [...]}``. showConfig
  answers 400 "Configuration under specified path is empty" when nothing is
  configured there.
- ``/configure`` ``[{"op": "set" | "delete", "path": [...]}, ...]``. One request
  is one commit. A failed commit changes nothing within one component (here
  either ``firewall`` or ``protocols``).
- ``/config-file`` ``{"op": "save"}`` writes the running configuration to
  ``/config/config.boot``.

Configuration used:

- ``firewall group network-group|ipv6-network-group <name> network <CIDR>`` and
  ``... description <text>``. The description marks the application's groups.
- ``protocols static route|route6 <prefix> blackhole tag <1-4294967295>``. The
  tag marks the application's routes. A static redistribution on the router also
  applies to these routes.

Authentication: an API key (``service https api keys id <id> key <key>``). VyOS
1.5 also needs ``service https api rest``. Every key has full permissions.
Limits: no documented maximum of group members or static routes. A request body
may be 1 MB by default (``service https request-body-size-limit``); the
documentation advises moderately sized requests.

A commit puts a change in force. The save that follows makes it survive a
reboot, and also keeps any other committed but unsaved change on the router.

Sources:
https://docs.vyos.io/en/1.4/automation/vyos-api.html
https://docs.vyos.io/en/1.5/automation/vyos-api.html
https://docs.vyos.io/en/1.5/configuration/service/https.html
https://docs.vyos.io/en/1.4/configuration/firewall/groups.html
https://docs.vyos.io/en/1.4/configuration/protocols/static.html
https://github.com/vyos/vyos-1x/blob/sagitta/interface-definitions/include/static/static-route-blackhole.xml.i
https://github.com/vyos/vyos-1x/blob/circinus/interface-definitions/include/static/static-route-blackhole.xml.i
https://github.com/vyos/vyos-1x/blob/sagitta/src/services/vyos-http-api-server
Checked: 2027-01-01
Logo: https://commons.wikimedia.org/wiki/File:VyOS_logo.svg, public domain
(simple geometry); VyOS trademark.
"""

import json

from clients.errors import DeviceError
from clients.http_errors import http_error
from clients.vendors import BlockMethod, Deploy, Field, ObjectName, VendorSpec
from clients.vendors._client import VendorClient, network

OWNER = "ip-active-response"  # description of the application's groups
ROUTE_TAG = "1229996370"  # tag of the application's routes ("IPAR" in ASCII)
EMPTY = "Configuration under specified path is empty"
COMMIT_TIMEOUT = 90  # seconds; a commit takes far longer than a read
GROUP_KINDS = ("network-group", "ipv6-network-group")
ROUTE_KINDS = ("route", "route6")


def _incomplete():
    return DeviceError("rejected", "The device sent an unreadable configuration.")


def _child(node, key):
    """The sub-node *key* of a configuration node; absent is empty."""
    value = node.get(key, {})
    if not isinstance(value, dict):
        raise _incomplete()
    return value


def _network(value):
    try:
        return network(value)
    except ValueError:
        raise _incomplete() from None


class VyOSClient(VendorClient):

    def _post(self, path, data, *, expect=(200,), **kwargs):
        form = {"data": json.dumps(data), "key": self.connection.secrets["api_key"]}
        response = self.request("POST", path, data=form, expect=expect, **kwargs)
        return response.status_code, self.json(response)

    def _change(self, path, data):
        _, reply = self._post(path, data, timeout=COMMIT_TIMEOUT)
        if reply.get("success") is not True:
            raise DeviceError("rejected", f"{path} was not confirmed: "
                                          f"{str(reply.get('error'))[:200]}")

    def _show(self, path):
        status, reply = self._post("/retrieve", {"op": "showConfig", "path": path},
                                   expect=(200, 400))
        if status == 400 and EMPTY in str(reply.get("error")):
            return {}
        if status != 200 or reply.get("success") is not True \
                or not isinstance(reply.get("data"), dict):
            raise DeviceError("rejected", f"The configuration could not be read: "
                                          f"{str(reply.get('error'))[:200]}")
        return reply["data"]

    def check(self):
        _, reply = self._post("/retrieve", {"op": "exists",
                                            "path": ["service", "https", "api"]})
        if reply.get("success") is not True or reply.get("data") is not True:
            raise DeviceError("rejected", "Not a VyOS HTTPS API.")

    @property
    def _routes(self):
        return self.connection.block_method == "null_route"

    def _state(self):
        """``(present, new_groups, foreign)``.

        *present* maps each address the application holds to the path that
        removes it. *new_groups* lists the group kinds still to be created.
        *foreign* holds the prefixes of other people's static routes.
        """
        present, new_groups, foreign = {}, set(), set()
        if self._routes:
            static = self._show(["protocols", "static"])
            for kind in ROUTE_KINDS:
                routes = _child(static, kind)
                for prefix in routes:
                    node = _child(routes, prefix)
                    if str(_child(node, "blackhole").get("tag")) != ROUTE_TAG:
                        foreign.add(_network(prefix))
                        continue
                    path = ["protocols", "static", kind, prefix]
                    # Keep whatever somebody else has added to our route
                    if set(node) != {"blackhole"}:
                        path.append("blackhole")
                    present[_network(prefix)] = path
            return present, new_groups, foreign

        groups = self._show(["firewall", "group"])
        name = self.connection.object_name
        for kind in GROUP_KINDS:
            named = _child(groups, kind)
            if name not in named:
                new_groups.add(kind)
                continue
            group = _child(named, name)
            if group.get("description") != OWNER:
                raise DeviceError("config", f"The {kind} '{name}' was not created by this "
                                            "application; choose another name.")
            members = group.get("network", [])
            # A single value may be a string rather than a list
            members = [members] if isinstance(members, str) else members
            if not isinstance(members, list):
                raise _incomplete()
            for member in members:
                present[_network(member)] = ["firewall", "group", kind, name, "network", member]
        return present, new_groups, foreign

    def list_entries(self):
        return set(self._state()[0])

    def add_rules_bulk(self, ip_addresses):
        return self._bulk(ip_addresses, adding=True)

    def remove_rules_bulk(self, ip_addresses):
        return self._bulk(ip_addresses, adding=False)

    def _add_ops(self, entry, new_groups):
        v6 = ":" in entry
        if self._routes:
            path = ["protocols", "static", ROUTE_KINDS[v6], entry, "blackhole", "tag", ROUTE_TAG]
            return [{"op": "set", "path": path}]
        kind = GROUP_KINDS[v6]
        group = ["firewall", "group", kind, self.connection.object_name]
        ops = []
        if kind in new_groups:
            new_groups.discard(kind)
            ops.append({"op": "set", "path": [*group, "description", OWNER]})
        ops.append({"op": "set", "path": [*group, "network", entry]})
        return ops

    def _bulk(self, ips, adding):
        present, new_groups, foreign = self._state()  # raises before anything is written
        results = {"success": [], "skipped": [], "failed": []}
        ops, pending, queued = [], [], set()
        for ip in ips:
            entry = network(ip)
            if (entry in present) == adding:
                results["skipped"].append(ip)
            elif adding and entry in foreign:
                results["failed"].append({"ip": ip, "error": (
                    "A static route for this destination already exists that this "
                    "application did not create.")})
            else:
                pending.append(ip)
                if entry not in queued:
                    queued.add(entry)
                    ops += (self._add_ops(entry, new_groups) if adding
                            else [{"op": "delete", "path": present[entry]}])
        try:
            if ops:
                try:
                    self._change("/configure", ops)
                    results["success"] = pending
                except DeviceError as error:
                    if error.kind != "rejected":
                        raise
                    results["failed"] += [{"ip": ip, "error": str(error)} for ip in pending]
            # Also when all were skipped: an earlier save may have failed
            self._change("/config-file", {"op": "save"})
        except DeviceError as error:
            results["success"], results["skipped"] = [], []  # nothing is confirmed unsaved
            raise http_error(error, "Change failed", results)
        return results


SPEC = VendorSpec(
    device_type="vyos",
    label="VyOS",
    summary="Firewall network groups or blackhole routes via the HTTPS API",
    api_name="VyOS HTTPS API",
    doc_sources=(
        "https://docs.vyos.io/en/1.4/automation/vyos-api.html",
        "https://docs.vyos.io/en/1.5/automation/vyos-api.html",
        "https://docs.vyos.io/en/1.4/configuration/firewall/groups.html",
        "https://docs.vyos.io/en/1.4/configuration/protocols/static.html",
    ),
    block_methods=(
        BlockMethod("address_group", "Firewall network group"),
        BlockMethod("null_route", "Blackhole routes", uses_object=False),
    ),
    create_client=VyOSClient,
    fields=(
        Field("api_key", "API key", "password", secret=True, required=True,
              help="From 'service https api keys id <id> key <key>'. VyOS 1.5 also "
                   "needs 'service https api rest'."),
    ),
    object_name=ObjectName("Network group", maximum=63,
                           reference="match it as source group network-group in a drop rule"),
    deploy=Deploy("Save configuration", affects_unrelated=False),
    batch_size=100,
    supports_reconcile=True,
)
