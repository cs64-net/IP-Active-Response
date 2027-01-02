"""VMware NSX client (Policy API of an NSX Manager, not a Global Manager).

Layout on the manager, all in one domain (``default``):

* ``<name>`` is the group to reference in a deny rule. It holds one
  PathExpression naming the member groups below.
* ``<name>_v4_<n>`` and ``<name>_v6_<n>`` each hold one IPAddressExpression.
  The API does not allow IPv4 and IPv6 in one expression, advises against
  several IPAddressExpressions in a group and recommends nested groups. A new
  member group is started when one reaches "Addresses per member group".

Endpoints (under /policy/api/v1/infra/domains/{domain}/groups):

* GET: List Groups for a domain (``cursor``, ``page_size``; ``result_count`` on
  the first page)
* PUT {group}: Create or update a group; an update needs the current ``_revision``
* PATCH {group}/ip-address-expressions/{id}: create the expression
* POST {group}/ip-address-expressions/{id}?action=add|remove with
  ``{"ip_addresses": [...]}``
* DELETE {group}/ip-address-expressions/{id}: used to remove the last
  addresses, as an expression needs at least one

Authentication: HTTP Basic, of a local user or ``user@domain``.

Limits: ``ip_addresses`` of an IPAddressExpression and of an add or remove
request take 1 to 25000 items. The reference adds that the maximum number of IP
addresses applies across all expressions of a group, and that the addresses and
PathExpression paths of a group must stay within the "Config Max" of the Manager
form factor. It publishes no figure for that, and configmax.broadcom.com could
not be read without a browser. The size of a member group is therefore a
setting, 4000 by default: our conservative choice, not a published limit.
Rate limits: 100 requests per second (429) and 40 concurrent requests (503) per
client by default; both are retried.

The write calls document no response body, so every change is confirmed by
reading the groups again.

Sources:
https://developer.broadcom.com/xapis/nsx-t-data-center-rest-api/latest/api_single_page.html
https://developer.broadcom.com/xapis/nsx-t-data-center-rest-api/latest/method_ListGroupForDomain.html
https://developer.broadcom.com/xapis/nsx-t-data-center-rest-api/latest/method_UpdateGroupForDomain.html
https://developer.broadcom.com/xapis/nsx-t-data-center-rest-api/latest/method_PatchGroupIPAddressExpressionForDomain.html
https://developer.broadcom.com/xapis/nsx-t-data-center-rest-api/latest/method_AddorRemoveGroupIPAddresses.html
https://developer.broadcom.com/xapis/nsx-t-data-center-rest-api/latest/method_DeleteGroupIPAddressExpression.html
https://developer.broadcom.com/xapis/nsx-t-data-center-rest-api/latest/types_IPAddressExpression.html
https://developer.broadcom.com/xapis/nsx-t-data-center-rest-api/latest/types_PathExpression.html
https://developer.broadcom.com/xapis/nsx-t-data-center-rest-api/latest/types_Group.html
Checked: 2027-01-02
Logo: https://cdn.jsdelivr.net/npm/simple-icons@16.42.0/icons/vmware.svg, CC0;
filled with the brand colour, viewBox trimmed to the drawing
"""

import ipaddress
import re
import time
from urllib.parse import quote

from clients.errors import DeviceError
from clients.http_errors import http_error
from clients.vendors import BlockMethod, Field, ObjectName, VendorSpec
from clients.vendors._client import RATE_LIMIT_RETRIES, VendorClient, network

OWNER = "ip-active-response"  # description of the groups the application created
MAX_ITEMS = 25000  # documented maximum of an expression and of one request
DEFAULT_GROUP_SIZE = 4000
MAX_PAGES = 1000
_DOCS = "https://developer.broadcom.com/xapis/nsx-t-data-center-rest-api/latest/"


class NsxClient(VendorClient):

    @property
    def _groups_path(self):
        domain = quote(self.connection.settings.get("domain") or "default", safe="")
        return f"/policy/api/v1/infra/domains/{domain}/groups"

    def _path(self, group_id, expression_id=None):
        path = f"{self._groups_path}/{quote(group_id, safe='')}"
        if expression_id is not None:
            path += f"/ip-address-expressions/{quote(expression_id, safe='')}"
        return path

    def _call(self, method, path, **kwargs):
        auth = (self.connection.settings["username"], self.connection.secrets["password"])
        for attempt in range(RATE_LIMIT_RETRIES + 1):
            response = self.request(method, path, auth=auth, expect=(200, 503), **kwargs)
            if response.status_code == 200:
                return response
            if attempt < RATE_LIMIT_RETRIES:  # the manager refused it: safe to repeat
                time.sleep(2 ** attempt)
        raise DeviceError("rejected", f"{method} {path} returned 503: the manager is busy")

    def check(self):
        reply = self.json(self._call("GET", self._groups_path, params={"page_size": 1}))
        if not isinstance(reply.get("results"), list):
            raise DeviceError("rejected", "Not the expected NSX Policy API reply.")

    def _list_groups(self):
        """Every group of the domain, by id; raises if the list is incomplete."""
        groups, params, total, seen = {}, {}, None, set()
        for _ in range(MAX_PAGES):
            reply = self.json(self._call("GET", self._groups_path, params=params))
            results, cursor = reply.get("results"), reply.get("cursor")
            if total is None:
                total = reply.get("result_count")
            if (not isinstance(total, int) or not isinstance(results, list)
                    or not all(isinstance(g, dict) and g.get("id") for g in results)):
                raise DeviceError("rejected", "NSX sent an incomplete group list.")
            groups.update((g["id"], g) for g in results)
            if not cursor:
                break
            if cursor in seen:
                raise DeviceError("rejected", "NSX repeated a page of the group list.")
            seen.add(cursor)
            params = {"cursor": cursor}
        else:
            raise DeviceError("rejected", "NSX listed too many pages.")
        if len(groups) < total:
            raise DeviceError("rejected", "NSX sent a truncated group list.")
        return groups

    @staticmethod
    def _expression(group, kind, key):
        """The only expression of one of our groups, or None if it has none."""
        expressions = group.get("expression") or []
        if not expressions:
            return None
        if (len(expressions) != 1 or expressions[0].get("resource_type") != kind
                or not expressions[0].get("id")
                or not isinstance(expressions[0].get(key), list)):
            raise DeviceError("config", f"Group {group['id']} was changed outside this "
                                        f"application: it should hold one {kind} only.")
        return expressions[0]

    def _state(self):
        name = self.connection.object_name
        groups = self._list_groups()
        parent = groups.get(name)
        if parent is not None and parent.get("description") != OWNER:
            raise DeviceError("config", f"Group {name} was not created by this "
                                        "application; choose another name.")
        if parent is None and any(g.get("display_name") == name for g in groups.values()):
            raise DeviceError("config", f"Another group is already called {name}; "
                                        "choose another name.")
        paths = []
        if parent is not None:
            expression = self._expression(parent, "PathExpression", "paths")
            paths = list(expression["paths"]) if expression else []

        children = {}
        pattern = re.compile(re.escape(name) + r"_v([46])_([1-9]\d*)")
        for group_id, group in groups.items():
            match = pattern.fullmatch(group_id)
            if not match or group.get("description") != OWNER:
                continue
            expression = self._expression(group, "IPAddressExpression", "ip_addresses")
            entries = {}  # address in one spelling -> the spellings on the manager
            for raw in expression["ip_addresses"] if expression else []:
                try:
                    entries.setdefault(network(raw), []).append(raw)
                except ValueError:  # e.g. a range added by hand: counted, never removed
                    pass
            children[group_id] = {
                "family": int(match[1]), "index": int(match[2]),
                "expression": expression["id"] if expression else None,
                "size": len(expression["ip_addresses"]) if expression else 0,
                "entries": entries,
                "linked": self._child_path(group_id) in paths,
            }
        return {"ids": set(groups), "parent": parent, "paths": paths, "children": children}

    def _child_path(self, group_id):
        domain = self.connection.settings.get("domain") or "default"
        return f"/infra/domains/{domain}/groups/{group_id}"

    @staticmethod
    def _present(state, adding):
        """Adding: addresses in force. Removing: addresses in any member group."""
        return {entry for child in state["children"].values()
                if child["linked"] or not adding for entry in child["entries"]}

    def list_entries(self):
        return self._present(self._state(), adding=True)

    def add_rules_bulk(self, ip_addresses):
        return self._bulk(ip_addresses, adding=True)

    def remove_rules_bulk(self, ip_addresses):
        return self._bulk(ip_addresses, adding=False)

    def _bulk(self, ips, adding):
        state = self._state()  # raises before anything is written
        present = self._present(state, adding)
        results = {"success": [], "skipped": [], "failed": []}
        pending = {}  # address in one spelling -> as given
        for ip in ips:
            if (network(ip) in present) == adding:
                results["skipped"].append(ip)
            else:
                pending.setdefault(network(ip), []).append(ip)

        error = None
        try:
            wrote = (self._add if adding else self._remove)(state, pending)
        except DeviceError as exc:
            error, wrote = exc, True
        # Linking a member group is a write even if no address is pending
        if not wrote:
            return results

        try:
            now = self._present(self._state(), adding)
        except DeviceError as exc:
            raise http_error(error or exc, "Change failed", results)
        for entry, given in pending.items():
            if (entry in now) == adding:
                results["success"] += given
            else:
                results["failed"] += [{"ip": ip, "error": "NSX does not show the change."}
                                      for ip in given]
        if error:
            raise http_error(error, "Change failed", results)
        return results

    def _add(self, state, pending):
        """Put the missing addresses into member groups and link those; True if written."""
        size = int(self.connection.settings.get("group_limit") or DEFAULT_GROUP_SIZE)
        size = max(1, min(size, MAX_ITEMS))
        name, children = self.connection.object_name, state["children"]
        # Addresses already in a member group that is not linked only need the link
        stored = {entry for child in children.values() for entry in child["entries"]}
        linking = [self._child_path(group_id) for group_id in sorted(children)]
        wrote, refused = False, None
        try:
            for family in (4, 6):
                queue = [given[0] for entry, given in pending.items()
                         if entry not in stored
                         and ipaddress.ip_network(entry).version == family]
                own = sorted((c["index"], group_id) for group_id, c in children.items()
                             if c["family"] == family)
                for _, group_id in own:
                    child = children[group_id]
                    chunk, queue = (queue[:max(0, size - child["size"])],
                                    queue[max(0, size - child["size"]):])
                    if not chunk:
                        continue
                    wrote = True
                    if child["expression"]:
                        self._call("POST", self._path(group_id, child["expression"]),
                                   params={"action": "add"}, json={"ip_addresses": chunk})
                    else:
                        self._call("PATCH", self._path(group_id, "addresses"), json={
                            "resource_type": "IPAddressExpression", "id": "addresses",
                            "ip_addresses": chunk})
                index = 0
                while queue:
                    index += 1
                    group_id = f"{name}_v{family}_{index}"
                    if group_id in state["ids"]:
                        continue  # ours and full, or someone else's
                    chunk, queue = queue[:size], queue[size:]
                    wrote = True
                    self._put_group(group_id, None, [{
                        "resource_type": "IPAddressExpression", "id": "addresses",
                        "ip_addresses": chunk}])
                    linking.append(self._child_path(group_id))
        except DeviceError as exc:  # e.g. a limit: keep what did fit
            refused = exc

        missing = [path for path in linking if path not in state["paths"]]
        if missing:
            parent = state["parent"]
            expression = (parent or {}).get("expression") or [{"id": "members"}]
            self._put_group(name, parent, [{
                **expression[0], "resource_type": "PathExpression",
                "paths": state["paths"] + missing}])
            wrote = True
        if refused:
            raise refused
        return wrote

    def _put_group(self, group_id, existing, expression):
        """Create a group, or update *existing*; its ``_revision`` stops lost updates."""
        body = dict(existing or {"id": group_id, "display_name": group_id,
                                 "description": OWNER})
        body["expression"] = expression
        self._call("PUT", self._path(group_id), json=body)

    def _remove(self, state, pending):
        wrote = False
        for group_id, child in state["children"].items():
            raws = [raw for entry, spellings in child["entries"].items()
                    if entry in pending for raw in spellings]
            if not raws:
                continue
            wrote = True
            path = self._path(group_id, child["expression"])
            if len(raws) == child["size"]:
                self._call("DELETE", path)
                continue
            for start in range(0, len(raws), MAX_ITEMS):
                self._call("POST", path, params={"action": "remove"},
                           json={"ip_addresses": raws[start:start + MAX_ITEMS]})
        return wrote


SPEC = VendorSpec(
    device_type="vmware_nsx",
    label="VMware NSX",
    summary="Security group of IP addresses via the Policy API",
    api_name="NSX Policy API",
    doc_sources=tuple(_DOCS + page + ".html" for page in (
        "api_single_page",
        "method_ListGroupForDomain",
        "method_UpdateGroupForDomain",
        "method_PatchGroupIPAddressExpressionForDomain",
        "method_AddorRemoveGroupIPAddresses",
        "method_DeleteGroupIPAddressExpression",
        "types_IPAddressExpression",
        "types_PathExpression",
        "types_Group",
    )),
    block_methods=(BlockMethod("address_group", "Security group"),),
    create_client=NsxClient,
    host="NSX Manager hostname / IP",
    fields=(
        Field("username", "Username", required=True,
              help="A local user, or user@domain for LDAP or VMware Identity Manager."),
        Field("password", "Password", "password", secret=True, required=True),
        Field("domain", "Policy domain", default="default", fixed=True,
              pattern=r"[A-Za-z0-9_][A-Za-z0-9_.-]*"),
        Field("group_limit", "Addresses per member group", "number",
              default=DEFAULT_GROUP_SIZE, minimum=1, maximum=MAX_ITEMS,
              help="Keep within the Configuration Maximums of your NSX version."),
    ),
    object_name=ObjectName("Security group", maximum=128, suffix="_v4_9999",
                           derived=r"_v[46]_\d+"),
    supports_reconcile=True,
)
