"""MikroTik RouterOS v7 client for the REST API.

Endpoints, all below ``https://<router>/rest`` (served by the ``www-ssl``
service). Every value in a reply is a string.

- ``GET /system/resource``: connection check; returns one object.
- ``/ip/firewall/address-list`` and ``/ipv6/firewall/address-list``:
  ``GET ?list=<name>&.proplist=...`` lists the entries of a list; ``PUT`` with
  ``{"list", "address", "comment"}`` adds one entry (201 and the new record);
  ``PATCH /<.id>`` changes one (200 and the record); ``DELETE /<.id>`` removes
  one (204, or 404 if no record has the ID).
- ``/ip/route`` and ``/ipv6/route``: the same methods, with
  ``{"dst-address", "blackhole": "", "comment"}``. Only static routes
  (``?dynamic=false``) and connected routes (``?connect=true``) are read, so
  that a large dynamic routing table is not transferred.

A flag without a value is sent as an empty string. The comment marks the
application's entries and routes; anything without it is never changed.

Authentication: HTTP Basic on every request. The user's group needs the
policies read, write, api and rest-api.
Limits: ``PUT`` adds one record per request. A request that runs for 60 seconds
is ended with 400, and the requests of one user run one at a time, so give the
application its own user. No maximum of list entries or routes is documented.
Entries without a timeout are saved in the configuration; there is no separate
save or commit step.

An address list blocks nothing by itself: a firewall rule has to drop its
addresses, in ``/ip firewall`` and, separately, in ``/ipv6 firewall``.

Sources:
https://manual.mikrotik.com/docs/developer-guides/rest-api/
https://manual.mikrotik.com/docs/developer-guides/api/
https://manual.mikrotik.com/docs/firewall-and-quality-of-service/firewall/address-lists/
https://manual.mikrotik.com/docs/cli-reference/ip/firewall/address-list/
https://manual.mikrotik.com/docs/cli-reference/ipv6/firewall/address-list/
https://manual.mikrotik.com/docs/cli-reference/ip/route/
https://manual.mikrotik.com/docs/cli-reference/ipv6/route/
https://manual.mikrotik.com/docs/user-guides/routing-and-networking-protocols/moving-from-rosv6-to-rosv7/
https://manual.mikrotik.com/docs/user-guides/routing-and-networking-protocols/routing-decision/
Checked: 2027-01-02
Logo: https://cdn.jsdelivr.net/npm/simple-icons@16.42.0/icons/mikrotik.svg
(simpleicons.org, CC0), filled with the brand colour, white in the dark theme;
MikroTik trademark.
"""

from clients.errors import DeviceError
from clients.http_errors import http_error
from clients.null_routes import (ADD, CONFLICT, Route, RouteTable, classify_add,
                                 classify_remove, parse_destination)
from clients.vendors import BlockMethod, Field, ObjectName, VendorSpec
from clients.vendors._client import VendorClient

OWNER = "ip-active-response"  # comment of the application's entries and routes
FAMILIES = ("ip", "ipv6")
FOREIGN = "that this application did not create"


def _incomplete():
    return DeviceError("rejected", "The device sent an unreadable configuration.")


def _true(value):
    return str(value).lower() in ("true", "yes")


class MikroTikClient(VendorClient):

    def __init__(self, connection):
        super().__init__(connection)
        self.session.auth = (connection.settings["username"], connection.secrets["password"])

    def check(self):
        reply = self.json(self.request("GET", "/rest/system/resource"))
        if "version" not in reply:
            raise DeviceError("rejected", "Not a RouterOS REST API.")

    @property
    def _routes(self):
        return self.connection.block_method == "null_route"

    def _path(self, version):
        menu = "route" if self._routes else "firewall/address-list"
        return f"/rest/{FAMILIES[version == 6]}/{menu}"

    def _read(self, path, params):
        records = self.json(self.request("GET", path, params=params), list)
        if not all(isinstance(r, dict) and r.get(".id") for r in records):
            raise _incomplete()
        return records

    # -- reading ------------------------------------------------------------
    def _table(self):
        """Every relevant route, or every entry of the address list, as ``Route``."""
        return RouteTable(self._route_records() if self._routes else self._list_records())

    def _route_records(self):
        found = []
        for version in (4, 6):
            seen = set()
            for query in ({"dynamic": "false"}, {"connect": "true"}):
                params = {**query, ".proplist": ".id,dst-address,routing-table,blackhole,"
                                                "comment,disabled"}
                for record in self._read(self._path(version), params):
                    if record[".id"] in seen or record.get("routing-table", "main") != "main":
                        continue
                    seen.add(record[".id"])
                    try:
                        destination = parse_destination(record["dst-address"])
                    except (KeyError, ValueError):
                        raise _incomplete() from None
                    null = "blackhole" in record and record["blackhole"] not in ("false", "no")
                    owned = null and record.get("comment") == OWNER
                    kind = "blackhole route" if null else "route"
                    found.append(Route(destination, null, owned, f"{kind} {destination}",
                                       _true(record.get("disabled")), record[".id"]))
        return found

    def _list_records(self):
        name = self.connection.object_name
        found, entries = [], 0
        for version in (4, 6):
            params = {"list": name, ".proplist": ".id,list,address,comment,disabled,dynamic"}
            for record in self._read(self._path(version), params):
                if record.get("list") != name or not record.get("address"):
                    raise _incomplete()
                entries += 1
                owned = record.get("comment") == OWNER
                try:
                    destination = parse_destination(record["address"])
                except ValueError:
                    continue  # a range or a DNS name; the application adds neither
                text = f"{destination} in address list {name}"
                if record.get("comment") and not owned:
                    text += f" (comment '{record['comment']}')"
                # A dynamic entry of somebody else expires, so it blocks nothing for good
                found.append(Route(destination, owned or not _true(record.get("dynamic")),
                                   owned, text, _true(record.get("disabled")), record[".id"]))
        self._foreign_list = entries > 0 and not any(r.owned for r in found)
        return found

    def list_entries(self):
        return {str(r.network) for r in self._table().routes() if r.owned and not r.disabled}

    # -- writing ------------------------------------------------------------
    def add_rules_bulk(self, ip_addresses):
        return self._bulk(ip_addresses, self._add)

    def remove_rules_bulk(self, ip_addresses):
        return self._bulk(ip_addresses, self._remove)

    def _bulk(self, ips, change):
        self._foreign_list = False
        table = self._table()  # raises before anything is written
        if change == self._add and self._foreign_list:
            raise DeviceError("config", (
                f"The address list '{self.connection.object_name}' holds only entries "
                f"{FOREIGN}; choose another name."))
        results = {"success": [], "skipped": [], "failed": []}
        done = {}
        for ip in ips:
            try:
                entry = parse_destination(ip)
                if entry not in done:
                    done[entry] = change(entry, table)
            except DeviceError as error:
                if error.kind != "rejected":
                    raise http_error(error, "Change failed", results)
                done[entry] = ("failed", str(error))
            outcome, detail = done[entry]
            results[outcome].append({"ip": ip, "error": detail} if outcome == "failed" else ip)
            if outcome == "skipped" and detail:
                results.setdefault("notes", {})[ip] = detail
        return results

    def _add(self, entry, table):
        """``(outcome, note or error)`` of blocking *entry*."""
        decision = classify_add(entry, table)
        if decision.action == CONFLICT:
            return "failed", f"There is already a {decision.route.text} {FOREIGN}."
        if decision.action != ADD:
            return "skipped", decision.route and decision.route.text
        path = self._path(entry.version)
        switched_off = next((r for r in table.at(entry) if r.owned), None)
        if switched_off:
            response = self.request("PATCH", f"{path}/{switched_off.ref}",
                                    json={"disabled": "false"})
        else:
            # A single IPv4 address is written without a prefix length
            address = str(entry.network_address) if entry.version == 4 \
                and entry.prefixlen == 32 else str(entry)
            body = ({"dst-address": str(entry), "blackhole": ""} if self._routes
                    else {"list": self.connection.object_name, "address": address})
            response = self.request("PUT", path, json={**body, "comment": OWNER}, expect=(201,))
        if not self.json(response).get(".id"):
            raise DeviceError("rejected", "The device did not confirm the new record.")
        return "success", None

    def _remove(self, entry, table):
        decision = classify_remove(entry, table)
        note = decision.note and decision.note.text
        if not decision.owned:
            return "skipped", note
        for record in decision.owned:
            response = self.request("DELETE", f"{self._path(entry.version)}/{record.ref}",
                                    expect=(204, 404))
            # 404 means that the record is already gone; it has to be the API's own reply
            if response.status_code == 404 and self.json(response).get("error") != 404:
                raise DeviceError("rejected", "The device did not confirm the removal.")
        return "success", None


SPEC = VendorSpec(
    device_type="mikrotik",
    label="MikroTik",
    summary="Firewall address list or blackhole routes via the REST API",
    api_name="RouterOS REST API",
    doc_sources=(
        "https://manual.mikrotik.com/docs/developer-guides/rest-api/",
        "https://manual.mikrotik.com/docs/firewall-and-quality-of-service/firewall/address-lists/",
        "https://manual.mikrotik.com/docs/cli-reference/ip/route/",
    ),
    block_methods=(
        BlockMethod("address_group", "Firewall address list"),
        BlockMethod("null_route", "Blackhole routes", uses_object=False),
    ),
    create_client=MikroTikClient,
    fields=(
        Field("username", "Username", required=True,
              help="RouterOS v7 user with the read, write, api and rest-api policies."),
        Field("password", "Password", "password", secret=True, required=True),
    ),
    object_name=ObjectName(
        "Address list", maximum=63,
        reference="match it as src-address-list in a drop rule, for IPv4 and for IPv6"),
    batch_size=100,
    supports_reconcile=True,
)
