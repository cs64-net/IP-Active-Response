"""OPNsense client: a network alias through the REST API.

Endpoints, all under ``https://<firewall>/api/firewall``:
``GET alias/get_alias_u_u_i_d/<name>`` (``{"uuid"}``, or ``[]``);
``GET alias/get_item/<uuid>``; ``POST alias/add_item`` and
``POST alias/set_item/<uuid>`` with ``{"alias": {...}}``, ``content`` being one
entry per line (the reply is ``{"result": "saved"}``);
``GET alias/get_table_size``; ``POST alias/reconfigure`` (``{"status": "ok"}``);
``POST alias_util/list/<name>`` with ``{"current": 1, "rowCount": -1}`` (the
entries loaded in the pf table).
Authentication: HTTP Basic with an API key as user and its secret as password.
The user needs the privileges "Firewall: Alias: Edit" and "Diagnostics: PF
Table IP addresses".

Ownership: the alias carries the description ``ip-active-response``. Another
alias of the same name is never changed.

Apply: ``set_item`` only saves the configuration. ``alias/reconfigure`` puts it
in force, but first reloads the filter, which also activates firewall and NAT
rules that were saved and not yet applied. So it runs only if the Admin turns
automatic deployment on. Its ``ok`` does not prove that the table was loaded
(the script leaves at once if another refresh is running), so the table is read
back.

``alias_util/add`` and ``delete`` are not used: they take one address per call,
save a configuration revision for each, and answer ``done`` without confirming.

Limits: all pf tables share "Firewall Maximum Table Entries" (by default 1 to
10 million, depending on memory). ``get_table_size`` is read before adding, and
addresses that do not fit are reported. An alias name is at most 31 letters,
digits and underscores. No request rate is documented.

Calls were read from the documentation and from the opnsense/core source
(``AliasController.php``, ``AliasUtilController.php``, ``Alias.xml``,
``pftablecount.py``) on the master branch. Not tested on a firewall.

Sources:
https://docs.opnsense.org/development/api/core/firewall.html
https://docs.opnsense.org/development/how-tos/api.html
https://docs.opnsense.org/manual/aliases.html
https://github.com/opnsense/core/blob/master/src/opnsense/mvc/app/controllers/OPNsense/Firewall/Api/AliasController.php
https://github.com/opnsense/core/blob/master/src/opnsense/mvc/app/controllers/OPNsense/Firewall/Api/AliasUtilController.php
https://github.com/opnsense/core/blob/master/src/opnsense/mvc/app/models/OPNsense/Firewall/Alias.xml
https://github.com/opnsense/core/blob/master/src/opnsense/scripts/filter/pftablecount.py
https://github.com/opnsense/core/blob/master/src/etc/inc/filter.inc
Checked: 2027-01-02
Logo: https://cdn.jsdelivr.net/npm/simple-icons/icons/opnsense.svg, CC0, filled with the brand colour
"""

import ipaddress
from urllib.parse import quote

from clients.errors import DeviceError
from clients.vendors import BlockMethod, Deploy, Field, ObjectName, VendorSpec
from clients.vendors._client import VendorClient, network

API = "/api/firewall"
OWNER = "ip-active-response"  # description of the alias the application created
DEFAULT_MAX_ENTRIES = 1_000_000  # the smallest default of the pf table limit


def _parse(entry: str):
    """The network of an alias entry, or None for a host name, range or exclusion."""
    try:
        return network(entry)
    except ValueError:
        return None


def _canonical(entry: str) -> str:
    """How an entry is written: a single address without its prefix length."""
    value = ipaddress.ip_network(entry)
    return str(value.network_address) if value.num_addresses == 1 else str(value)


def _selected(options) -> list:
    """The chosen keys of an option field of ``get_item``."""
    if not isinstance(options, dict):
        return []
    return [key for key, option in options.items()
            if key and str(option.get("selected")) == "1"]


class OPNsenseClient(VendorClient):

    # ── Transport and reading ──

    def _call(self, method: str, path: str, kind=dict, **kwargs):
        auth = (self.connection.secrets["api_key"], self.connection.secrets["api_secret"])
        return self.json(self.request(method, f"{API}/{path}", auth=auth, **kwargs), kind)

    def _name(self) -> str:
        return quote(self.connection.object_name, safe="")

    def _alias(self):
        """``(uuid, entries)`` of the application's alias, or ``(None, [])``."""
        name = self.connection.object_name
        found = self._call("GET", f"alias/get_alias_u_u_i_d/{self._name()}", (dict, list))
        if found == []:
            return None, []
        uuid = found.get("uuid") if isinstance(found, dict) else None
        if not isinstance(uuid, str) or not uuid:
            raise DeviceError("rejected", "The firewall did not say whether the alias exists.")
        alias = self._call("GET", f"alias/get_item/{quote(uuid, safe='')}").get("alias")
        try:
            if alias["name"] != name or not isinstance(alias["content"], (dict, list)):
                raise KeyError("name")
            description, enabled = alias["description"], str(alias["enabled"])
            kinds, entries = _selected(alias["type"]), _selected(alias["content"])
        except (KeyError, TypeError, AttributeError):
            raise DeviceError("rejected", "The firewall sent an incomplete alias.") from None
        if description != OWNER:
            raise DeviceError("config", f"Alias {name} was not created by this application; "
                                        "choose another name.")
        if kinds != ["network"] or enabled != "1":
            raise DeviceError("config", f"Alias {name} was disabled or its type changed on "
                                        "the firewall; it must be an enabled network alias.")
        return uuid, entries

    def _loaded(self) -> set:
        """The networks in the alias's pf table, which is what is in force."""
        reply = self._call("POST", f"alias_util/list/{self._name()}",
                           json={"current": 1, "rowCount": -1})
        try:
            rows = reply["rows"]
            if reply["total"] != len(rows):
                raise KeyError("total")
            return {network(row["ip"]) for row in rows}
        except (KeyError, TypeError, ValueError):
            raise DeviceError("rejected",
                              "The firewall did not list the whole alias table.") from None

    def _table_size(self) -> tuple:
        """``(free entries, entries counted for this alias or None)``."""
        reply = self._call("GET", "alias/get_table_size")
        try:
            if reply["status"] != "ok" or int(reply["size"]) <= 0:
                raise KeyError("size")
            table = (reply["details"] or {}).get(self.connection.object_name)
            count = None if table is None else int(table["count"])
            return int(reply["size"]) - int(reply["used"]), count
        except (KeyError, TypeError, ValueError, AttributeError):
            raise DeviceError("rejected",
                              "The firewall did not report its table size.") from None

    def check(self):
        self._alias()
        self._table_size()
        self._loaded()

    def list_entries(self):
        uuid, entries = self._alias()
        found = {_parse(e) for e in entries} - {None}
        if uuid and self.connection.auto_deploy:
            found &= self._loaded()  # saved but not loaded is not in force
        return found

    # ── Writing ──

    def _save(self, path: str, alias: dict):
        reply = self._call("POST", path, json={"alias": alias})
        if reply.get("result") != "saved":
            problems = reply.get("validations")
            raise DeviceError("config" if problems else "rejected",
                              f"The firewall did not save the alias: {str(problems)[:200]}")

    def _write(self, uuid, entries: list):
        content = "\n".join(entries)
        if uuid:
            self._save(f"alias/set_item/{quote(uuid, safe='')}", {"content": content})
        else:
            self._save("alias/add_item", {
                "enabled": "1", "name": self.connection.object_name, "type": "network",
                "content": content, "description": OWNER})

    def _reconfigure(self):
        if self._call("POST", "alias/reconfigure").get("status") != "ok":
            raise DeviceError("rejected", "The firewall did not confirm applying the aliases.")

    def add_rules_bulk(self, ip_addresses):
        uuid, entries = self._alias()
        present = {_parse(e) for e in entries}
        results = {"success": [], "skipped": [], "failed": []}
        new = {}  # network -> addresses as given
        for ip in ip_addresses:
            entry = network(ip)
            if entry in present:
                results["skipped"].append(ip)
            else:
                new.setdefault(entry, []).append(ip)
        if new:
            free, counted = self._table_size()
            # Saved entries that are not loaded yet will need room as well
            free = max(free - max(len(entries) - (counted or 0), 0), 0)
            for entry in list(new)[free:]:
                results["failed"] += [
                    {"ip": ip, "error": "The firewall's table entry limit is reached "
                                        "(Firewall Maximum Table Entries)."}
                    for ip in new.pop(entry)]
        if new:
            self._write(uuid, entries + [_canonical(e) for e in new])
            results["success"] = [ip for ips in new.values() for ip in ips]
        if self.connection.auto_deploy:
            # Also when all were skipped: an earlier apply may have failed
            self._reconfigure()
            self._confirm_loaded(results)
        return results

    def _confirm_loaded(self, results: dict):
        """Move the additions that did not reach the pf table to ``failed``."""
        done = results["success"] + results["skipped"]
        if not done:
            return
        loaded = self._loaded()
        for key in ("success", "skipped"):
            results["failed"] += [
                {"ip": ip, "error": "The firewall saved the address but has not loaded it."}
                for ip in results[key] if network(ip) not in loaded]
            results[key] = [ip for ip in results[key] if network(ip) in loaded]

    def remove_rules_bulk(self, ip_addresses):
        uuid, entries = self._alias()
        present = {_parse(e) for e in entries}
        wanted = {network(ip) for ip in ip_addresses}
        results = {"success": [], "skipped": [], "failed": []}
        for ip in ip_addresses:
            results["success" if network(ip) in present else "skipped"].append(ip)
        kept = [e for e in entries if _parse(e) not in wanted]
        if len(kept) != len(entries):
            self._write(uuid, kept)
        if self.connection.auto_deploy:
            self._reconfigure()
            if uuid:
                self._confirm_unloaded(kept, wanted, results)
        return results

    def _confirm_unloaded(self, kept: list, wanted: set, results: dict):
        """Raise unless the table was read reliably; fail what it still holds."""
        loaded = self._loaded()
        remaining = {_parse(e) for e in kept} - {None}
        # A failed table read also looks empty, so prove that this one is real
        if not remaining <= loaded or (not kept and self._table_size()[1] != 0):
            raise DeviceError("rejected", "The firewall's alias table does not match the "
                                          "saved alias, so the removal is not confirmed.")
        held = wanted & loaded
        for key in ("success", "skipped"):
            results["failed"] += [
                {"ip": ip, "error": "The firewall's table still holds the address."}
                for ip in results[key] if network(ip) in held]
            results[key] = [ip for ip in results[key] if network(ip) not in held]


SPEC = VendorSpec(
    device_type="opnsense",
    label="OPNsense",
    summary="Firewall alias via REST API",
    api_name="OPNsense REST API",
    doc_sources=(
        "https://docs.opnsense.org/development/api/core/firewall.html",
        "https://docs.opnsense.org/development/how-tos/api.html",
    ),
    block_methods=(BlockMethod("address_group", "Firewall alias", limit=DEFAULT_MAX_ENTRIES),),
    create_client=OPNsenseClient,
    fields=(
        Field("api_key", "API key", "password", secret=True, required=True,
              help="The user needs 'Firewall: Alias: Edit' and "
                   "'Diagnostics: PF Table IP addresses'."),
        Field("api_secret", "API secret", "password", secret=True, required=True),
    ),
    object_name=ObjectName("Alias", maximum=31,
                           allowed="abcdefghijklmnopqrstuvwxyz"
                                   "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_",
                           letter_first=True,
                           reference="use it as the source of a block rule"),
    # Reconfigure reloads the filter, which applies other saved rule changes too
    deploy=Deploy("Apply firewall aliases", affects_unrelated=True),
    supports_reconcile=True,
    icon="bi-shield-lock",
)
