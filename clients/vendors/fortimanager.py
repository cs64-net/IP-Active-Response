"""FortiManager client: ADOM address groups through the JSON-RPC API.

Endpoints: every call is a POST of ``{"id", "method", "params", "verbose": 1}``
to ``/jsonrpc``; the outcome is ``result[0].status.code`` (0 is success).
* ``get``, ``add`` on ``/pm/config/adom/{adom}/obj/firewall/address``,
  ``address6``, ``addrgrp`` and ``addrgrp6``; ``delete`` on an address object.
* ``add`` on ``.../addrgrp[6]/{group}/member`` appends members; ``update`` on
  ``.../addrgrp[6]/{group}`` with ``member`` sets the list (used to remove).
* ``get /cli/global/system/global`` (``workspace-mode``) and, with
  ``per-adom``, ``get /dvmdb/adom/{adom}`` (``workspace_mode``).
* ``exec /dvmdb/adom/{adom}/workspace/lock``, ``commit`` and ``unlock``.
* ``exec /securityconsole/install/package`` (``adom``, ``pkg``, ``scope``,
  ``flags``), then ``get /task/task/{id}`` until ``state`` is ``done`` with
  ``num_err`` 0. FortiManager 7.6 and later require ``scope``.

Authentication: the API key of an administrator of type ``api`` (FortiManager
7.2.2 or later) as ``Authorization: Bearer``; no login session. The
administrator needs ``rpc-permit read-write``, write access to the ADOM and read
access to System Settings (for the workspace mode). FortiManager Cloud has no
API keys and is not supported.
Workspace mode: the ADOM is locked, the change committed and the ADOM unlocked;
unlocking discards what was not committed. Workflow mode, which needs an
approver, is not supported.
Install: a policy package install also applies other pending changes, so it is
off until an Admin enables it. Install targets are devices (``name/vdom``) or
device groups (``name``). FortiManager installs the groups only where a policy
of the package refers to them.
Limits: the group member limit depends on the FortiGate model and is not in the
sources below; the device's refusal is reported per address.

Ownership: address objects and groups carry the comment ``ip-active-response``;
nothing without it is changed. A group cannot be empty on FortiOS, so a group
without blocked addresses keeps a documentation address as a placeholder.

Sources:
https://how-to-fortimanager-api.readthedocs.io/en/latest/001_fmg_json_api_introduction.html
https://how-to-fortimanager-api.readthedocs.io/en/latest/013_adom_management.html
https://how-to-fortimanager-api.readthedocs.io/en/latest/008_policy_package_management.html
https://docs.fortinet.com/document/fortimanager/8.0.0/api-best-practices/140185/getting-started
https://community.fortinet.com/fortimanager-27/technical-tip-how-to-lock-unlock-an-adom-and-commit-changes-in-fortimanager-using-the-json-api-208549
https://community.fortinet.com/fortimanager-27/technical-tip-generate-object-revision-history-after-adding-address-group-members-using-json-api-229724
https://github.com/fortinet-ansible-dev/ansible-galaxy-fortimanager-collection/blob/main/plugins/httpapi/fortimanager.py
https://github.com/fortinet-ansible-dev/ansible-galaxy-fortimanager-collection/blob/main/plugins/module_utils/napi.py
Checked: 2027-01-02
Logo: simpleicons.org Fortinet icon (as static/vendor/logos/fortinet.svg), CC0
"""

import ipaddress
import logging
import re
import time
from contextlib import contextmanager
from urllib.parse import quote

from clients.errors import DeviceError
from clients.http_errors import http_error
from clients.vendors import BlockMethod, Deploy, Field, ObjectName, VendorSpec
from clients.vendors._client import VendorClient, network

logger = logging.getLogger(__name__)

OWNER = "ip-active-response"  # comment of what the application created
PREFIX = "IPAR_"
PATH = "/jsonrpc"
V6_SUFFIX = "_V6"
NO_PERMISSION = -11
TASK_POLLS = 90
TASK_INTERVAL = 2  # seconds
# IP version -> address table, group table, (placeholder name, its address)
ADDRESS = {4: "address", 6: "address6"}
GROUP = {4: "addrgrp", 6: "addrgrp6"}
PLACEHOLDERS = {4: ("IPAR_PLACEHOLDER", "192.0.2.0/32"),
                6: ("IPAR_PLACEHOLDER6", "2001:db8::/128")}


def _version(entry: str) -> int:
    return ipaddress.ip_network(entry).version


def _object_name(entry: str) -> str:
    address, prefix = entry.split("/")
    if int(prefix) != ipaddress.ip_network(entry).max_prefixlen:
        address = f"{address}_{prefix}"
    return PREFIX + address.replace(":", "-")


def _value(record: dict, version: int):
    """The network an address object holds, or None if it cannot be told."""
    try:
        if version == 6:
            return network(record["ip6"])
        address, mask = record["subnet"]
        return network(f"{address}/{mask}")
    except (KeyError, TypeError, ValueError):
        return None


def _owned(addresses: dict, name: str, entry: str) -> bool:
    record = addresses.get(name)
    return (record is not None and record.get("comment") == OWNER
            and _value(record, _version(entry)) == entry)


def _targets(text: str) -> list:
    """The install scope of ``"FGT1/root, branch_group"``."""
    scope = []
    for item in (part.strip() for part in str(text).split(",")):
        if not item:
            continue
        match = re.fullmatch(r"([^/\s]+)(?:/([^/\s]+))?", item)
        if not match:
            raise ValueError("Install targets are device/vdom or device group "
                             "names, separated by commas.")
        name, vdom = match.groups()
        scope.append({"name": name, "vdom": vdom} if vdom else {"name": name})
    return scope


class FortiManagerClient(VendorClient):

    # ── Transport ──

    def _call(self, method: str, url: str, **params):
        """One JSON-RPC request; the ``result`` entry of a confirmed one."""
        response = self.request(
            "POST", PATH,
            headers={"Authorization": f"Bearer {self.connection.secrets['token']}"},
            json={"id": 1, "method": method, "params": [{"url": url, **params}],
                  "verbose": 1})
        try:
            result = self.json(response)["result"][0]
            code = result["status"]["code"]
        except (KeyError, IndexError, TypeError):
            raise DeviceError("rejected", "FortiManager sent an unreadable reply.") from None
        if code == NO_PERMISSION:
            raise DeviceError(
                "auth", f"FortiManager refused {method} {url}: no permission. Check the "
                        "API key, rpc-permit and the administrator profile.")
        if code != 0 or isinstance(code, bool):
            message = str(result["status"].get("message"))[:200]
            raise DeviceError("rejected", f"{method} {url} failed ({code}): {message}")
        return result

    def _data(self, url: str, kind, **params):
        data = self._call("get", url, **params).get("data")
        if not isinstance(data, kind):
            raise DeviceError("rejected", f"FortiManager did not return {url}.")
        return data

    # ── Reading ──

    def _url(self, table: str) -> str:
        adom = quote(self.connection.settings["adom"], safe="")
        return f"/pm/config/adom/{adom}/obj/firewall/{table}"

    def _table(self, table: str, **params) -> dict:
        """``name -> record`` of a whole object table."""
        records = self._data(self._url(table), list, **params)
        if not all(isinstance(r, dict) and isinstance(r.get("name"), str) for r in records):
            raise DeviceError("rejected", f"FortiManager did not list its {table} objects.")
        return {r["name"]: r for r in records}

    def _addresses(self, version: int) -> dict:
        value = "ip6" if version == 6 else "subnet"
        return self._table(ADDRESS[version], fields=["name", value, "comment"], loadsub=0)

    def _group_name(self, version: int) -> str:
        return self.connection.object_name + (V6_SUFFIX if version == 6 else "")

    def _groups(self, version: int) -> tuple:
        """``(all groups, the application's group or None)``.

        Raises if the group's name belongs to someone else.
        """
        groups = self._table(GROUP[version])
        name = self._group_name(version)
        group = groups.get(name)
        if group is not None:
            if group.get("comment") != OWNER:
                raise DeviceError(
                    "config", f"Address group {name} was not created by this "
                              "application; choose another name.")
            if not isinstance(group.get("member"), list):
                raise DeviceError("rejected", f"The members of {name} were not listed.")
        return groups, group

    @staticmethod
    def _members(group) -> list:
        return [] if group is None else list(group["member"])

    def check(self):
        self._uses_workspace()  # needs the System Settings read, as a change does
        self._groups(4)

    def list_entries(self):
        entries = set()
        for version, (placeholder, _) in PLACEHOLDERS.items():
            addresses = self._addresses(version)
            for name in self._members(self._groups(version)[1]):
                record = addresses.get(name)
                if name != placeholder and record and record.get("comment") == OWNER:
                    entry = _value(record, version)
                    if entry:
                        entries.add(entry)
        return entries

    # ── Workspace and install ──

    def _uses_workspace(self) -> bool:
        mode = self._data("/cli/global/system/global", dict,
                          fields=["workspace-mode"]).get("workspace-mode")
        if mode == "per-adom":
            adom = quote(self.connection.settings["adom"], safe="")
            flag = self._data(f"/dvmdb/adom/{adom}", dict,
                              fields=["workspace_mode"], loadsub=0).get("workspace_mode")
            if flag not in (0, 1):
                raise DeviceError("rejected", "The ADOM's workspace mode is unknown.")
            return flag == 1
        if mode == "workflow":
            raise DeviceError("config", "FortiManager workflow mode is not supported.")
        if mode not in ("disabled", "normal"):
            raise DeviceError("rejected", "FortiManager's workspace mode is unknown.")
        return mode == "normal"

    def _workspace(self, action: str):
        adom = quote(self.connection.settings["adom"], safe="")
        self._call("exec", f"/dvmdb/adom/{adom}/workspace/{action}")

    @contextmanager
    def _locked(self):
        """Hold the ADOM lock where workspace mode asks for it; yields whether."""
        workspace = self._uses_workspace()
        if workspace:
            self._workspace("lock")
        try:
            yield workspace
        finally:
            if workspace:
                try:
                    self._workspace("unlock")
                except DeviceError as error:
                    logger.warning("The ADOM was left locked: %s", error)

    def _install(self):
        settings = self.connection.settings
        reply = self._call("exec", "/securityconsole/install/package", data={
            "adom": settings["adom"], "pkg": settings["package"],
            "scope": _targets(settings["targets"]), "flags": ["none"]})
        try:
            task = int(reply["data"]["task"])
        except (KeyError, TypeError, ValueError):
            raise DeviceError("rejected", "The install was not started.") from None
        for _ in range(TASK_POLLS):
            status = self._data(f"/task/task/{task}", dict)
            state = status.get("state")
            if state == "done" and status.get("num_err") == 0:
                return
            if state in ("done", "error", "cancelled", "aborted"):
                raise DeviceError("rejected", f"The policy package install failed "
                                              f"(FortiManager task {task}).")
            time.sleep(TASK_INTERVAL)
        raise DeviceError("timeout", f"The install did not finish (FortiManager task {task}).")

    def _apply(self, change, addresses_by_version: dict, results: dict):
        """Run *change* under the lock, then commit and install as configured."""
        committed = True
        try:
            with self._locked() as workspace:
                committed = not workspace
                # Everything is read before anything is written
                state = {v: (self._addresses(v), *self._groups(v))
                         for v in addresses_by_version}
                wrote = False
                for version, wanted in addresses_by_version.items():
                    wrote |= change(version, wanted, *state[version], results)
                if workspace and wrote:
                    self._workspace("commit")
                committed = True
                if self.connection.auto_deploy:
                    self._install()
                    if workspace:  # keep what the install recorded in the ADOM
                        self._workspace("commit")
        except DeviceError as error:
            if not committed or self.connection.auto_deploy:  # nothing is in force
                results["success"] = []
            if self.connection.auto_deploy:
                results["skipped"] = []
            raise http_error(error, "Change failed", results)

    def _bulk(self, change, ip_addresses):
        results = {"success": [], "skipped": [], "failed": []}
        wanted = {}  # version -> [(address as given, normalised)]
        for ip in ip_addresses:
            entry = network(ip)
            wanted.setdefault(_version(entry), []).append((ip, entry))
        self._apply(change, wanted, results)
        return results

    # ── Writing ──

    def _add_address(self, version: int, name: str, entry: str):
        data = {"name": name, "comment": OWNER}
        if version == 6:
            data.update(type="ipprefix", ip6=entry)
        else:
            data.update(type="ipmask", subnet=entry)
        self._call("add", self._url(ADDRESS[version]), data=data)

    def _group_url(self, version: int) -> str:
        return f"{self._url(GROUP[version])}/{quote(self._group_name(version), safe='')}"

    def add_rules_bulk(self, ip_addresses):
        return self._bulk(self._add, ip_addresses)

    def _add(self, version, wanted, addresses, groups, group, results) -> bool:
        members = set(self._members(group))
        pending, wrote = {}, False  # object name -> addresses as given
        for ip, entry in wanted:
            name = _object_name(entry)
            if name in addresses and not _owned(addresses, name, entry):
                results["failed"].append({"ip": ip, "error":
                    f"Address object {name} exists and was not created by this "
                    "application, or was changed."})
            elif name in members:
                results["skipped"].append(ip)
            elif name in pending:
                pending[name].append(ip)
            else:
                if name not in addresses:
                    try:
                        self._add_address(version, name, entry)
                    except DeviceError as error:
                        if error.kind != "rejected":
                            raise
                        results["failed"].append({"ip": ip, "error": str(error)})
                        continue
                    wrote = True
                pending[name] = [ip]
        if not pending:
            return wrote
        try:
            if group is None:
                self._call("add", self._url(GROUP[version]), data={
                    "name": self._group_name(version), "member": list(pending),
                    "comment": OWNER})
            else:  # appends, so that members added meanwhile are kept
                self._call("add", self._group_url(version) + "/member", data=list(pending))
            wrote = True
        except DeviceError as error:
            if error.kind != "rejected":
                raise
            logger.warning("The address group was not changed: %s", error)
        present = set(self._members(self._groups(version)[1]))
        for name, ips in pending.items():
            if name in present:
                results["success"] += ips
            else:
                results["failed"] += [
                    {"ip": ip, "error": "The group does not hold the address."} for ip in ips]
        return wrote

    def remove_rules_bulk(self, ip_addresses):
        return self._bulk(self._remove, ip_addresses)

    def _remove(self, version, wanted, addresses, groups, group, results) -> bool:
        members = self._members(group)
        pending, unused, wrote = {}, [], False
        for ip, entry in wanted:
            name = _object_name(entry)
            ours = _owned(addresses, name, entry)
            if name not in members:
                results["skipped"].append(ip)
            elif not ours:
                results["failed"].append({"ip": ip, "error":
                    f"Address object {name} was not created by this application, "
                    "or was changed."})
                continue
            else:
                pending.setdefault(name, []).append(ip)
            if ours:
                unused.append(name)
        present = set(members)
        if pending:
            remaining = [m for m in members if m not in pending]
            if not remaining:
                name, entry = PLACEHOLDERS[version]
                if name not in addresses:
                    self._add_address(version, name, entry)
                elif not _owned(addresses, name, entry):
                    raise DeviceError(
                        "config", f"Address object {name} was not created by this "
                                  "application.")
                remaining = [name]
                wrote = True
            try:
                self._call("update", self._group_url(version), data={"member": remaining})
                wrote = True
            except DeviceError as error:
                if error.kind != "rejected":
                    raise
                logger.warning("The address group was not changed: %s", error)
            present = set(self._members(self._groups(version)[1]))
            for name, ips in pending.items():
                if name not in present:
                    results["success"] += ips
                else:
                    results["failed"] += [
                        {"ip": ip, "error": "The group still holds the address."} for ip in ips]
        elsewhere = {m for other, record in groups.items()
                     if other != self._group_name(version)
                     for m in record.get("member") or []}
        return self._delete(version, [n for n in dict.fromkeys(unused)
                                      if n not in elsewhere
                                      and not (n in pending and n in present)]) or wrote

    def _delete(self, version: int, names: list) -> bool:
        """Best effort: the addresses are already out of the group.

        An object that stays (something else may use it) is reused later.
        """
        deleted = False
        for name in names:
            try:
                self._call("delete", f"{self._url(ADDRESS[version])}/{quote(name, safe='')}")
                deleted = True
            except DeviceError as error:
                logger.warning("Address object %s was left on FortiManager: %s", name, error)
                if error.kind != "rejected":
                    break
        return deleted


def _validate(settings, secrets, block_method):
    if settings["adom"].casefold() == "global":
        raise ValueError("The global database is not supported; name an ADOM.")
    scope = _targets(settings.get("targets", ""))
    if settings.get("auto_deploy") and not (settings.get("package") and scope):
        raise ValueError("Automatic install needs a policy package and install targets.")


SPEC = VendorSpec(
    device_type="fortimanager",
    label="FortiManager",
    summary="ADOM address group via JSON-RPC API",
    api_name="FortiManager JSON-RPC API",
    doc_sources=(
        "https://how-to-fortimanager-api.readthedocs.io/en/latest/"
        "001_fmg_json_api_introduction.html",
        "https://how-to-fortimanager-api.readthedocs.io/en/latest/013_adom_management.html",
        "https://how-to-fortimanager-api.readthedocs.io/en/latest/"
        "008_policy_package_management.html",
    ),
    block_methods=(BlockMethod("address_group", "Address group"),),
    create_client=FortiManagerClient,
    fields=(
        Field("token", "API key", "password", secret=True, required=True,
              help="Of an API administrator with read-write JSON API access."),
        Field("adom", "ADOM", default="root", required=True, fixed=True,
              pattern=r"[A-Za-z0-9_.\- ]+", max_length=64),
        Field("package", "Policy package",
              help="Installed after a change if automatic install is on. "
                   "Include the folder, as in folder/package."),
        Field("targets", "Install targets",
              help="device/vdom or device group names, separated by commas.",
              placeholder="FGT1/root, FGT2/root", max_length=1024),
    ),
    object_name=ObjectName(
        "Address group", maximum=79, suffix=V6_SUFFIX, derived=V6_SUFFIX,
        reference="reference it (and the _V6 group) in a deny policy of the package"),
    deploy=Deploy("Install policy package", affects_unrelated=True),
    validate=_validate,
    batch_size=100,
    supports_reconcile=True,
    icon="bi-shield-lock",
)
