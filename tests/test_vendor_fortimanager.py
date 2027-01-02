"""FortiManager against a simulated JSON-RPC server. No real device.

**Validates: Requirements 1.4, 1.5**
"""

import copy
import ipaddress

import pytest

from clients.errors import DeviceError
from clients.vendors.fortimanager import OWNER
from vendor_conformance import HttpDevice, VendorConformance, _run

TOKEN = "sim-fmg-key-987"
ADOM = "/pm/config/adom/root/obj/firewall/"
WORKSPACE = "/dvmdb/adom/root/workspace/"
TABLES = ("address", "address6", "addrgrp", "addrgrp6")


def _reply(url, data=None, code=0):
    result = {"url": url, "status": {"code": code, "message": "OK" if not code else "no"}}
    if data is not None:
        result["data"] = data
    return 200, {"id": 1, "result": [result]}


def _foreign():
    tables = {name: {} for name in TABLES}
    tables["address"]["web"] = {"subnet": ["192.0.2.1", "255.255.255.255"], "comment": ""}
    tables["addrgrp"]["servers"] = {"member": ["web"], "comment": "theirs"}
    return tables


class Device(HttpDevice):
    """``working`` is what a lock session sees; ``installed`` what is in force."""

    def __init__(self, workspace="disabled", task="done"):
        self.workspace, self.task = workspace, task
        self.committed = _foreign()
        self.working = copy.deepcopy(self.committed)
        self.installed = copy.deepcopy(self.committed)
        self.locked = False
        self.calls = []  # (method, url, data)

    def _mine(self, tables):
        found = set()
        for version in ("", "6"):
            for record in tables["addrgrp" + version].values():
                if record["comment"] != OWNER:
                    continue
                for name in record["member"]:
                    if name.startswith("IPAR_PLACEHOLDER"):
                        continue
                    address = tables["address" + version][name]
                    value = address.get("ip6") or "/".join(address["subnet"])
                    found.add(str(ipaddress.ip_network(value)))
        return found

    def managed(self):
        return self._mine(self.installed)

    def staged(self):
        return self._mine(self.committed)

    def unrelated(self):
        return [{t: {n: r for n, r in tables[t].items() if r["comment"] != OWNER}
                 for t in TABLES}
                for tables in (self.committed, self.installed)]

    def is_write(self, request):
        method, url = request.json["method"], request.json["params"][0]["url"]
        return method != "get" and not url.endswith(("/lock", "/unlock"))

    def is_deploy(self, request):
        return request.json["params"][0]["url"] == "/securityconsole/install/package"

    def handle(self, request):
        assert (request.method, request.path) == ("POST", "/jsonrpc")
        method, params = request.json["method"], request.json["params"][0]
        url, data = params["url"], params.get("data")
        if request.headers.get("Authorization") != f"Bearer {TOKEN}":
            return _reply(url, code=-11)
        assert request.json["verbose"] == 1
        self.calls.append((method, url, data))
        if url == "/cli/global/system/global":
            return _reply(url, {"workspace-mode": self.workspace})
        if url == "/dvmdb/adom/root":
            return _reply(url, {"name": "root", "workspace_mode": 1})
        if url.startswith(WORKSPACE):
            action = url[len(WORKSPACE):]
            if action == "lock":
                self.locked, self.working = True, copy.deepcopy(self.committed)
            elif not self.locked:
                return _reply(url, code=-1)
            elif action == "commit":
                self.committed = copy.deepcopy(self.working)
            else:
                self.locked, self.working = False, copy.deepcopy(self.committed)
            return _reply(url)
        if url == "/securityconsole/install/package":
            assert data["adom"] == "root" and data["pkg"] == "default" and data["scope"]
            if self.task == "done":
                self.installed = copy.deepcopy(self.committed)
            return _reply(url, {"task": 7})
        if url == "/task/task/7":
            return _reply(url, {"state": self.task, "num_err": int(self.task == "error")})
        return self._object(method, url, data)

    def _object(self, method, url, data):
        assert url.startswith(ADOM)
        in_workspace = self.workspace != "disabled"
        if method != "get" and in_workspace and not self.locked:
            return _reply(url, code=-1)
        parts = url[len(ADOM):].split("/")
        tables = self.working if in_workspace else self.committed
        table = tables[parts[0]]
        if method == "get":
            return _reply(url, [{"name": n, **copy.deepcopy(r)} for n, r in table.items()])
        if method == "add" and len(parts) == 1:
            if data["name"] in table:
                return _reply(url, code=-2)
            record = {k: v for k, v in data.items() if k != "name"}
            if "subnet" in record:
                value = ipaddress.ip_network(record["subnet"])
                record["subnet"] = [str(value.network_address), str(value.netmask)]
            table[data["name"]] = record
        elif method == "add":
            assert parts[2] == "member"
            members = table[parts[1]]["member"]
            members += [m for m in data if m not in members]
        elif method == "update":
            assert data["member"], "a group cannot be empty"
            table[parts[1]]["member"] = list(data["member"])
        elif method == "delete":
            if any(parts[1] in g["member"] for t, groups in tables.items()
                   if t.startswith("addrgrp") for g in groups.values()):
                return _reply(url, code=-10015)
            del table[parts[1]]
        else:
            raise AssertionError(method)
        return _reply(url)


class TestFortiManager(VendorConformance):
    device_type = "fortimanager"
    settings = {"adom": "root", "package": "default", "targets": "FGT1/root"}
    secrets = {"token": TOKEN}
    workspace = "disabled"

    def make_device(self, spec, block_method):
        return Device(self.workspace)


class TestFortiManagerWorkspace(TestFortiManager):
    """The same behaviour with an ADOM lock and commit."""

    workspace = "normal"


def _device(monkeypatch, **options):
    device = Device(**options)
    device.install(monkeypatch)
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    return device


class TestWorkspaceAndInstall(TestFortiManager):
    # Only the tests below; the shared ones ran above
    test_the_spec_is_documented = test_add_and_remove_are_idempotent = None
    test_property_1_idempotence_and_ownership = test_property_2_confirmed_changes = None
    test_a_failed_read_writes_nothing = test_probe_tells_failures_apart = None
    test_errors_do_not_carry_secrets = test_deploy_step = None
    test_certificates_are_verified_unless_turned_off = None
    test_unsupported_ipv6_is_reported = test_reconciliation_and_rename_support = None

    @pytest.mark.parametrize("mode", ["normal", "per-adom"])
    def test_lock_change_commit_install_unlock(self, monkeypatch, mode):
        device = _device(monkeypatch, workspace=mode)
        self.client("address_group").add_rules_bulk(["203.0.113.9"])
        steps = [url.rsplit("/", 1)[1] for method, url, _ in device.calls if method == "exec"]
        assert steps == ["lock", "commit", "package", "commit", "unlock"]
        assert device.managed() == {"203.0.113.9/32"} and not device.locked

    @pytest.mark.parametrize("task, kind", [("error", "rejected"), ("running", "timeout")])
    def test_an_install_that_does_not_succeed_confirms_nothing(self, monkeypatch, task, kind):
        device = _device(monkeypatch, task=task)
        with pytest.raises(DeviceError) as caught:
            self.client("address_group").add_rules_bulk(["203.0.113.9"])
        assert caught.value.kind == kind and caught.value.success == []
        assert device.staged() == {"203.0.113.9/32"} and device.managed() == set()

    def test_nothing_is_installed_while_automatic_install_is_off(self, monkeypatch):
        device = _device(monkeypatch)
        self.client("address_group", auto_deploy=False, package="", targets="").add_rules_bulk(
            ["203.0.113.9"])
        assert not [u for _, u, _ in device.calls if "securityconsole" in u]

    def test_an_emptied_group_keeps_a_placeholder(self, monkeypatch):
        device = _device(monkeypatch)
        client = self.client("address_group")
        client.add_rules_bulk(["203.0.113.9", "2001:db8::9"])
        client.remove_rules_bulk(["203.0.113.9", "2001:db8::9"])
        assert device.installed["addrgrp"]["SOC_BLOCKLIST"]["member"] == ["IPAR_PLACEHOLDER"]
        assert device.installed["addrgrp6"]["SOC_BLOCKLIST_V6"]["member"] == [
            "IPAR_PLACEHOLDER6"]
        assert client.list_entries() == set()
        assert "IPAR_203.0.113.9" not in device.installed["address"]

    def test_a_group_of_someone_else_is_not_touched(self, monkeypatch):
        device = _device(monkeypatch)
        client = self.client("address_group", group_name="servers")
        with pytest.raises(DeviceError) as caught:
            client.add_rules_bulk(["203.0.113.9"])
        assert caught.value.kind == "config" and device.writes == 0

    def test_workflow_mode_is_refused(self, monkeypatch):
        device = _device(monkeypatch, workspace="workflow")
        confirmed, error = _run(self.client("address_group"), "add", ["203.0.113.9"])
        assert not confirmed and error.kind == "config" and device.writes == 0

    def test_install_settings_are_checked(self):
        with pytest.raises(ValueError):
            self.row("address_group", package="")
        with pytest.raises(ValueError):
            self.row("address_group", targets="FGT1/root/extra")
