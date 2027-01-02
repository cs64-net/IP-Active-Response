"""VMware NSX against a simulated NSX Manager (Policy API). No real device."""

import base64
import copy

import pytest

from clients.errors import DeviceError
from clients.vendors._client import network
from clients.vendors.vmware_nsx import OWNER
from vendor_conformance import HttpDevice, VendorConformance

BASE = "/policy/api/v1/infra/domains/default/groups"
NAME = "SOC_BLOCKLIST"
USER, PASSWORD = "svc@corp.example", "sim-nsx-secret-42"


def ip_group(group_id, owner, addresses, display_name=None):
    return {"id": group_id, "display_name": display_name or group_id, "description": owner,
            "_revision": 0, "expression": [{"resource_type": "IPAddressExpression",
                                            "id": "e1", "ip_addresses": list(addresses)}]}


class Manager(HttpDevice):

    def __init__(self, page_size=1):
        self.page_size = page_size
        self.groups = {g["id"]: g for g in (
            ip_group("web_servers", "someone else", ["192.0.2.1", "203.0.113.7"]),
            # Looks like a member group of ours, but is not ours
            ip_group(f"{NAME}_v4_1", "by hand", ["192.0.2.10"]),
        )}
        self.log = []

    def _ours(self):
        parent = self.groups.get(NAME)
        if not parent or parent["description"] != OWNER:
            return
        for expression in parent["expression"]:
            for path in expression["paths"]:
                child = self.groups[path.rsplit("/", 1)[1]]
                if child["description"] == OWNER:
                    yield child

    def managed(self):
        return {network(ip) for child in self._ours() for e in child["expression"]
                for ip in e["ip_addresses"]}

    def unrelated(self):
        return copy.deepcopy({k: g for k, g in self.groups.items()
                              if g["description"] != OWNER})

    def handle(self, request):
        basic = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
        if request.headers.get("Authorization") != basic:
            return 403, {"error_message": "The credentials were incorrect."}
        method, data = request.method, request.json
        self.log.append((method, request.path))
        assert request.path.startswith(BASE), request.path
        parts = request.path[len(BASE):].strip("/").split("/")
        if parts == [""]:
            assert method == "GET"
            ids = sorted(self.groups)
            start = int(request.query.get("cursor", ["0"])[0])
            size = min(self.page_size, int(request.query.get("page_size", ["1000"])[0]))
            reply = {"results": [copy.deepcopy(self.groups[i]) for i in ids[start:start + size]]}
            if not start:
                reply["result_count"] = len(ids)
            if start + size < len(ids):
                reply["cursor"] = str(start + size)
            return 200, reply
        if len(parts) == 1:
            assert method == "PUT"
            return self._put(parts[0], data)
        return self._expression(method, parts, request.query, data)

    def _put(self, group_id, data):
        current = self.groups.get(group_id)
        if current and data.get("_revision") != current["_revision"]:
            return 412, {"error_message": "stale _revision"}
        for expression in data["expression"]:
            if expression["resource_type"] == "PathExpression":
                assert expression["paths"]
                for path in expression["paths"]:
                    assert path.rsplit("/", 1)[1] in self.groups, "unknown group path"
            elif not self._valid(expression["ip_addresses"]):
                return 400, {"error_message": "invalid ip_addresses"}
        self.groups[group_id] = {**copy.deepcopy(data), "id": group_id,
                                 "_revision": current["_revision"] + 1 if current else 0}
        return 200, copy.deepcopy(self.groups[group_id])

    @staticmethod
    def _valid(addresses):
        return (1 <= len(addresses) <= 25000
                and len({":" in a for a in addresses}) == 1)

    def _expression(self, method, parts, query, data):
        group_id, kind, expression_id = parts
        assert kind == "ip-address-expressions"
        group = self.groups[group_id]
        found = next((e for e in group["expression"] if e["id"] == expression_id), None)
        if method == "PATCH":
            assert data["resource_type"] == "IPAddressExpression" and found is None
            if not self._valid(data["ip_addresses"]):
                return 400, {"error_message": "invalid ip_addresses"}
            group["expression"] = [copy.deepcopy(data)]
        elif found is None:
            return 404, {"error_message": "no such expression"}
        elif method == "DELETE":
            group["expression"].remove(found)
        else:
            assert method == "POST"
            action, given = query["action"][0], data["ip_addresses"]
            if action == "add":
                result = found["ip_addresses"] + [a for a in given
                                                  if a not in found["ip_addresses"]]
            else:
                assert action == "remove"
                result = [a for a in found["ip_addresses"] if a not in given]
            if not self._valid(result):
                return 400, {"error_message": "invalid ip_addresses"}
            found["ip_addresses"] = result
        group["_revision"] += 1
        return 200, ""


class TestVmwareNsx(VendorConformance):
    device_type = "vmware_nsx"
    settings = {"username": USER}
    secrets = {"password": PASSWORD}

    def make_device(self, spec, block_method):
        return Manager()

    @pytest.fixture
    def manager(self, monkeypatch):
        monkeypatch.setattr("time.sleep", lambda seconds: None)
        device = Manager()
        device.install(monkeypatch)
        return device

    def _client(self, **overrides):
        return self.client("address_group", **overrides)

    def _members(self, manager):
        return {g["id"]: sorted(a for e in g["expression"] for a in e["ip_addresses"])
                for g in manager._ours()}

    def test_full_member_groups_are_split_and_refilled(self, manager):
        ips = [f"198.51.100.{n}" for n in range(1, 6)] + ["2001:db8::1"]
        client = self._client(group_limit=2)
        assert client.add_rules_bulk(ips)["success"] == ips
        members = self._members(manager)
        # _v4_1 belongs to someone else, so numbering skips it
        assert sorted(members) == [f"{NAME}_v4_2", f"{NAME}_v4_3", f"{NAME}_v4_4",
                                   f"{NAME}_v6_1"]
        assert all(len(m) <= 2 for m in members.values())

        client.remove_rules_bulk(ips[:2])  # empties the first member group
        assert self._members(manager)[f"{NAME}_v4_2"] == []
        assert ("DELETE", f"{BASE}/{NAME}_v4_2/ip-address-expressions/addresses") in manager.log
        client.add_rules_bulk(["198.51.100.20"])
        assert self._members(manager)[f"{NAME}_v4_2"] == ["198.51.100.20"]
        assert len(manager.groups[NAME]["expression"][0]["paths"]) == 4

    def test_every_page_of_the_group_list_is_read(self, manager):
        self._client().add_rules_bulk(["192.0.2.50"])
        assert self._client().list_entries() == {"192.0.2.50/32"}
        assert manager.page_size == 1 and len(manager.groups) > 2

    def test_a_truncated_group_list_writes_nothing(self, manager, monkeypatch):
        real = manager.handle

        def truncated(request):
            status, reply = real(request)
            reply.pop("cursor", None)
            return status, reply

        monkeypatch.setattr(manager, "handle", truncated)
        with pytest.raises(DeviceError, match="truncated"):
            self._client().add_rules_bulk(["192.0.2.50"])
        assert manager.writes == 0

    @pytest.mark.parametrize("foreign", [
        ip_group(NAME, "by hand", ["192.0.2.1"]),
        ip_group("uuid-1", "by hand", ["192.0.2.1"], display_name=NAME),
    ], ids=["same id", "same display name"])
    def test_a_group_of_someone_else_is_refused(self, manager, foreign):
        manager.groups[foreign["id"]] = foreign
        with pytest.raises(DeviceError) as caught:
            self._client().add_rules_bulk(["192.0.2.50"])
        assert caught.value.kind == "config" and manager.writes == 0

    def test_a_concurrent_change_of_the_parent_is_not_overwritten(self, manager, monkeypatch):
        client = self._client(group_limit=1)
        client.add_rules_bulk(["192.0.2.50"])
        real = manager.handle

        def racing(request):
            if request.method == "PUT" and request.path == f"{BASE}/{NAME}":
                manager.groups[NAME]["_revision"] += 1  # someone else saved first
            return real(request)

        monkeypatch.setattr(manager, "handle", racing)
        with pytest.raises(DeviceError) as caught:
            client.add_rules_bulk(["192.0.2.51"])
        assert caught.value.kind == "rejected" and not caught.value.success
        assert manager.managed() == {"192.0.2.50/32"}
        monkeypatch.setattr(manager, "handle", real)  # the next run links the group
        assert client.add_rules_bulk(["192.0.2.51"])["success"] == ["192.0.2.51"]
        assert manager.managed() == {"192.0.2.50/32", "192.0.2.51/32"}

    def test_addresses_beyond_a_limit_of_the_manager_are_reported(self, manager, monkeypatch):
        """**Validates: Requirements 2.5**"""
        real = manager.handle

        def full(request):
            if request.method == "PUT" and request.path.endswith("_v4_4"):
                return 400, {"error_message": "maximum number of IP addresses reached"}
            return real(request)

        monkeypatch.setattr(manager, "handle", full)
        ips = ["198.51.100.1", "198.51.100.2", "198.51.100.3"]
        with pytest.raises(DeviceError, match="maximum number") as caught:
            self._client(group_limit=1).add_rules_bulk(ips)
        assert caught.value.success == ips[:2]
        assert manager.managed() == {"198.51.100.1/32", "198.51.100.2/32"}

    def test_a_busy_manager_is_retried(self, manager, monkeypatch):
        real, busy = manager.handle, [True]

        def once_busy(request):
            return (503, {}) if busy and busy.pop() else real(request)

        monkeypatch.setattr(manager, "handle", once_busy)
        assert self._client().add_rules_bulk(["192.0.2.50"])["success"] == ["192.0.2.50"]
