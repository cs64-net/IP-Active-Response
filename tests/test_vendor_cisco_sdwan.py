"""Cisco Catalyst SD-WAN module against a simulated SD-WAN Manager.

**Validates: Requirements 1.4, 1.5**
"""

import copy
import json
from urllib.parse import parse_qs

import pytest

from clients.errors import DeviceError
from clients.vendors import cisco_sdwan
from vendor_conformance import HttpDevice, VendorConformance

PASSWORD = "sim-secret-value"
XSRF = "sim-xsrf-token"
LISTS = "/dataservice/template/policy/list/"
NAME = "SOC_BLOCKLIST"
KEYS = {"dataprefix": ("dataPrefix", "ipPrefix"),
        "dataipv6prefix": ("dataipv6prefix", "ipv6Prefix")}


def _list(list_id, kind, name, description, *values):
    body_type, key = KEYS[kind]
    return {"listId": list_id, "name": name, "description": description, "type": body_type,
            "entries": [{key: v} for v in values]}


class Device(HttpDevice):
    """A Manager with a foreign list; its active policy uses the lists in ``used``."""

    def __init__(self):
        self.saved = {"dataprefix": {"l1": _list("l1", "dataprefix", "branch_nets", "others",
                                                 "192.0.2.1/32", "10.0.0.0/8")},
                      "dataipv6prefix": {}}
        self.running = copy.deepcopy(self.saved)
        self.used = {"branch_nets", NAME, NAME + "-v6"}
        self.task = {"summary": {"status": "done"}, "data": [{"statusId": "success"}]}
        self.activations = 0
        self.logged_out = 0

    # ── The harness's view ──

    @staticmethod
    def _ours(config):
        found = set()
        for kind, lists in config.items():
            for item in lists.values():
                if item["description"] == cisco_sdwan.OWNER:
                    values = {e[KEYS[kind][1]] for e in item["entries"]}
                    found |= values - {f[3] for f in cisco_sdwan.FAMILIES.values()}
        return found

    def managed(self):
        return self._ours(self.running)

    def staged(self):
        return self._ours(self.saved)

    def unrelated(self):
        return [json.dumps({i: x for lists in config.values() for i, x in lists.items()
                            if x["description"] != cisco_sdwan.OWNER}, sort_keys=True)
                for config in (self.running, self.saved)]

    # ── The API ──

    def is_write(self, request):
        return request.method != "GET" and request.path not in ("/j_security_check", "/logout")

    def is_deploy(self, request):
        return "/vsmart/activate/" in request.path

    def handle(self, request):
        path, method = request.path, request.method
        if path == "/j_security_check":
            form = parse_qs(request.body)
            ok = (form.get("j_username"), form.get("j_password")) == (["api"], [PASSWORD])
            return 200, "" if ok else "<html><body>Login</body></html>"
        if path == "/dataservice/client/token":
            return 200, XSRF
        assert request.headers.get("X-XSRF-TOKEN") == XSRF
        if path == "/logout":
            self.logged_out += 1
            return 302, ""
        if path.startswith(LISTS):
            kind, _, list_id = path[len(LISTS):].partition("/")
            return self._lists(method, kind, list_id, request.json)
        if path == "/dataservice/template/policy/vsmart":
            return 200, {"data": [{"policyId": "p-old", "isPolicyActivated": False},
                                  {"policyId": "p-1", "isPolicyActivated": True}]}
        if path.startswith("/dataservice/template/policy/vsmart/activate/"):
            assert path.endswith("/p-1") and request.query == {"confirm": ["true"]}
            assert request.json == {"isEdited": True}
            self.activations += 1
            if self.task["data"] == [{"statusId": "success"}]:
                self.running = copy.deepcopy(self.saved)
            return 200, {"id": "task-1"}
        assert path == "/dataservice/device/action/status/task-1", path
        return 200, self.task

    def _view(self, item):
        return {**copy.deepcopy(item), "isActivatedByVsmart": item["name"] in self.used}

    def _lists(self, method, kind, list_id, data):
        lists = self.saved[kind]
        body_type, key = KEYS[kind]
        if method == "GET":
            if list_id:
                return 200, self._view(lists[list_id])
            return 200, {"data": [self._view(x) for x in lists.values()]}
        assert data["type"] == body_type
        if not data["entries"]:
            return 400, {"error": "a list needs an entry"}
        assert all(key in e for e in data["entries"])
        if method == "POST":
            list_id = f"{kind}-{len(lists) + 1}"
        else:
            assert data["listId"] == list_id and list_id in lists
        lists[list_id] = {**data, "listId": list_id}
        return 200, {"listId": list_id} if method == "POST" else {"masterTemplatesAffected": []}


class TestCiscoSdwan(VendorConformance):
    device_type = "cisco_sdwan"
    settings = {"username": "api"}
    secrets = {"password": PASSWORD}

    def make_device(self, spec, block_method):
        return Device()


@pytest.fixture
def sim(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    device = Device()
    device.install(monkeypatch)
    return device


def _client(**settings):
    from clients.vendors._client import Connection
    return cisco_sdwan.CiscoSdwanClient(Connection(
        "sdwan.invalid", 443, NAME, "address_group",
        {"username": "api", "auto_deploy": False, **settings}, {"password": PASSWORD}))


def _ours(device, *values, description=cisco_sdwan.OWNER):
    device.saved["dataprefix"]["l2"] = _list("l2", "dataprefix", NAME, description, *values)


def test_staged_changes_are_saved_and_never_activated(sim):
    result = _client().add_rules_bulk(["203.0.113.9", "2001:db8::9"])
    assert result["success"] == ["203.0.113.9", "2001:db8::9"]
    assert sim.staged() == {"203.0.113.9/32", "2001:db8::9/128"}
    assert not sim.activations and sim.managed() == set() and sim.logged_out == 1


def test_an_administrators_entry_and_the_placeholder(sim):
    _ours(sim, "192.0.2.5/32")
    _client().remove_rules_bulk(["192.0.2.5"])
    assert sim.saved["dataprefix"]["l2"]["entries"] == [{"ipPrefix": "192.0.2.255/32"}]
    assert _client().list_entries() == set()
    _client().add_rules_bulk(["192.0.2.6"])
    assert sim.saved["dataprefix"]["l2"]["entries"] == [{"ipPrefix": "192.0.2.6/32"}]


def test_a_foreign_list_of_the_same_name_is_left_alone(sim):
    _ours(sim, "192.0.2.9/32", description="mine")
    with pytest.raises(DeviceError) as caught:
        _client().add_rules_bulk(["203.0.113.9"])
    assert caught.value.kind == "config" and sim.writes == 0


def test_a_list_the_active_policy_does_not_use_blocks_nothing(sim):
    sim.used = {NAME}
    result = _client(auto_deploy=True).add_rules_bulk(["203.0.113.9", "2001:db8::9"])
    assert result["success"] == ["203.0.113.9"]
    assert [f["ip"] for f in result["failed"]] == ["2001:db8::9"]
    sim.used = set()
    result = _client(auto_deploy=True).add_rules_bulk(["203.0.113.9"])
    assert not result["success"] + result["skipped"] and sim.activations == 1


def test_no_active_policy_confirms_nothing(sim, monkeypatch):
    monkeypatch.setattr(cisco_sdwan.CiscoSdwanClient, "_data", lambda self, path: [])
    sim.used = {NAME}
    _ours(sim, "192.0.2.5/32")
    monkeypatch.setattr(cisco_sdwan.CiscoSdwanClient, "_find",
                        lambda self, version: self._read_list(version, "l2"))
    with pytest.raises(DeviceError) as caught:
        _client(auto_deploy=True).add_rules_bulk(["192.0.2.5"])
    assert caught.value.kind == "config" and not caught.value.skipped and not sim.activations


@pytest.mark.parametrize("task, kind", [
    ({"summary": {"status": "in_progress"}, "data": []}, "timeout"),
    ({"summary": {"status": "done"}, "data": [{"statusId": "failure"}]}, "rejected"),
    ({"summary": {"status": "done"}, "data": [{"statusId": "success_scheduled"}]}, "timeout"),
    ({"summary": {"status": "done"}, "data": []}, "rejected"),
    ({"summary": {"status": "done"}, "data": [{"statusId": "success"}],
      "validation": {"status": "Validation failure"}}, "rejected"),
], ids=["running", "failed", "scheduled", "no tasks", "validation"])
def test_an_activation_that_does_not_succeed_confirms_nothing(sim, task, kind):
    sim.task = task
    with pytest.raises(DeviceError) as caught:
        _client(auto_deploy=True).add_rules_bulk(["203.0.113.9"])
    assert caught.value.kind == kind and not caught.value.success + caught.value.skipped
