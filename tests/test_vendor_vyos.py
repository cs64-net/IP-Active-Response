"""VyOS vendor module against a simulated HTTPS API.

**Validates: Requirements 1.1, 1.3**
"""

import copy
import functools
import inspect
import ipaddress
import json
from urllib.parse import parse_qs

import pytest
from hypothesis import HealthCheck, given
from hypothesis import settings as limits

from clients.errors import DeviceError
from clients.vendors.vyos import EMPTY, OWNER, ROUTE_TAG
from vendor_conformance import HttpDevice, VendorConformance

API_KEY = "sim-vyos-api-key"
LEAVES = ("description", "network", "tag", "address")  # paths ending in a value
MULTI = ("network",)


def _foreign_config():
    return {
        "firewall": {"group": {"network-group": {
            "web_servers": {"description": "someone else",
                            "network": ["192.0.2.1/32", "203.0.113.7/32"]}}}},
        "protocols": {"static": {"route": {
            "192.0.2.7/32": {"blackhole": {}},
            "0.0.0.0/0": {"next-hop": {"192.0.2.254": {}}}}}},
    }


def _fail(message, status=400):
    return status, {"success": False, "data": None, "error": message}


def _ok(data=None):
    return 200, {"success": True, "data": data, "error": None}


def _render(node):
    """As VyOS prints JSON: a multi-value leaf with one value is a string."""
    if isinstance(node, dict):
        return {k: _render(v) for k, v in node.items()}
    if isinstance(node, list) and len(node) == 1:
        return node[0]
    return node


def _apply(config, op, path):
    """One ``set`` or ``delete``; raises ValueError as a failing commit would."""
    leaf = len(path) > 1 and path[-2] in LEAVES
    keys, value = (path[:-2], path[-1]) if leaf else (path[:-1], path[-1])
    parents, node = [], config
    for key in keys:
        parents.append((node, key))
        node = node.setdefault(key, {})
    if not leaf:
        if op != "delete":
            raise ValueError("valueless set is not used")
        del node[value]
    elif op == "set":
        name = path[-2]
        if name == "network":
            ipaddress.ip_network(value)  # host bits must be zero
            if "/" not in value or (":" in value) != (path[2] == "ipv6-network-group"):
                raise ValueError("invalid prefix")
        if name in MULTI:
            if value in node.get(name, []):
                raise ValueError("Configuration path already exists")
            node.setdefault(name, []).append(value)
        else:
            node[name] = value
    else:
        node[path[-2]].remove(value)
        if not node[path[-2]]:
            del node[path[-2]]
    if op == "delete":  # empty nodes disappear
        for parent, key in reversed(parents):
            if not parent[key]:
                del parent[key]


class Device(HttpDevice):
    def __init__(self, config=None):
        self.running = _foreign_config() if config is None else config
        self.saved = copy.deepcopy(self.running)
        self.commits = []

    @staticmethod
    def _split(config):
        """``(the application's addresses, everything else)``."""
        config = copy.deepcopy(config)
        ours = set()
        for groups in config.get("firewall", {}).get("group", {}).values():
            for name in list(groups):
                if groups[name].get("description") == OWNER:
                    ours.update(groups.pop(name).get("network", []))
        for routes in config.get("protocols", {}).get("static", {}).values():
            for prefix in list(routes):
                if routes[prefix].get("blackhole", {}).get("tag") == ROUTE_TAG:
                    ours.add(prefix)
                    del routes[prefix]
        groups = config.get("firewall", {}).get("group", {})
        static = config.get("protocols", {}).get("static", {})
        return ours, tuple({k: v for k, v in part.items() if v} for part in (groups, static))

    def managed(self):
        return self._split(self.saved)[0]

    def staged(self):
        return self._split(self.running)[0]

    def unrelated(self):
        return [self._split(c)[1] for c in (self.running, self.saved)]

    def is_write(self, request):
        return request.path != "/retrieve"

    def is_deploy(self, request):
        return request.path == "/config-file"

    def handle(self, request):
        assert request.method == "POST"
        form = parse_qs(request.body)
        if form.get("key") != [API_KEY]:
            return _fail("Valid API key is required", 401)
        data = json.loads(form["data"][0])
        if request.path == "/retrieve":
            node = self.running
            for key in data["path"]:
                node = node.get(key, {})
            if data["op"] == "exists":
                return _ok(True)
            assert data["op"] == "showConfig"
            return _ok(_render(node)) if node else _fail(EMPTY + "\n")
        if request.path == "/configure":
            candidate = copy.deepcopy(self.running)
            try:
                for command in data:
                    _apply(candidate, command["op"], command["path"])
            except (KeyError, ValueError) as exc:
                return _fail(str(exc))
            self.running = candidate
            self.commits.append(data)
            return _ok()
        assert request.path == "/config-file" and data == {"op": "save"}
        self.saved = copy.deepcopy(self.running)
        return _ok("Saving configuration to '/config/config.boot'...\nDone\n")


def _own_copy(test, examples):
    """A copy of an inherited property test.

    Hypothesis fails a health check when one function object runs on the classes
    of two modules in the same session, as the conformance tests otherwise do.
    """
    inner = test.hypothesis.inner_test

    @functools.wraps(inner)
    def copied(*args, **kwargs):
        return inner(*args, **kwargs)

    del copied.__wrapped__  # given() must see this signature only once
    copied.__signature__ = inspect.signature(inner)
    strategies = test.hypothesis._given_kwargs
    return limits(max_examples=examples, deadline=None,
                  suppress_health_check=[HealthCheck.function_scoped_fixture])(
        given(**strategies)(copied))


class TestVyOS(VendorConformance):
    device_type = "vyos"
    secrets = {"api_key": API_KEY}

    test_property_1_idempotence_and_ownership = _own_copy(
        VendorConformance.test_property_1_idempotence_and_ownership, 25)
    test_property_2_confirmed_changes = _own_copy(
        VendorConformance.test_property_2_confirmed_changes, 50)

    def make_device(self, spec, block_method):
        return Device()

    def _device(self, monkeypatch, config=None):
        device = Device(config)
        device.install(monkeypatch)
        return device

    @pytest.mark.parametrize("method", ["address_group", "null_route"])
    def test_an_empty_configuration_is_filled_in_one_commit(self, monkeypatch, method):
        device = self._device(monkeypatch, {})
        result = self.client(method).add_rules_bulk(self.pool)
        assert result["success"] == self.pool and len(device.commits) == 1
        assert device.managed() == self.client(method).list_entries()

    @pytest.mark.parametrize("kind", ["network-group", "ipv6-network-group"])
    def test_a_group_of_somebody_else_is_not_touched(self, monkeypatch, kind):
        device = self._device(
            monkeypatch, {"firewall": {"group": {kind: {"SOC_BLOCKLIST": {}}}}})
        for call in ("add_rules_bulk", "remove_rules_bulk"):
            with pytest.raises(DeviceError) as error:
                getattr(self.client("address_group"), call)(["192.0.2.1"])
            assert error.value.kind == "config"
        assert device.writes == 0

    @pytest.mark.parametrize("node", [{"blackhole": {}}, {"next-hop": {"192.0.2.254": {}}}])
    def test_a_route_of_somebody_else_is_not_touched(self, monkeypatch, node):
        config = {"protocols": {"static": {"route": {"192.0.2.1/32": node}}}}
        device = self._device(monkeypatch, copy.deepcopy(config))
        added = self.client("null_route").add_rules_bulk(["192.0.2.1", "192.0.2.10"])
        assert [f["ip"] for f in added["failed"]] == ["192.0.2.1"]
        assert added["success"] == ["192.0.2.10"]
        removed = self.client("null_route").remove_rules_bulk(["192.0.2.1", "192.0.2.10"])
        assert removed["skipped"] == ["192.0.2.1"]
        assert device.running == config

    def test_additions_to_an_owned_route_survive_removal(self, monkeypatch):
        route = {"blackhole": {"tag": ROUTE_TAG}, "description": "kept"}
        device = self._device(
            monkeypatch, {"protocols": {"static": {"route": {"192.0.2.1/32": route}}}})
        self.client("null_route").remove_rules_bulk(["192.0.2.1"])
        assert device.running["protocols"]["static"]["route"]["192.0.2.1/32"] == {
            "description": "kept"}

    def test_an_unexplained_read_error_writes_nothing(self, monkeypatch):
        device = self._device(monkeypatch)
        monkeypatch.setattr(device, "handle", lambda request: _fail("Path is not valid"))
        with pytest.raises(DeviceError) as error:
            self.client("address_group").add_rules_bulk(["192.0.2.1"])
        assert error.value.kind == "rejected" and device.writes == 0
