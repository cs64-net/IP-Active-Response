"""Aruba EdgeConnect against a simulated Orchestrator.

**Validates: Requirements 1.1, 1.4, 1.5**
"""

import copy

import pytest

from clients.errors import DeviceError
from clients.vendors import aruba_edgeconnect as module
from clients.vendors._client import Connection, network
from services.vendor_devices import STAGED_PREFIX
from vendor_conformance import HttpDevice, VendorConformance

KEY = "sim-api-key-value"
NAME = "SOC_BLOCKLIST"


def rule(ips, comment):
    return {"includedIPs": ips, "excludedIPs": [], "includedGroups": [], "comment": comment}


class Device(HttpDevice):
    """The address groups stored on Orchestrator. No appliance is simulated."""

    def __init__(self):
        self.version = "9.5.1.40000"
        self.groups = {"servers": {"name": "servers", "type": "AG", "rules": [
            rule(["192.0.2.1/32", "203.0.113.7"], "servers")]}}

    def managed(self):
        group = self.groups.get(NAME, {"rules": []})
        return {network(ip) for r in group["rules"] if r["comment"] == module.OWNER
                for ip in r["includedIPs"]}

    def unrelated(self):
        return copy.deepcopy({n: g for n, g in self.groups.items() if n != NAME})

    def handle(self, request):
        if request.headers.get("X-Auth-Token") != KEY:
            return 401, {"error": "unauthorized"}
        assert request.url.startswith("https://sim.invalid:443/gms/rest/")
        if request.path == "/gms/rest/gms/versions":
            assert request.method == "GET"
            return 200, {"current": self.version, "installed": [self.version]}
        assert request.path == "/gms/rest/ipObjects/addressGroup"
        if request.method == "GET":
            name = request.query["name"][0]
            if name not in self.groups:
                return 404, ""
            return 200, copy.deepcopy(self.groups[name])
        assert request.method in ("POST", "PUT"), "the group must not be deleted"
        body = request.json
        assert body["type"] == "AG" and body["rules"]
        assert all(r["includedIPs"] and r["comment"] for r in body["rules"])
        if request.method == "PUT" and body["name"] not in self.groups:
            return 404, {"error": "not found"}
        self.groups[body["name"]] = body
        return 204, ""


class TestArubaEdgeConnect(VendorConformance):
    device_type = "aruba_edgeconnect"
    secrets = {"api_key": KEY}

    def make_device(self, spec, block_method):
        return Device()


@pytest.fixture
def setup(monkeypatch):
    device = Device()
    device.install(monkeypatch)
    client = module.EdgeConnectClient(Connection(
        "sim.invalid", 443, NAME, "address_group", secrets={"api_key": KEY}))
    return client, device


def test_every_confirmed_address_is_reported_as_staged(setup):
    client, device = setup
    first = client.add_rules_bulk(["192.0.2.1", "2001:db8::1"])
    again = client.add_rules_bulk(["192.0.2.1"])
    gone = client.remove_rules_bulk(["192.0.2.1", "198.51.100.9"])
    for result in (first, again, gone):
        done = result["success"] + result["skipped"]
        assert done and set(result["notes"]) == set(done)
        assert all(n.startswith(STAGED_PREFIX) for n in result["notes"].values())


def test_emptied_group_is_kept_with_a_placeholder(setup):
    client, device = setup
    client.add_rules_bulk(["192.0.2.1"])
    client.remove_rules_bulk(["192.0.2.1"])
    assert device.groups[NAME]["rules"] == [rule([module.PLACEHOLDER], module.EMPTY)]
    assert client.add_rules_bulk(["192.0.2.10"])["success"] == ["192.0.2.10"]
    assert device.groups[NAME]["rules"] == [rule(["192.0.2.10"], module.OWNER)]


def test_removing_from_a_missing_group_writes_nothing(setup):
    client, device = setup
    assert client.remove_rules_bulk(["192.0.2.1"])["skipped"] == ["192.0.2.1"]
    assert device.writes == 0


@pytest.mark.parametrize("rules", [
    [rule(["10.0.0.1"], "made by an admin")],
    [rule(["10.0.0.1"], module.OWNER), rule(["10.0.0.2"], "added by an admin")],
    [{**rule(["10.0.0.1"], module.OWNER), "excludedIPs": ["10.0.0.1"]}],
    [{**rule(["10.0.0.1"], module.OWNER), "includedGroups": ["servers"]}],
    [rule(["10.0.0.1-10.0.0.9"], module.OWNER)],
    [rule([module.PLACEHOLDER, "10.0.0.1"], module.EMPTY)],
])
def test_a_group_changed_outside_the_application_is_not_written(setup, rules):
    client, device = setup
    device.groups[NAME] = {"name": NAME, "type": "AG", "rules": rules}
    with pytest.raises(DeviceError) as error:
        client.add_rules_bulk(["192.0.2.1"])
    assert error.value.kind == "config" and device.writes == 0


def test_old_orchestrator_is_refused(setup):
    client, device = setup
    device.version = "9.2.9.40000"
    with pytest.raises(DeviceError) as error:
        client.add_rules_bulk(["192.0.2.1"])
    assert error.value.kind == "config" and device.writes == 0
