"""Cradlepoint against a simulated NetCloud Manager and router."""

import copy

import pytest

from clients.errors import DeviceError
from clients.vendors._client import network
from clients.vendors.cradlepoint import PLACEHOLDER, _identity_id
from vendor_conformance import HttpDevice, VendorConformance

KEYS = {"cp_api_id": "sim-cp-id-value", "cp_api_key": "sim-cp-key-value",
        "ecm_api_id": "sim-ecm-id-value", "ecm_api_key": "sim-ecm-key-value"}
HEADERS = {"X-CP-API-ID": KEYS["cp_api_id"], "X-CP-API-KEY": KEYS["cp_api_key"],
           "X-ECM-API-ID": KEYS["ecm_api_id"], "X-ECM-API-KEY": KEYS["ecm_api_key"]}
OURS = _identity_id("SOC_BLOCKLIST")
FOREIGN = "11111111-2222-3333-4444-555555555555"


def merge(base, patch):
    """A documented PATCH: objects merge by key, arrays are replaced whole."""
    for key, value in patch.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            merge(base[key], value)
        else:
            base[key] = copy.deepcopy(value)


class Device(HttpDevice):
    def __init__(self):
        self.config = {"identities": {"ip": {FOREIGN: {
            "_id_": FOREIGN, "name": "Admin_list", "members": [{"address": "192.0.2.1"}]}}},
            "system": {"gps": {"enabled": True}}}
        self.actual = copy.deepcopy(self.config)
        self.synched, self.suspended = True, False
        self.online = True
        self.lag = 0  # reads before the router applies a change
        self.router = "123"
        self.patches = []

    def _apply(self):
        if self.online and not self.suspended:
            self.actual, self.synched = copy.deepcopy(self.config), True

    def managed(self):
        identity = self.actual["identities"]["ip"].get(OURS, {})
        return {network(m["address"]) for m in identity.get("members", [])} - {
            network(PLACEHOLDER)}

    def unrelated(self):
        config = copy.deepcopy(self.config)
        config["identities"]["ip"].pop(OURS, None)
        return config

    def handle(self, request):
        assert request.url.startswith("https://www.cradlepointecm.com/api/v2/")
        if any(request.headers.get(k) != v for k, v in HEADERS.items()):
            return 401, {}
        if request.method == "GET":
            assert request.path == "/api/v2/configuration_managers/"
            if request.query["router.id"] != [self.router]:
                return 200, {"data": [], "meta": {"next": None}}
            if not self.synched:
                if self.lag:
                    self.lag -= 1
                else:
                    self._apply()
            diff = [copy.deepcopy(self.config), []]
            return 200, {"meta": {"next": None}, "data": [{
                "id": "900", "synched": self.synched, "suspended": self.suspended,
                "router": f"https://www.cradlepointecm.com/api/v2/routers/{self.router}/",
                "configuration": diff, "target": copy.deepcopy(diff)}]}
        assert (request.method, request.path) == ("PATCH", "/api/v2/configuration_managers/900/")
        updates, removals = request.json["configuration"]
        assert removals == [] and list(updates) == ["identities"]
        (identity_id, identity), = updates["identities"]["ip"].items()
        assert identity["_id_"] == identity_id == OURS
        assert isinstance(identity["members"], list) and identity["members"]
        self.patches.append(updates)
        merge(self.config, updates)
        self.synched = False
        return 202, ""


class TestCradlepoint(VendorConformance):
    device_type = "cradlepoint"
    settings = {"router_id": "123"}
    secrets = KEYS

    def make_device(self, spec, block_method):
        return Device()

    @pytest.fixture
    def device(self, monkeypatch):
        monkeypatch.setattr("time.sleep", lambda seconds: None)
        device = Device()
        device.install(monkeypatch)
        return device

    def add(self, ips=("192.0.2.10",), **overrides):
        return self.client("address_group", **overrides).add_rules_bulk(list(ips))

    def test_success_waits_for_the_router(self, device):
        device.lag = 3
        assert self.add()["success"] == ["192.0.2.10"]
        assert device.managed() == {"192.0.2.10/32"}

    def test_an_offline_router_confirms_nothing_until_it_syncs(self, device):
        device.online = False
        for _ in range(2):
            with pytest.raises(DeviceError) as error:
                self.add()
            assert error.value.kind == "timeout" and not error.value.success
        assert len(device.patches) == 1 and device.managed() == set()
        with pytest.raises(DeviceError):
            self.client("address_group").list_entries()
        device.online = True
        assert self.add()["skipped"] == ["192.0.2.10"]

    def test_a_suspended_router_is_not_written_to_or_resumed(self, device):
        device.suspended = True
        with pytest.raises(DeviceError) as error:
            self.add()
        assert error.value.kind == "config" and device.writes == 0

    def test_a_foreign_identity_of_the_same_name_is_not_touched(self, device):
        with pytest.raises(DeviceError) as error:
            self.add(group_name="Admin_list")
        assert error.value.kind == "config" and device.writes == 0

    def test_an_unknown_router_is_a_configuration_error(self, device):
        with pytest.raises(DeviceError) as error:
            self.add(router_id="999")
        assert error.value.kind == "config" and device.writes == 0

    def test_removing_the_last_address_keeps_the_placeholder(self, device):
        self.add()
        self.client("address_group").remove_rules_bulk(["192.0.2.10"])
        assert device.actual["identities"]["ip"][OURS]["members"] == [{"address": PLACEHOLDER}]
        result = self.client("address_group").remove_rules_bulk([PLACEHOLDER])
        assert result["failed"] and not result["success"]

    def test_index_keyed_arrays_are_read(self, device):
        self.add(["192.0.2.10", "198.51.100.0/24"])
        identity = device.config["identities"]["ip"][OURS]
        identity["members"] = {str(i): m for i, m in enumerate(identity["members"])}
        assert self.client("address_group").list_entries() == {
            "192.0.2.10/32", "198.51.100.0/24"}
        assert self.add(["203.0.113.7"])["success"] == ["203.0.113.7"]
        assert len(device.managed()) == 3
