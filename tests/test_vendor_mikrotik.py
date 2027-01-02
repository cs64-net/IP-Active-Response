"""MikroTik vendor module against a simulated RouterOS v7 REST API.

**Validates: Requirements 1.1, 1.3**
"""

import base64
import copy
import ipaddress

import pytest

from clients.errors import DeviceError
from clients.vendors.mikrotik import OWNER
from vendor_conformance import HttpDevice, VendorConformance

USER, PASSWORD = "api", "sim-routeros-password"
LISTS = ("/ip/firewall/address-list", "/ipv6/firewall/address-list")
ROUTES = ("/ip/route", "/ipv6/route")
NAME = "SOC_BLOCKLIST"


def _foreign():
    return {
        "/ip/firewall/address-list": [
            {"list": "trusted", "address": "192.0.2.1"},
            {"list": "trusted", "address": "192.0.2.20-192.0.2.30"}],
        "/ipv6/firewall/address-list": [{"list": "trusted", "address": "2001:db8:ffff::/48"}],
        "/ip/route": [
            {"dst-address": "192.0.2.7/32", "blackhole": ""},
            {"dst-address": "0.0.0.0/0", "gateway": "192.0.2.254"}],
        "/ipv6/route": [],
    }


def _network(value):
    return ipaddress.ip_network(value, strict=False)


class Device(HttpDevice):
    def __init__(self, records=None):
        self.menus = {menu: [] for menu in LISTS + ROUTES}
        self.last_id = 0
        for menu, entries in (_foreign() if records is None else records).items():
            for entry in entries:
                self._store(menu, entry)

    def _store(self, menu, entry):
        self.last_id += 1
        record = {".id": f"*{self.last_id:X}", "disabled": "false", "dynamic": "false",
                  **entry}
        self.menus[menu].append(record)
        return record

    def managed(self):
        return {str(_network(r.get("address") or r.get("dst-address")))
                for records in self.menus.values() for r in records
                if r.get("comment") == OWNER and r["disabled"] == "false"}

    def unrelated(self):
        return {menu: [r for r in records if r.get("comment") != OWNER]
                for menu, records in copy.deepcopy(self.menus).items()}

    def handle(self, request):
        token = base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
        if request.headers.get("Authorization") != f"Basic {token}":
            return 401, {"error": 401, "message": "Unauthorized"}
        assert request.path.startswith("/rest/")
        path = request.path[len("/rest"):]
        if path == "/system/resource":
            return 200, {"version": "7.16 (stable)", "board-name": "CHR"}
        menu, record_id = path, None
        if "/*" in path:
            menu, record_id = path.rsplit("/", 1)
        records = self.menus[menu]
        if request.method == "GET":
            query = {k: v[0] for k, v in request.query.items()}
            wanted = query.pop(".proplist").split(",")
            return 200, [{k: v for k, v in r.items() if k in wanted}
                         for r in records if all(r.get(k) == v for k, v in query.items())]
        if request.method == "PUT":
            assert request.headers["Content-Type"] == "application/json"
            return self._put(menu, dict(request.json))
        found = next((r for r in records if r[".id"] == record_id), None)
        if found is None:
            return 404, {"error": 404, "message": "Not Found"}
        if request.method == "PATCH":
            found.update(request.json)
            return 200, found
        assert request.method == "DELETE"
        records.remove(found)
        return 204, ""

    def _put(self, menu, body):
        v6 = menu.startswith("/ipv6")
        if menu in ROUTES:
            assert set(body) == {"dst-address", "blackhole", "comment"}
            assert body["blackhole"] == "" and "/" in body["dst-address"]
            assert (_network(body["dst-address"]).version == 6) == v6
        else:
            assert set(body) == {"list", "address", "comment"}
            address = _network(body["address"])
            assert (address.version == 6) == v6
            if any(r["list"] == body["list"] and "-" not in r["address"]
                   and _network(r["address"]) == address for r in self.menus[menu]):
                return 400, {"error": 400, "message": "Bad Request",
                             "detail": "failure: already have such entry"}
            if v6:
                body["address"] = str(address)  # stored with a prefix length
        return 201, self._store(menu, body)


class TestMikroTik(VendorConformance):
    device_type = "mikrotik"
    settings = {"username": USER}
    secrets = {"password": PASSWORD}

    def make_device(self, spec, block_method):
        return Device()

    def _device(self, monkeypatch, records=None):
        device = Device(records)
        device.install(monkeypatch)
        return device

    def test_a_list_of_somebody_else_is_not_used(self, monkeypatch):
        device = self._device(monkeypatch, {"/ip/firewall/address-list": [
            {"list": NAME, "address": "203.0.113.99", "comment": "office"}]})
        with pytest.raises(DeviceError) as error:
            self.client("address_group").add_rules_bulk(["192.0.2.1"])
        assert error.value.kind == "config"
        removed = self.client("address_group").remove_rules_bulk(["203.0.113.99"])
        assert removed["skipped"] == ["203.0.113.99"] and device.writes == 0

    @pytest.mark.parametrize("extra, outcome", [
        ({}, "skipped"), ({"dynamic": "true"}, "failed"), ({"disabled": "true"}, "failed")])
    def test_a_foreign_entry_in_our_list_is_not_changed(self, monkeypatch, extra, outcome):
        menu = "/ip/firewall/address-list"
        device = self._device(monkeypatch, {menu: [
            {"list": NAME, "address": "203.0.113.99", "comment": OWNER},
            {"list": NAME, "address": "192.0.2.1", **extra}]})
        before = device.unrelated()
        added = self.client("address_group").add_rules_bulk(["192.0.2.1"])
        assert len(added[outcome]) == 1
        assert self.client("address_group").remove_rules_bulk(["192.0.2.1"])["skipped"]
        assert device.unrelated() == before

    @pytest.mark.parametrize("route, outcome", [
        ({"blackhole": ""}, "skipped"),
        ({"gateway": "192.0.2.254"}, "failed"),
        ({"gateway": "ether1", "dynamic": "true", "connect": "true"}, "failed")])
    def test_a_route_of_somebody_else_is_not_changed(self, monkeypatch, route, outcome):
        device = self._device(monkeypatch, {"/ip/route": [
            {"dst-address": "192.0.2.1/32", **route}]})
        before = device.unrelated()
        added = self.client("null_route").add_rules_bulk(["192.0.2.1", "192.0.2.10"])
        assert len(added[outcome]) == 1 and "192.0.2.10" in added["success"]
        removed = self.client("null_route").remove_rules_bulk(["192.0.2.1", "192.0.2.10"])
        assert "192.0.2.1" in removed["skipped"]
        assert device.unrelated() == before and device.managed() == set()

    @pytest.mark.parametrize("method, menu, key", [
        ("address_group", "/ip/firewall/address-list", "address"),
        ("null_route", "/ip/route", "dst-address")])
    def test_a_disabled_record_of_ours_is_enabled_again(self, monkeypatch, method, menu, key):
        record = {key: "192.0.2.1/32", "comment": OWNER, "disabled": "true"}
        record.update({"list": NAME} if key == "address" else {"blackhole": ""})
        device = self._device(monkeypatch, {menu: [record]})
        assert self.client(method).list_entries() == set()
        assert self.client(method).add_rules_bulk(["192.0.2.1"])["success"] == ["192.0.2.1"]
        assert device.managed() == {"192.0.2.1/32"} and len(device.menus[menu]) == 1
