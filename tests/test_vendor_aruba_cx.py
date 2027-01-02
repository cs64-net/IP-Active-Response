"""Aruba AOS-CX against a simulated switch built from the REST API reference."""

import copy
import ipaddress
from email.message import Message
from types import SimpleNamespace
from urllib.parse import parse_qs

import pytest

from clients.errors import DeviceError
from clients.vendors.aruba_cx import FIRST_SEQUENCE, OWNER_NAME, OWNER_TAG
from vendor_conformance import HttpDevice, VendorConformance

API = "/rest/v10.10"
ROUTE_API = "/rest/v10.17"  # the first version with a static route name
GROUPS = f"{API}/system/acl_object_groups"
VRF = f"{ROUTE_API}/system/vrfs/default"
ROUTES = f"{VRF}/static_routes"
PASSWORD = "sim-secret-value"
NAME = "SOC_BLOCKLIST"


def _group(name, family, entries, version=7):
    return {"name": name, "object_type": family, "cfg_addresses": entries,
            "cfg_version": version, "vsx_sync": [], "status": {"state": "applied"}}


class Device(HttpDevice):
    def __init__(self):
        self.groups = {("web_servers", "ipv4"): _group(
            "web_servers", "ipv4", {"10": "192.0.2.1", "20": "203.0.113.7"})}
        self.routes = {
            "192.0.2.0/24": {"0": {"type": "forward", "tag": None}},
            "203.0.113.0/24": {"0": {"type": "nullroute", "tag": 5}},
            "198.18.0.0/15": {},  # someone else's route without a next hop
        }
        self.names = {}  # prefix -> static route name
        self.startup = None
        self.sessions = 0
        self.program_state = "applied"

    def _ours(self):
        found = set()
        for (name, _), group in self.groups.items():
            if name != "web_servers":
                for value in group["cfg_addresses"].values():
                    address, mask = value.split("/")  # always written with a mask
                    length = bin(int(ipaddress.ip_address(mask))).count("1")
                    found.add(f"{address}/{length}")
        return found | {p for p, hops in self.routes.items()
                        if self.names.get(p) == OWNER_NAME and hops}

    def managed(self):
        return self._ours()

    def unrelated(self):
        return (copy.deepcopy(self.groups.get(("web_servers", "ipv4"))),
                copy.deepcopy({p: (self.routes.get(p), self.names.get(p))
                               for p in ("192.0.2.0/24", "203.0.113.0/24", "198.18.0.0/15")}))

    def is_write(self, request):
        return request.method != "GET" and not request.path.endswith(("/login", "/logout"))

    def _respond(self, prepared):
        response = super()._respond(prepared)
        if prepared.url.endswith("/login") and response.status_code == 200 and not response.text:
            response.headers["X-Csrf-Token"] = "csrf-1"
            cookie = Message()
            cookie["Set-Cookie"] = "id=session-1; Path=/; Secure; HttpOnly"
            response.raw = SimpleNamespace(_original_response=SimpleNamespace(msg=cookie))
            # requests reads cookies from the raw reply inside Session.send
        return response

    def handle(self, request):
        method, path, data = request.method, request.path, request.json
        if path in (f"{API}/login", f"{ROUTE_API}/login"):
            form = parse_qs(request.body)
            assert request.headers["x-use-csrf-token"] == "true" and not request.query
            if form.get("password") != [PASSWORD] or form.get("username") != ["api"]:
                return 401, ""
            self.sessions += 1
            return 200, ""
        if (request.headers.get("x-csrf-token") != "csrf-1"
                or "id=session-1" not in request.headers.get("Cookie", "")):
            return 401, ""
        if path in (f"{API}/logout", f"{ROUTE_API}/logout"):
            self.sessions -= 1
            return 200, ""
        if path == GROUPS and method == "GET":
            assert request.query == {"depth": ["2"]} or not request.query
            return 200, {f"{n},{t}": copy.deepcopy(g) for (n, t), g in self.groups.items()}
        if path.startswith(GROUPS):
            if method == "POST":
                key = (data["name"], data["object_type"])
                assert key not in self.groups
                self.groups[key] = _group(*key, {})
            else:
                key = tuple(path.rsplit("/", 1)[1].split(","))
                assert set(data) == {"cfg_addresses", "cfg_version", "vsx_sync"}
            self.groups[key].update(
                cfg_addresses=data["cfg_addresses"], cfg_version=data["cfg_version"],
                status={"state": self.program_state, "message": "TCAM full"})
            return (201 if method == "POST" else 200), ""
        if path.endswith("/fullconfigs/startup-config"):
            assert method == "PUT"
            api = path.removesuffix("/fullconfigs/startup-config")
            assert api in (API, ROUTE_API)
            assert request.query == {"from": [f"{api}/fullconfigs/running-config"]}
            self.startup = self._ours()
            return 200, ""
        if path == ROUTES and method == "GET":
            assert request.query in ({"depth": ["3"]}, {})
            return 200, {p: {"prefix": p, "name": self.names.get(p),
                             "static_nexthops": copy.deepcopy(h)}
                         for p, h in self.routes.items()}
        if path == ROUTES:
            assert data["vrf"] == VRF and data["name"] == OWNER_NAME
            if data["prefix"] in self.routes:
                return 400, ""
            self.routes[data["prefix"]] = {}
            self.names[data["prefix"]] = data["name"]
            return 201, ""
        prefix = path[len(ROUTES) + 1:]
        if method == "DELETE":
            del self.routes[prefix]
            self.names.pop(prefix, None)
            return 204, ""
        prefix = prefix[:-len("/static_nexthops")]
        assert data == {"id": 0, "type": "nullroute", "tag": OWNER_TAG}
        self.routes[prefix]["0"] = {"type": data["type"], "tag": data["tag"]}
        return 201, ""


class TestArubaCx(VendorConformance):
    device_type = "aruba_cx"
    settings = {"username": "api"}
    secrets = {"password": PASSWORD}

    def make_device(self, spec, block_method):
        return Device()

    def _device(self, monkeypatch):
        monkeypatch.setattr("time.sleep", lambda seconds: None)
        device = Device()
        device.install(monkeypatch)
        return device

    def test_entries_use_the_documented_spelling_and_sessions_are_closed(self, monkeypatch):
        device = self._device(monkeypatch)
        client = self.client("address_group")
        client.add_rules_bulk(["192.0.2.1", "198.51.100.0/24", "2001:db8:1::/64"])
        assert device.groups[(NAME, "ipv4")]["cfg_addresses"] == {
            str(FIRST_SEQUENCE): "192.0.2.1/255.255.255.255",
            str(FIRST_SEQUENCE + 10): "198.51.100.0/255.255.255.0"}
        assert list(device.groups[(NAME, "ipv6")]["cfg_addresses"].values()) == [
            "2001:db8:1::/ffff:ffff:ffff:ffff::"]
        assert device.sessions == 0 and device.startup is None

    def test_a_foreign_group_of_the_same_name_is_left_alone(self, monkeypatch):
        device = self._device(monkeypatch)
        device.groups[(NAME, "ipv6")] = _group(NAME, "ipv6", {"10": "2001:db8::5"})
        with pytest.raises(DeviceError) as raised:
            self.client("address_group").add_rules_bulk(["192.0.2.1"])
        assert raised.value.kind == "config" and device.writes == 0 and device.sessions == 0

    def test_ownership_survives_a_restart_that_renumbers_the_version(self, monkeypatch):
        device = self._device(monkeypatch)
        client = self.client("address_group")
        client.add_rules_bulk(["192.0.2.1"])
        device.groups[(NAME, "ipv4")]["cfg_version"] = 12
        assert client.remove_rules_bulk(["192.0.2.1"])["success"] == ["192.0.2.1"]

    def test_a_group_the_switch_cannot_program_is_not_confirmed(self, monkeypatch):
        device = self._device(monkeypatch)
        device.program_state = "rejected"
        client = self.client("address_group")
        for _ in range(2):  # the retry must not read the configured entry as applied
            with pytest.raises(DeviceError) as raised:
                client.add_rules_bulk(["192.0.2.1"])
            assert raised.value.kind == "capacity" and not raised.value.skipped
        assert client.list_entries() == set()

    def test_a_foreign_route_for_the_same_prefix_is_reported(self, monkeypatch):
        device = self._device(monkeypatch)
        device.routes["192.0.2.1/32"] = {"0": {"type": "forward", "tag": None}}
        client = self.client("null_route")
        result = client.add_rules_bulk(["192.0.2.1"])
        assert [f["ip"] for f in result["failed"]] == ["192.0.2.1"]
        assert client.remove_rules_bulk(["192.0.2.1"])["skipped"] == ["192.0.2.1"]
        assert device.writes == 0

    def test_a_route_without_a_next_hop_is_ours_only_if_named(self, monkeypatch):
        device = self._device(monkeypatch)
        client = self.client("null_route")
        result = client.add_rules_bulk(["198.18.0.0/15"])  # unnamed: not ours
        assert [f["ip"] for f in result["failed"]] == ["198.18.0.0/15"]
        assert client.remove_rules_bulk(["198.18.0.0/15"])["skipped"] == ["198.18.0.0/15"]
        assert device.writes == 0

        # Ours, left over from a run that stopped before the next hop
        device.routes["192.0.2.1/32"], device.names["192.0.2.1/32"] = {}, OWNER_NAME
        assert client.list_entries() == set()
        assert client.remove_rules_bulk(["192.0.2.1"])["success"] == ["192.0.2.1"]
        assert "192.0.2.1/32" not in device.routes

    def test_saving_is_optional_and_required_for_success_when_on(self, monkeypatch):
        for method in ("address_group", "null_route"):
            device = self._device(monkeypatch)
            client = self.client(method, save_config=True)
            client.add_rules_bulk(["192.0.2.1"])
            assert device.startup == {"192.0.2.1/32"}
            device.fail("rejected", "write")  # everything present, only the save runs
            with pytest.raises(DeviceError) as raised:
                client.add_rules_bulk(["192.0.2.1"])
            assert not raised.value.success and not raised.value.skipped

    def test_a_read_that_fails_after_login_writes_nothing(self, monkeypatch):
        for method in ("address_group", "null_route"):
            device = self._device(monkeypatch)
            device.fail("garbled", "read", after=1)
            with pytest.raises(DeviceError):
                self.client(method).add_rules_bulk(["192.0.2.1"])
            assert device.writes == 0
