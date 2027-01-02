"""SonicWall against a simulated SonicOS API.

**Validates: Requirements 1.1, 1.4**
"""

import base64
import copy

import pytest

from clients.errors import DeviceError
from clients.vendors import sonicwall
from vendor_conformance import HttpDevice, VendorConformance

USER = "api-admin"
PASSWORD = "sim-secret-value"
GROUP = "SOC_BLOCKLIST"
_OK = {"status": {"success": True, "info": [{"level": "info", "code": "E_OK",
                                             "message": "Success."}]}}


def _no(message):
    return {"status": {"success": False, "info": [{"level": "error", "message": message}]}}


class Device(HttpDevice):
    """Objects and groups; changes are staged per session until committed."""

    def __init__(self):
        objects = {f: {} for f in sonicwall.MARKERS}
        objects["ipv4"] = {
            "web1": {"name": "web1", "zone": "LAN", "host": {"ip": "192.0.2.1"}},
            # looks like ours by name only
            "IPAR_lookalike": {"name": "IPAR_lookalike", "host": {"ip": "203.0.113.7"}}}
        groups = {f: {} for f in sonicwall.MARKERS}
        groups["ipv4"]["web_servers"] = {"name": "web_servers", "address_object": {
            "ipv4": [{"name": "web1"}, {"name": "IPAR_lookalike"}]}}
        self.committed = {"address_objects": objects, "address_groups": groups}
        self.candidate = copy.deepcopy(self.committed)
        self.pending = {}  # as GET /config/pending returns it
        self.logged_in = False
        self.logins = []
        self.log = []

    def _addresses(self, config):
        found = set()
        for family, (marker, _) in sonicwall.MARKERS.items():
            name = GROUP + ("_v6" if family == "ipv6" else "")
            group = config["address_groups"][family].get(name)
            found |= {sonicwall._value(config["address_objects"][family][m])
                      for m in sonicwall._members(group, family) if m != marker}
        return found

    def managed(self):
        return self._addresses(self.committed)

    def staged(self):
        return self._addresses(self.candidate)

    def unrelated(self):
        objects = self.committed["address_objects"]
        return ({n: r for f in objects for n, r in objects[f].items()
                 if not n.startswith("IPAR_") or n == "IPAR_lookalike"},
                {n: g for groups in self.committed["address_groups"].values()
                 for n, g in groups.items() if not n.startswith(GROUP)})

    def _discard(self):
        self.candidate, self.pending = copy.deepcopy(self.committed), {}

    def is_write(self, request):
        return (request.method != "GET" and request.path not in (
            "/api/sonicos/auth", "/api/sonicos/start-management", "/api/sonicos/config-mode"))

    def is_deploy(self, request):
        return (request.method, request.path) == ("POST", "/api/sonicos/config/pending")

    def handle(self, request):
        assert request.url.startswith("https://sim.invalid:443/") and not request.query
        assert request.path.startswith("/api/sonicos/")
        parts = request.path.split("/")[3:]
        self.log.append((request.method, "/".join(parts)))
        if parts == ["auth"] and request.method == "POST":
            good = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
            if request.headers.get("Authorization") != good:
                return 401, _no("Unauthorized")
            self.logins.append(request.json)
            self._discard()
            self.logged_in = True
            return 200, _OK
        assert self.logged_in and "Authorization" not in request.headers
        if parts == ["auth"]:
            assert request.method == "DELETE"
            self._discard()
            self.logged_in = False
            return 200, _OK
        if parts in (["start-management"], ["config-mode"]):
            assert request.method == "POST"
            return 200, _OK
        if parts == ["config", "pending"]:
            if request.method == "GET":
                return 200, copy.deepcopy(self.pending)
            assert request.method == "POST"
            self.committed, self.pending = copy.deepcopy(self.candidate), {}
            return 200, _OK
        return self._config(request, *parts)

    def _config(self, request, kind, family, *rest):
        key = kind.replace("-", "_")
        table = self.candidate[key][family]
        if request.method == "GET":
            assert not rest
            return 200, {key: [{family: copy.deepcopy(r)} for r in table.values()]}
        if request.method == "DELETE":
            assert key == "address_objects" and rest[0] == "name"
            name = rest[1]
            if name not in table or any(
                    name in sonicwall._members(g, family)
                    for groups in self.candidate["address_groups"].values()
                    for g in groups.values()):
                return 400, _no("Object is in use or missing")
            self._stage(key, family, table.pop(name), "DELETE")
            return 200, _OK
        (item,) = request.json[key]
        record = item[family]
        name = record["name"]
        if request.method == "POST":
            assert not rest
            if name in table:
                return 400, _no("Already exists")
        else:
            assert request.method == "PUT" and rest == ("name", name)
            if name not in table:
                return 404, _no("Not found")
        if key == "address_objects":
            assert record["zone"] == "WAN"
            assert len({"host", "network", "range"} & set(record)) == 1
            assert family == "ipv4" or "network" not in record
        else:
            known = self.candidate["address_objects"][family]
            if any(m not in known for m in sonicwall._members(record, family)):
                return 400, _no("Unknown member")
        table[name] = record
        self._stage(key, family, record, "ADD" if request.method == "POST" else "MODIFY")
        return 200, _OK

    def _stage(self, key, family, record, action):
        self.pending.setdefault(key, []).append(
            {"pending": action, family: copy.deepcopy(record)})


class TestSonicWall(VendorConformance):
    device_type = "sonicwall"
    settings = {"username": USER}
    secrets = {"password": PASSWORD}

    def make_device(self, spec, block_method):
        return Device()

    @pytest.fixture
    def device(self, monkeypatch):
        device = Device()
        device.install(monkeypatch)
        return device

    def _client(self, **overrides):
        return self.client("address_group", **overrides)

    def test_objects_groups_and_cleanup(self, device):
        ips = ["192.0.2.20", "198.51.100.0/24", "2001:db8:1::/64"]
        client = self._client()
        client.add_rules_bulk(ips)
        objects = device.committed["address_objects"]
        assert objects["ipv4"]["IPAR_198.51.100.0_24"]["network"] == {
            "subnet": "198.51.100.0", "mask": "255.255.255.0"}
        assert objects["ipv6"]["IPAR_2001-db8-1--_64"]["range"] == {
            "begin": "2001:db8:1::", "end": "2001:db8:1:0:ffff:ffff:ffff:ffff"}
        groups = device.committed["address_groups"]
        assert sonicwall._members(groups["ipv4"][GROUP], "ipv4") == [
            "IPAR_owner", "IPAR_192.0.2.20", "IPAR_198.51.100.0_24"]
        assert device.log.count(("POST", "config/pending")) == 1
        client.remove_rules_bulk(ips)
        left = device.committed["address_objects"]
        assert set(left["ipv4"]) == {"web1", "IPAR_lookalike", "IPAR_owner"}
        assert set(left["ipv6"]) == {"IPAR_owner6"} and not device.logged_in

    @pytest.mark.parametrize("action", ["add_rules_bulk", "remove_rules_bulk"])
    def test_pending_changes_of_others_are_not_committed(self, device, monkeypatch, action):
        """**Validates: Requirements 1.5**"""
        self._client().add_rules_bulk(["192.0.2.20"])
        other = {"address_objects": [{"pending": "ADD", "ipv4": {"name": "someone_elses"}}]}
        original = device.handle

        def handle(request):
            if request.path.endswith("/auth") and request.method == "POST":
                reply = original(request)
                device.pending = copy.deepcopy(other)
                return reply
            return original(request)

        monkeypatch.setattr(device, "handle", handle)
        device.writes = 0
        with pytest.raises(DeviceError) as error:
            getattr(self._client(), action)(["192.0.2.20", "192.0.2.21"])
        assert error.value.kind == "config" and device.writes == 0
        assert not error.value.success and not error.value.skipped

    def test_a_change_made_during_the_call_stops_the_commit(self, device, monkeypatch):
        original = device.handle

        def handle(request):
            reply = original(request)
            if request.method == "POST" and "address-groups" in request.path:
                device.pending.setdefault("access_rules", []).append({"pending": "ADD"})
            return reply

        monkeypatch.setattr(device, "handle", handle)
        with pytest.raises(DeviceError) as error:
            self._client().add_rules_bulk(["192.0.2.20"])
        assert error.value.kind == "config" and not error.value.success
        assert ("POST", "config/pending") not in device.log and device.managed() == set()

    def test_configuration_mode_is_taken_only_if_allowed(self, device):
        self._client().add_rules_bulk(["192.0.2.20"])
        assert device.logins[-1] == {"override": False}
        assert ("POST", "config-mode") not in device.log
        client = self._client(take_over=True)
        client.add_rules_bulk(["192.0.2.21"])
        assert device.logins[-1] == {"override": True}
        assert ("POST", "config-mode") in device.log
        device.log.clear()
        assert client.probe().kind is None and device.logins[-1] == {"override": False}
        assert ("POST", "config-mode") not in device.log

    def test_a_group_without_the_marker_is_left_alone(self, device):
        before = device.unrelated()
        with pytest.raises(DeviceError) as error:
            self._client(group_name="web_servers").add_rules_bulk(["192.0.2.20"])
        assert error.value.kind == "config" and device.writes == 0
        assert device.unrelated() == before

    def test_an_object_holding_another_address_is_not_used(self, device):
        for config in (device.committed, device.candidate):
            config["address_objects"]["ipv4"]["IPAR_192.0.2.9"] = {
                "name": "IPAR_192.0.2.9", "host": {"ip": "192.0.2.99"}}
        result = self._client().add_rules_bulk(["192.0.2.9"])
        assert result["failed"][0]["ip"] == "192.0.2.9" and device.writes == 0

    def test_the_group_limit_is_reported(self, device, monkeypatch):
        monkeypatch.setattr(sonicwall, "MAX_MEMBERS", 3)  # the marker takes one
        result = self._client().add_rules_bulk(["192.0.2.20", "192.0.2.21", "192.0.2.22"])
        assert result["success"] == ["192.0.2.20", "192.0.2.21"]
        assert [f["ip"] for f in result["failed"]] == ["192.0.2.22"]

    def test_an_unconfirmed_reply_is_not_success(self, device, monkeypatch):
        original = device.handle
        monkeypatch.setattr(device, "handle", lambda request: (
            (200, {}) if device.is_deploy(request) else original(request)))
        with pytest.raises(DeviceError) as error:
            self._client().add_rules_bulk(["192.0.2.20"])
        assert not error.value.success and device.managed() == set()
