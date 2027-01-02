"""Netskope against a simulated REST API v2 destination profile service.

**Validates: Requirements 1.4, 1.5, 2.5**
"""

import copy

import pytest

from clients.errors import DeviceError
from clients.vendors import netskope
from vendor_conformance import HttpDevice, VendorConformance

TOKEN = "sim-secret-value"
BASE = "/api/v2/profiles/destinations"
NAME = "SOC_BLOCKLIST"


class Device(HttpDevice):
    """Destination profiles, each with its working and its applied values."""

    def __init__(self):
        self.profiles = {}  # id -> record; "applied" is the list in force
        self.page = None  # forces smaller pages than limit asks for
        # Somebody else's profile, with a change of its own that is still pending
        other = self.add("web proxy exceptions", "", ["192.0.2.1", "*.example.com"])
        other["values"] = other["values"] + ["198.51.100.9"]
        other["status"] = "pending-update"

    def add(self, name, description, values, kind="insensitive"):
        key = f"00000000-0000-0000-0000-{len(self.profiles):012d}"
        self.profiles[key] = {
            "id": key, "name": name, "description": description, "type": kind,
            "values": list(values), "applied": list(values), "status": "applied"}
        return self.profiles[key]

    def ours(self):
        return next((p for p in self.profiles.values()
                     if p["description"] == netskope.OWNER), None)

    def managed(self):
        return netskope._entries(self.ours()["applied"]) if self.ours() else set()

    def staged(self):
        return netskope._entries(self.ours()["values"]) if self.ours() else set()

    def unrelated(self):
        return copy.deepcopy({k: p for k, p in self.profiles.items()
                              if p["description"] != netskope.OWNER})

    def is_deploy(self, request):
        return request.path == f"{BASE}/deploy"

    @staticmethod
    def view(profile):
        shown = {k: v for k, v in profile.items() if k != "applied"}
        shown["values_count"] = sum(not v.startswith("#") for v in profile["values"])
        return shown

    def handle(self, request):
        assert request.headers["Netskope-Api-Token"] == TOKEN
        assert request.url.startswith("https://sim.goskope.com/")
        assert request.path.startswith(BASE)
        tail = request.path[len(BASE):].strip("/")
        if request.method == "GET" and not tail:
            limit, offset = (int(request.query[k][0]) for k in ("limit", "offset"))
            assert 1 <= limit <= 100
            records = list(self.profiles.values())
            page = records[offset:offset + (self.page or limit)]
            return 200, {"total_count": len(records),
                         "elements": [{"id": p["id"], "name": p["name"]} for p in page]}
        if request.method == "GET":
            return 200, self.view(self.profiles[tail])
        if tail == "deploy":
            assert request.method == "POST" and list(request.json["ids"])
            for key in request.json["ids"]:
                profile = self.profiles[key]
                assert profile["status"] != "applied", "nothing to apply"
                profile["applied"], profile["status"] = list(profile["values"]), "applied"
            return 200, {"applied": request.json["ids"]}
        assert request.query["interactive"] == ["true"], "would apply at once"
        body = request.json
        assert body["type"] in ("insensitive", "sensitive")
        assert all(netskope._entry(v) or v in ("*.example.com",) or v.startswith("#")
                   for v in body["values"]), body["values"]
        if request.method == "POST":
            assert not tail
            if any(p["name"] == body["name"] for p in self.profiles.values()):
                return 409, {"message": "name taken"}
            profile = self.add(body["name"], body["description"], body["values"], body["type"])
            profile["applied"], profile["status"] = [], "pending-create"
            return 201, self.view(profile)
        assert request.method == "PATCH"
        profile = self.profiles[tail]
        profile["values"] = list(body["values"])
        if profile["status"] == "applied":
            profile["status"] = "pending-update"
        return 200, self.view(profile)


class TestNetskope(VendorConformance):
    device_type = "netskope"
    secrets = {"token": TOKEN}
    extra = {"hostname": "sim.goskope.com"}

    def make_device(self, spec, block_method):
        return Device()

    @pytest.fixture
    def device(self, monkeypatch):
        device = Device()
        device.install(monkeypatch)
        return device

    def _client(self, **overrides):
        return self.client("address_group", **overrides)

    def test_lines_pagination_and_other_lines_in_the_profile(self, device):
        device.add(NAME, netskope.OWNER, ["# note", "*.example.com", "CIDR:192.0.2.20/32"])
        device.page = 1
        client = self._client()
        result = client.add_rules_bulk(["192.0.2.20", "192.0.2.21", "203.0.113.0/24"])
        assert result["skipped"] == ["192.0.2.20"]
        assert device.ours()["values"][3:] == ["192.0.2.21", "CIDR:203.0.113.0/24"]
        client.remove_rules_bulk(["192.0.2.20", "192.0.2.21", "203.0.113.0/24"])
        assert device.ours()["values"] == ["# note", "*.example.com"]

    def test_pending_changes_wait_for_the_admin(self, device):
        result = self._client(auto_deploy=False).add_rules_bulk(["192.0.2.20"])
        assert result["notes"]["192.0.2.20"].startswith("staged: ")
        assert device.ours()["status"] == "pending-create" and device.managed() == set()
        # Once turned on, a run with nothing to change applies what was left
        assert self._client().add_rules_bulk(["192.0.2.20"])["skipped"] == ["192.0.2.20"]
        assert device.managed() == {"192.0.2.20/32"}

    @pytest.mark.parametrize("limit", ["MAX_VALUES", "MAX_BYTES"])
    def test_profile_limits(self, device, monkeypatch, limit):
        monkeypatch.setattr(netskope, limit, 2 if limit == "MAX_VALUES" else 24)
        ips = [f"192.0.2.{n}" for n in range(20, 23)]
        result = self._client().add_rules_bulk(ips)
        assert result["success"] == ips[:2]
        assert [f["ip"] for f in result["failed"]] == ips[2:]

    @pytest.mark.parametrize("change", [
        {"description": "mine"}, {"type": "regex"}, {"status": "pending-delete"},
        {"values": None}, {"values": []},
    ])
    def test_an_unusable_or_truncated_profile_is_not_written(self, device, monkeypatch, change):
        device.add(NAME, netskope.OWNER, ["192.0.2.30"])
        view = device.view
        monkeypatch.setattr(device, "view", lambda p: {**view(p), **change})
        with pytest.raises(DeviceError):
            self._client().add_rules_bulk(["192.0.2.20"])
        assert device.writes == 0

    @pytest.mark.parametrize("host", [
        "evil.example", "goskope.com", "evilgoskope.com", "t.goskope.com.evil.example",
        "t.goskope.com@evil.example", "evil.example/t.goskope.com", "192.0.2.1",
        "evil.example?.goskope.com", "evil.example#.goskope.com",
    ])
    def test_the_token_goes_only_to_a_netskope_tenant(self, device, host):
        client = self._client()
        client.connection.hostname = host
        with pytest.raises(DeviceError) as error:
            client.add_rules_bulk(["192.0.2.20"])
        assert error.value.kind == "config" and device.verified == []

    def test_rate_limits_are_retried(self, device, monkeypatch):
        waits, handle = [], device.handle
        monkeypatch.setattr("time.sleep", waits.append)
        replies = iter([(429, {"message": "Too Many Requests"})])
        monkeypatch.setattr(device, "handle",
                            lambda request: next(replies, None) or handle(request))
        assert self._client().probe().kind is None and waits
