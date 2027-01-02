"""OPNsense against a simulated firewall API.

**Validates: Requirements 1.1, 1.4**
"""

import base64

import pytest

from clients.errors import DeviceError
from clients.vendors import opnsense
from clients.vendors._client import network
from vendor_conformance import HttpDevice, VendorConformance

KEY = "sim-api-key-value"
SECRET = "sim-secret-value"
ALIAS = "SOC_BLOCKLIST"


class Device(HttpDevice):
    """Saved aliases, and the pf tables that ``reconfigure`` loads from them."""

    def __init__(self):
        self.aliases = {"uuid-web": {
            "name": "web_servers", "type": "network", "enabled": "1",
            "description": "web", "content": ["192.0.2.1/32", "203.0.113.7"]}}
        self.tables = {"web_servers": {"192.0.2.1", "203.0.113.7"}}
        self.max_entries = 1000
        self.load = True  # False: reconfigure says ok but loads nothing
        self.log = []

    def owned(self):
        return next((a for a in self.aliases.values()
                     if a["description"] == opnsense.OWNER), None)

    def managed(self):
        alias = self.owned()
        return {network(e) for e in self.tables.get(alias["name"], ())} if alias else set()

    def staged(self):
        alias = self.owned()
        return {network(e) for e in alias["content"]} if alias else set()

    def unrelated(self):
        others = {u: dict(a) for u, a in self.aliases.items()
                  if a["description"] != opnsense.OWNER}
        return others, {a["name"]: set(self.tables.get(a["name"], ())) for a in others.values()}

    def is_write(self, request):
        return request.method == "POST" and "/alias_util/list/" not in request.path

    def is_deploy(self, request):
        return request.path == "/api/firewall/alias/reconfigure"

    def handle(self, request):
        assert request.url.startswith("https://sim.invalid:443/api/firewall/")
        good = "Basic " + base64.b64encode(f"{KEY}:{SECRET}".encode()).decode()
        if request.headers.get("Authorization") != good:
            return 401, {"status": 401, "message": "Authentication Failed"}
        controller, action, *args = request.path.split("/")[3:]
        self.log.append((request.method, action))
        if controller == "alias_util":
            assert (request.method, action) == ("POST", "list")
            assert request.json == {"current": 1, "rowCount": -1}
            rows = [{"ip": e} for e in sorted(self.tables.get(args[0], ()))]
            return 200, {"total": len(rows), "rowCount": len(rows), "current": 1, "rows": rows}
        assert controller == "alias"
        if action == "get_alias_u_u_i_d":
            assert request.method == "GET"
            return 200, next(({"uuid": u} for u, a in self.aliases.items()
                              if a["name"] == args[0]), [])
        if action == "get_item":
            assert request.method == "GET"
            return 200, {"alias": self._item(self.aliases[args[0]])}
        if action == "get_table_size":
            details = {n: {"count": len(t)} for n, t in self.tables.items()}
            return 200, {"status": "ok", "size": self.max_entries, "details": details,
                         "used": sum(len(t) for t in self.tables.values())}
        assert request.method == "POST"
        if action == "reconfigure":
            if self.load:
                self.tables = {
                    a["name"]: {opnsense._canonical(network(e)) for e in a["content"]}
                    for a in self.aliases.values()}
            return 200, {"status": "ok"}
        data = dict(request.json["alias"])
        data["content"] = [e for e in data["content"].split("\n") if e]
        if action == "add_item":
            assert set(data) == {"enabled", "name", "type", "content", "description"}
            if any(a["name"] == data["name"] for a in self.aliases.values()):
                return 200, {"result": "failed", "validations": {"alias.name": "exists"}}
            self.aliases["uuid-new"] = data
            return 200, {"result": "saved", "uuid": "uuid-new"}
        assert action == "set_item" and set(data) == {"content"}
        self.aliases[args[0]].update(data)
        return 200, {"result": "saved"}

    def _item(self, alias):
        """As ``getItemAction``: options with a selected flag, other aliases included."""
        content = {e: {"value": e, "selected": 1} for e in alias["content"] or [""]}
        for other in self.aliases.values():
            content.setdefault(other["name"], {"value": other["name"], "selected": 0})
        kinds = {k: {"value": k, "selected": int(k == alias["type"])}
                 for k in ("host", "network", "external")}
        return {**alias, "type": kinds, "content": content}


class TestOPNsense(VendorConformance):
    device_type = "opnsense"
    secrets = {"api_key": KEY, "api_secret": SECRET}

    def make_device(self, spec, block_method):
        return Device()

    @pytest.fixture
    def device(self, monkeypatch):
        device = Device()
        device.install(monkeypatch)
        return device

    def _client(self, **overrides):
        return self.client("address_group", **overrides)

    def test_the_alias_is_created_and_emptied(self, device):
        ips = ["192.0.2.20", "198.51.100.0/24", "2001:db8:1::/64"]
        client = self._client()
        client.add_rules_bulk(ips)
        alias = device.owned()
        assert (alias["name"], alias["type"], alias["enabled"]) == (ALIAS, "network", "1")
        assert alias["content"] == ips
        client.remove_rules_bulk(ips)
        assert device.owned()["content"] == [] and device.managed() == set()

    def test_nothing_is_applied_unless_deployment_is_on(self, device):
        """**Validates: Requirements 1.5**"""
        client = self._client(auto_deploy=False)
        client.add_rules_bulk(["192.0.2.20"])
        client.remove_rules_bulk(["192.0.2.20"])
        assert ("POST", "reconfigure") not in device.log

    def test_entries_added_by_hand_are_kept(self, device):
        self._client().add_rules_bulk(["192.0.2.20"])
        device.owned()["content"] += ["host.example.com", "!192.0.2.99"]
        device.load = False  # only the saved content matters here
        self._client(auto_deploy=False).remove_rules_bulk(["192.0.2.20"])
        assert device.owned()["content"] == ["host.example.com", "!192.0.2.99"]

    @pytest.mark.parametrize("change", [{"description": "mine"}, {"enabled": "0"},
                                        {"type": "external"}])
    def test_an_alias_that_is_not_usable_is_left_alone(self, device, change):
        self._client().add_rules_bulk(["192.0.2.20"])
        device.aliases["uuid-new"].update(change)
        device.writes = 0
        with pytest.raises(DeviceError) as error:
            self._client().add_rules_bulk(["192.0.2.21"])
        assert error.value.kind == "config" and device.writes == 0

    def test_the_table_limit_is_reported(self, device):
        device.max_entries = 4  # two are already used by web_servers
        ips = ["192.0.2.20", "192.0.2.21", "192.0.2.22"]
        result = self._client().add_rules_bulk(ips)
        assert result["success"] == ips[:2]
        assert [f["ip"] for f in result["failed"]] == ips[2:]
        # Saved entries that are not loaded yet count too
        device.max_entries, device.load = 6, False
        self._client(auto_deploy=False).add_rules_bulk(["192.0.2.23", "192.0.2.24"])
        result = self._client(auto_deploy=False).add_rules_bulk(["192.0.2.25"])
        assert [f["ip"] for f in result["failed"]] == ["192.0.2.25"]

    def test_a_table_that_was_not_loaded_is_not_success(self, device):
        device.load = False
        result = self._client().add_rules_bulk(["192.0.2.20"])
        assert not result["success"] and result["failed"][0]["ip"] == "192.0.2.20"

    @pytest.mark.parametrize("kept", [[], ["192.0.2.21"]])
    def test_an_unreadable_table_does_not_confirm_a_removal(self, device, monkeypatch, kept):
        self._client().add_rules_bulk(["192.0.2.20", *kept])
        device.load = False
        original = device.handle

        def handle(request):
            if "/alias_util/list/" in request.path:  # what a failed backend looks like
                return 200, {"total": 0, "rowCount": 0, "current": 1, "rows": []}
            return original(request)

        monkeypatch.setattr(device, "handle", handle)
        with pytest.raises(DeviceError) as error:
            self._client().remove_rules_bulk(["192.0.2.20"])
        assert not error.value.success and not error.value.skipped

    def test_a_truncated_table_is_refused(self, device, monkeypatch):
        self._client().add_rules_bulk(["192.0.2.20"])
        original = device.handle

        def handle(request):
            status, body = original(request)
            if "/alias_util/list/" in request.path:
                body["total"] += 1
            return status, body

        monkeypatch.setattr(device, "handle", handle)
        with pytest.raises(DeviceError):
            self._client().list_entries()
