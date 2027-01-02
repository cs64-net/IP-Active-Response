"""Cisco Meraki MX against a simulated Dashboard API.

**Validates: Requirements 1.1, 2.5**
"""

from urllib.parse import urlsplit

import pytest
import requests

from clients.errors import DeviceError
from clients.vendors import meraki
from vendor_conformance import HttpDevice, VendorConformance

KEY = "sim-secret-value"
ORG = "549236"
BASE = f"/api/v1/organizations/{ORG}/policyObjects"
SHARD = "n123.meraki.com"


class Device(HttpDevice):
    """Policy objects and groups of one organisation; a group PUT replaces its members."""

    def __init__(self):
        self.objects, self.groups = {}, {}  # id -> record
        self.page = None  # forces smaller pages than perPage asks for
        self.shard = False  # redirect api.meraki.com to the shard host
        self.seen = []  # (host, method, path)
        self.next_id = 100
        web = self._object("web server", "192.0.2.1/32")
        lan = self._object("lan", "198.51.100.0/24")
        self._group("web_servers", [web, lan])

    def _new_id(self):
        self.next_id += 1
        return str(self.next_id)

    def _object(self, name, cidr):
        key = self._new_id()
        self.objects[key] = {"id": key, "name": name, "category": "network",
                             "type": "cidr", "cidr": cidr}
        return key

    def _group(self, name, members):
        key = self._new_id()
        self.groups[key] = {"id": key, "name": name, "category": "NetworkObjectGroup",
                            "objectIds": [int(m) for m in members]}
        return key

    def _listed(self, record):
        return {**record, "groupIds": [g["id"] for g in self.groups.values()
                                       if int(record["id"]) in g["objectIds"]]}

    def _ours(self):
        return [g for g in self.groups.values() if meraki.GROUP_MARK in g["name"]]

    def managed(self):
        return {self.objects[str(m)]["cidr"] for g in self._ours() for m in g["objectIds"]}

    def unrelated(self):
        ours = {g["id"] for g in self._ours()}
        return ({k: o for k, o in self.objects.items()
                 if not o["name"].startswith(meraki.OBJECT_PREFIX)},
                {k: g for k, g in self.groups.items() if k not in ours})

    def _respond(self, prepared):
        parts = urlsplit(prepared.url)
        assert prepared.headers["Authorization"] == f"Bearer {KEY}" or self._fault
        assert parts.scheme == "https" and parts.hostname.endswith(".meraki.com")
        self.seen.append((parts.hostname, prepared.method, parts.path))
        if self.shard and parts.hostname != SHARD:
            response = requests.Response()
            response.status_code = 308
            response.headers["Location"] = prepared.url.replace(parts.hostname, SHARD)
            response.url, response.request = prepared.url, prepared
            return response
        response = super()._respond(prepared)
        link = getattr(self, "link", None)
        if link:
            response.headers["Link"], self.link = link, None
        return response

    def handle(self, request):
        assert request.path.startswith(BASE)
        tail = request.path[len(BASE):].strip("/").split("/")
        grouped = tail[0] == "groups"
        table = self.groups if grouped else self.objects
        key = tail[-1] if tail[-1] not in ("", "groups") else None
        if request.method == "GET":
            assert key is None
            records = list(table.values()) if grouped else [
                self._listed(o) for o in table.values()]
            asked = int(request.query["perPage"][0])
            assert 10 <= asked <= (1000 if grouped else 5000)
            size = self.page or asked
            start = int(request.query.get("startingAfter", ["0"])[0])
            if start + size < len(records):
                base = request.url.split("?")[0]
                self.link = (f"<{base}?perPage={asked}&startingAfter={start + size}>; "
                             "rel=next")
            return 200, records[start:start + size]
        if request.method == "DELETE":
            assert not grouped
            if self._listed(table[key])["groupIds"]:
                return 400, {"errors": ["in use"]}
            del table[key]
            return 204, ""
        body = request.json
        if request.method == "PUT":
            assert grouped and key in table
        elif any(r["name"] == body["name"] for r in table.values()):
            return 400, {"errors": ["Name has already been taken"]}
        if grouped:
            members = [str(m) for m in body["objectIds"]]
            if len(members) > meraki.GROUP_SIZE or any(m not in self.objects for m in members):
                return 400, {"errors": ["bad objectIds"]}
            if request.method == "PUT":
                table[key]["objectIds"] = [int(m) for m in members]
                return 200, table[key]
            assert body["category"] == "NetworkObjectGroup"
            return 201, table[self._group(body["name"], members)]
        assert (body["category"], body["type"]) == ("network", "cidr")
        assert all(c.isalnum() or c in " -_" for c in body["name"])
        return 201, self._listed(table[self._object(body["name"], body["cidr"])])


class TestMeraki(VendorConformance):
    device_type = "meraki"
    settings = {"organization_id": ORG}
    secrets = {"api_key": KEY}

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
        client = self._client()
        client.add_rules_bulk(["192.0.2.1", "203.0.113.0/24"])
        assert [g["name"] for g in device._ours()] == ["SOC_BLOCKLIST_ipar_1"]
        assert {"ipar_192-0-2-1_32", "ipar_203-0-113-0_24"} <= {
            o["name"] for o in device.objects.values()}
        client.remove_rules_bulk(["192.0.2.1", "203.0.113.0/24"])
        assert len(device.objects) == 2 and device._ours()[0]["objectIds"] == []

    def test_group_size_and_group_count(self, device, monkeypatch):
        monkeypatch.setattr(meraki, "GROUP_SIZE", 2)
        ips = [f"192.0.2.{n}" for n in range(20, 25)]
        result = self._client(groups=2).add_rules_bulk(ips)
        assert result["success"] == ips[:4]
        assert [f["ip"] for f in result["failed"]] == ips[4:]
        assert [len(g["objectIds"]) for g in device._ours()] == [2, 2]
        # Fewer groups configured later: entries in the others are still removed
        assert self._client(groups=1).remove_rules_bulk(ips[:4])["success"] == ips[:4]
        assert device.managed() == set()

    def test_pages_are_followed_and_a_shard_redirect_keeps_the_method(self, device):
        device.page, device.shard = 1, True
        client = self._client()
        client.add_rules_bulk(["192.0.2.20", "192.0.2.21"])
        assert client.list_entries() == {"192.0.2.20/32", "192.0.2.21/32"}
        assert client.add_rules_bulk(["192.0.2.21"])["skipped"] == ["192.0.2.21"]
        assert (SHARD, "PUT") in {(h, m) for h, m, _ in device.seen}

    @pytest.mark.parametrize("target", [
        "https://evil.example/api", "http://n1.meraki.com/api",
        "https://meraki.com.evil.example/api", "https://evilmeraki.com/api",
        "https://n1.meraki.com@evil.example/api", "https://evil.example\\@n1.meraki.com/api",
        "https://n1.meraki.com:8443/api", "https://n1.meraki.cn/api",
    ])
    @pytest.mark.parametrize("how", ["redirect", "next_page"])
    def test_the_key_is_not_sent_elsewhere(self, monkeypatch, target, how):
        sent = []

        def send(adapter, prepared, **kwargs):
            sent.append(urlsplit(prepared.url).hostname)
            response = requests.Response()
            response.url, response._content = prepared.url, b"[]"
            response.request = prepared
            if how == "redirect":
                response.status_code = 302
                response.headers["Location"] = target
            else:
                response.status_code = 200
                response.headers["Link"] = f"<{target}>; rel=next"
            return response

        monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
        with pytest.raises(DeviceError):
            self._client().add_rules_bulk(["192.0.2.20"])
        assert sent == ["api.meraki.com"]

    def test_names_that_are_not_ours_are_left_alone(self, device):
        device._object("ipar_192-0-2-9_32", "192.0.2.99/32")  # changed by someone
        before = dict(device.objects)
        result = self._client().add_rules_bulk(["192.0.2.9", "2001:db8::1"])
        assert [f["ip"] for f in result["failed"]] == ["192.0.2.9", "2001:db8::1"]
        assert device.objects == before
        device._group("SOC_BLOCKLIST_ipar_1", [])
        next(g for g in device._ours())["category"] = "GeoLocationGroup"
        with pytest.raises(DeviceError) as error:
            self._client().add_rules_bulk(["192.0.2.20"])
        assert error.value.kind == "config" and device.writes == 0

    def test_rate_limits_are_retried(self, device, monkeypatch):
        waits, handle = [], device.handle
        monkeypatch.setattr("time.sleep", waits.append)
        replies = iter([(429, {"errors": ["API rate limit exceeded"]})])
        monkeypatch.setattr(device, "handle",
                            lambda request: next(replies, None) or handle(request))
        assert self._client().probe().kind is None and waits
