"""Juniper SSR managed by Mist, against a simulated Mist API.

**Validates: Requirements 1.1, 2.3**
"""

from urllib.parse import urlsplit

import pytest

from clients.errors import DeviceError
from clients.vendors import juniper_ssr
from vendor_conformance import HttpDevice, VendorConformance

TOKEN = "sim-secret-value"
ORG = "a40f5d1f-d889-42e9-94ea-b9b33585fc6b"
BASE = f"/api/v1/orgs/{ORG}/services"


class Device(HttpDevice):
    """The applications (services) of one organisation; a PUT replaces the record."""

    def __init__(self):
        self.services, self.next_id, self.page = {}, 0, None
        self._store({"name": "servers", "type": "custom", "addresses": ["192.0.2.1/32"]})

    def _store(self, body, key=None):
        if key is None:
            self.next_id += 1
            key = str(self.next_id)
        self.services[key] = {**body, "id": key, "org_id": ORG}
        return self.services[key]

    def _ours(self):
        return [s for s in self.services.values() if s.get("description") == juniper_ssr.MARK]

    def managed(self):
        return {juniper_ssr.network(a) for s in self._ours() for a in s["addresses"]
                } - {juniper_ssr.PLACEHOLDER}

    def unrelated(self):
        return {k: s for k, s in self.services.items() if s not in self._ours()}

    def _respond(self, prepared):
        assert prepared.headers["Authorization"] == f"Token {TOKEN}"
        assert urlsplit(prepared.url).netloc in juniper_ssr.HOSTS
        response = super()._respond(prepared)
        headers, self.page = self.page, None
        response.headers.update(headers or {})
        return response

    def handle(self, request):
        assert request.path.startswith(BASE)
        key = request.path[len(BASE):].strip("/")
        if request.method == "GET":
            limit, page = int(request.query["limit"][0]), int(request.query["page"][0])
            size = min(limit, getattr(self, "cap", limit))
            records = list(self.services.values())
            self.page = {"X-Page-Total": str(len(records)), "X-Page-Limit": str(size)}
            return 200, records[(page - 1) * size:page * size]
        body = request.json
        assert body["addresses"], "a list is never left empty"
        if request.method == "POST":
            assert not key
            return 200, self._store(body)
        assert request.method == "PUT" and "id" not in body
        return 200, self._store(body, key)


class TestJuniperSsr(VendorConformance):
    device_type = "juniper_ssr"
    settings = {"organization_id": ORG}
    secrets = {"api_token": TOKEN}

    def make_device(self, spec, block_method):
        return Device()

    @pytest.fixture
    def device(self, monkeypatch):
        device = Device()
        device.install(monkeypatch)
        return device

    def _client(self, **overrides):
        return self.client("address_group", **overrides)

    def test_changes_are_staged_and_other_values_are_kept(self, device):
        result = self._client().add_rules_bulk(["192.0.2.20"])
        assert result["notes"]["192.0.2.20"].startswith("staged: ")
        record = device._ours()[0]
        record["addresses"].append("{{ dc_subnet }}")  # added by an administrator
        record["traffic_type"] = "voip_audio"
        self._client().add_rules_bulk(["192.0.2.21"])
        result = self._client().remove_rules_bulk(["192.0.2.20", "192.0.2.21"])
        assert result["notes"]["192.0.2.21"].startswith("staged: ")
        record = device._ours()[0]
        assert record["addresses"] == ["{{ dc_subnet }}"]
        assert record["traffic_type"] == "voip_audio"

    def test_the_list_is_never_left_empty(self, device):
        client = self._client()
        client.add_rules_bulk(["192.0.2.20"])
        client.remove_rules_bulk(["192.0.2.20"])
        assert device._ours()[0]["addresses"] == [juniper_ssr.PLACEHOLDER]
        assert client.add_rules_bulk([juniper_ssr.PLACEHOLDER])["failed"]
        client.add_rules_bulk(["192.0.2.21"])
        assert device._ours()[0]["addresses"] == ["192.0.2.21/32"]

    def test_a_failed_write_reports_nothing_as_in_force(self, device):
        self._client().add_rules_bulk(["192.0.2.20"])
        device.fail("dropped", "write")
        with pytest.raises(DeviceError) as error:
            self._client().add_rules_bulk(["192.0.2.20", "192.0.2.21"])
        assert not error.value.success and not error.value.skipped

    def test_a_record_without_an_address_list_is_not_written(self, device):
        self._client().add_rules_bulk(["192.0.2.20"])
        del device._ours()[0]["addresses"]
        device.writes = 0
        with pytest.raises(DeviceError):
            self._client().add_rules_bulk(["192.0.2.21"])
        assert device.writes == 0

    def test_all_pages_are_read(self, device):
        device.cap = 1
        client = self._client()
        client.add_rules_bulk(["192.0.2.20"])
        assert client.add_rules_bulk(["192.0.2.20"])["skipped"] == ["192.0.2.20"]
        assert len(device._ours()) == 1

    def test_an_application_of_someone_else_is_left_alone(self, device):
        device._store({"name": "SOC_BLOCKLIST", "type": "custom", "addresses": []})
        with pytest.raises(DeviceError) as error:
            self._client().add_rules_bulk(["192.0.2.20"])
        assert error.value.kind == "config" and device.writes == 0
