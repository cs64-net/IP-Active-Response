"""Cisco FMC module against a simulated management center.

**Validates: Requirements 1.4, 1.5**
"""

import base64
import copy
import json

import pytest

from clients.errors import DeviceError
from clients.vendors import cisco_fmc
from vendor_conformance import HttpDevice, VendorConformance

PASSWORD = "sim-secret-value"
TOKEN = "sim-access-token"
TOKEN_PATH = "/api/fmc_platform/v1/auth/generatetoken"
BASE = "/api/fmc_config/v1/domain/uuid-global"
NAME = "SOC_BLOCKLIST"


def _group(name, description, *values):
    return {"name": name, "description": description, "type": "NetworkGroup",
            "literals": [{"type": "Host", "value": v} for v in values]}


class Device(HttpDevice):
    """One domain with a foreign group, and one firewall behind the FMC."""

    def __init__(self):
        self.page_size = 1000
        self.candidate = {"g1": {"id": "g1", **_group("web_servers", "someone else",
                                                      "192.0.2.1", "203.0.113.7")}}
        self.running = copy.deepcopy(self.candidate)
        self.overrides = []
        self.version = 1
        self.task_status = "Deployed"
        self.deployments = []

    # ── The harness's view ──

    @staticmethod
    def _ours(config):
        found = set()
        for group in config.values():
            if group["description"] == cisco_fmc.OWNER:
                values = {cisco_fmc.network(x["value"]) for x in group["literals"]}
                if values != {cisco_fmc.PLACEHOLDER} or group.get("objects"):
                    found |= values
        return found

    def managed(self):
        return self._ours(self.running)

    def staged(self):
        return self._ours(self.candidate)

    def unrelated(self):
        return [json.dumps({k: g for k, g in config.items()
                            if g["description"] != cisco_fmc.OWNER}, sort_keys=True)
                for config in (self.running, self.candidate)]

    # ── The API ──

    def is_write(self, request):
        return request.path != TOKEN_PATH and request.method != "GET"

    def is_deploy(self, request):
        return request.path.endswith("/deploymentrequests")

    def _respond(self, prepared):
        response = super()._respond(prepared)
        if prepared.url.endswith(TOKEN_PATH) and response.status_code == 204:
            response.headers.update({
                "X-auth-access-token": TOKEN, "DOMAIN_UUID": "uuid-global",
                "DOMAINS": json.dumps([{"name": "Global", "uuid": "uuid-global"},
                                       {"name": "Global/Lab", "uuid": "uuid-lab"}])})
        return response

    def _page(self, request, items):
        offset = int(request.query["offset"][0])
        limit = min(int(request.query["limit"][0]), self.page_size)
        page = items[offset:offset + limit]
        reply = {"paging": {"offset": offset, "limit": limit, "count": len(items)}}
        return 200, {**reply, "items": page} if page else reply

    def handle(self, request):
        if request.path == TOKEN_PATH:
            expected = "Basic " + base64.b64encode(f"api:{PASSWORD}".encode()).decode()
            ok = request.headers.get("Authorization") == expected
            return (204, "") if ok else (401, {"error": "bad login"})
        if request.headers.get("X-auth-access-token") != TOKEN:
            return 401, {"error": "bad token"}
        assert request.path.startswith(BASE), request.path
        path, method, data = request.path[len(BASE):], request.method, request.json
        groups = self.candidate
        if path == "/object/networkgroups" and method == "GET":
            return self._page(request, [
                {"id": g["id"], "name": g["name"], "type": g["type"]} for g in groups.values()])
        if path == "/object/networkgroups" and method == "POST":
            return self._save(f"g{len(groups) + 1}", data, 201)
        if path.endswith("/overrides"):
            return self._page(request, self.overrides)
        if path.startswith("/object/networkgroups/"):
            group_id = path.rsplit("/", 1)[1]
            if method == "GET":
                return 200, copy.deepcopy(groups[group_id])
            assert data["id"] == group_id
            return self._save(group_id, data, 200)
        if path == "/deployment/deployabledevices":
            pending = [] if self.candidate == self.running else [
                {"device": {"id": "ftd-1"}, "version": str(self.version), "isDeploying": False}]
            return self._page(request, pending)
        if path == "/deployment/deploymentrequests":
            assert (data["type"], data["version"], data["deviceList"]) == (
                "DeploymentRequest", str(self.version), ["ftd-1"])
            assert data["forceDeploy"] is False and data["ignoreWarning"] is False
            self.deployments.append(data)
            if self.task_status == "Deployed":
                self.running = copy.deepcopy(self.candidate)
            return 202, {"metadata": {"task": {"id": "task-1"}}}
        assert path == "/job/taskstatuses/task-1"
        return 200, {"status": self.task_status, "message": "Deployment status"}

    def _save(self, group_id, data, status):
        if not (data["literals"] or data.get("objects")):
            return 422, {"error": "at least one object or literal"}
        if len(data["literals"]) > 1000:
            return 422, {"error": "supports upto 1000 literals only"}
        for literal in data["literals"]:
            assert literal["type"] == ("Network" if "/" in literal["value"] else "Host")
        self.candidate[group_id] = {**data, "id": group_id}
        self.version += 1
        return status, copy.deepcopy(self.candidate[group_id])


class TestCiscoFmc(VendorConformance):
    device_type = "cisco_fmc"
    settings = {"username": "api"}
    secrets = {"password": PASSWORD}

    def make_device(self, spec, block_method):
        return Device()


@pytest.fixture
def sim(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    device = Device()
    device.install(monkeypatch)
    return device


def _client(**settings):
    from clients.vendors._client import Connection
    return cisco_fmc.CiscoFmcClient(Connection(
        "fmc.invalid", 443, NAME, "address_group",
        {"username": "api", "auto_deploy": False, **settings}, {"password": PASSWORD}))


def _ours(device, *values, **extra):
    device.candidate["g2"] = {"id": "g2", **_group(NAME, cisco_fmc.OWNER, *values), **extra}


def _full(count):
    return [f"10.0.{i // 256}.{i % 256}" for i in range(count)]


def test_the_group_limit_is_reported_per_address(sim):
    _ours(sim, *_full(998))
    ips = [f"198.51.100.{i}" for i in range(5)]
    result = _client().add_rules_bulk(ips)
    assert result["success"] == ips[:2]
    assert [f["ip"] for f in result["failed"]] == ips[2:]
    assert len(sim.candidate["g2"]["literals"]) == 1000


def test_every_page_of_groups_is_read(sim):
    sim.page_size = 1
    _ours(sim, "192.0.2.5")
    assert _client().add_rules_bulk(["192.0.2.5"])["skipped"] == ["192.0.2.5"]
    assert sim.writes == 0


def test_members_and_the_placeholder(sim):
    member = {"id": "o1", "name": "branch", "type": "Network"}
    _ours(sim, "192.0.2.5", objects=[member])
    _client().remove_rules_bulk(["192.0.2.5"])
    assert sim.candidate["g2"]["literals"] == []  # the member keeps the group valid
    assert sim.candidate["g2"]["objects"] == [member]

    del sim.candidate["g2"]["objects"]
    sim.candidate["g2"]["literals"] = [{"type": "Host", "value": "192.0.2.5"}]
    _client().remove_rules_bulk(["192.0.2.5"])
    assert sim.candidate["g2"]["literals"] == [{"type": "Host", "value": "192.0.2.255"}]
    assert _client().list_entries() == set()


@pytest.mark.parametrize("setup", [
    lambda d: d.candidate.__setitem__("g2", {"id": "g2", **_group(NAME, "mine", "192.0.2.9")}),
    lambda d: (_ours(d, "192.0.2.9", overridable=True), d.overrides.append({"id": "g2"})),
], ids=["foreign group", "overrides"])
def test_a_group_that_cannot_be_changed_safely_is_left_alone(sim, setup):
    setup(sim)
    with pytest.raises(DeviceError) as caught:
        _client().add_rules_bulk(["203.0.113.9"])
    assert caught.value.kind == "config" and sim.writes == 0


def test_the_domain_is_chosen_by_name(sim):
    client = _client(domain="Global/Lab")
    client._login()
    assert client._domain.endswith("/uuid-lab")
    with pytest.raises(DeviceError) as caught:
        _client(domain="Global/Missing").check()
    assert caught.value.kind == "config"


def test_staged_changes_never_deploy(sim):
    _client().add_rules_bulk(["203.0.113.9"])
    assert not sim.deployments and sim.managed() == set()


@pytest.mark.parametrize("status, kind", [("Failed", "rejected"), ("Deploying", "timeout")])
def test_a_deployment_that_does_not_succeed_confirms_nothing(sim, status, kind):
    sim.task_status = status
    with pytest.raises(DeviceError) as caught:
        _client(auto_deploy=True).add_rules_bulk(["203.0.113.9"])
    assert caught.value.kind == kind and not caught.value.success + caught.value.skipped


def test_a_change_no_device_would_receive_is_not_confirmed(sim, monkeypatch):
    monkeypatch.setattr(cisco_fmc.CiscoFmcClient, "_pending", lambda self: [])
    with pytest.raises(DeviceError) as caught:
        _client(auto_deploy=True).add_rules_bulk(["203.0.113.9"])
    assert caught.value.kind == "config" and not caught.value.success
