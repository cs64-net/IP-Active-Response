"""OCI NSG client: adds are refused (E-26), remove and cleanup keep working."""
from types import SimpleNamespace

import pytest

import oci_stub  # noqa: F401  (must come before the client import)
import oci

from clients.errors import DeviceError
from clients.oci_nsg_client import OciNsgClient

IPS = ["192.0.2.1/32", "192.0.2.2/32"]


def rule(ip, rule_id, description="SOC IP Blocker - block"):
    return SimpleNamespace(id=rule_id, description=description, direction="INGRESS",
                           source=ip, source_type="CIDR_BLOCK")


def service_error(status):
    return oci.exceptions.ServiceError(status, "Code", {}, "why")


class FakeVirtualNetwork:
    def __init__(self):
        self.rules = [rule(IPS[0], "r1"), rule(IPS[1], "r2"),
                      rule("203.0.113.0/24", "manual", "allow admins")]
        self.calls = []
        self.errors = {}  # method name -> exception

    def _call(self, name):
        self.calls.append(name)
        if name in self.errors:
            raise self.errors[name]

    def get_network_security_group(self, nsg_ocid):
        self._call("get")
        return SimpleNamespace(data=object())

    def list_network_security_group_security_rules(self, nsg_ocid):
        self._call("list")
        return SimpleNamespace(data=list(self.rules))

    def add_network_security_group_security_rules(self, nsg_ocid, details):
        self._call("add")

    def remove_network_security_group_security_rules(self, nsg_ocid, details):
        self._call("remove")
        self.rules = [r for r in self.rules if r.id not in details.security_rule_ids]


@pytest.fixture
def device(monkeypatch):
    fake = FakeVirtualNetwork()
    monkeypatch.setattr(oci.core, "VirtualNetworkClient", lambda config: fake)
    return fake


def client():
    return OciNsgClient("tenancy", "user", "key-placeholder", "fingerprint",
                        "region", "nsg")


def test_e26_add_is_a_config_failure_and_calls_nothing(device):
    with pytest.raises(DeviceError) as caught:
        client().add_rules_bulk(IPS)
    assert caught.value.kind == "config"
    assert "cannot deny" in str(caught.value)
    assert caught.value.success == [] and device.calls == []


def test_e26_remove_and_cleanup_delete_only_the_app_rules(device):
    result = client().remove_rules_bulk([IPS[0], "198.51.100.1/32"])
    assert (result["success"], result["skipped"]) == ([IPS[0]], ["198.51.100.1/32"])
    assert client().cleanup() is True
    assert [r.id for r in device.rules] == ["manual"]


@pytest.mark.parametrize("method", ["list", "remove"])
@pytest.mark.parametrize("error, kind", [
    (service_error(401), "auth"),
    (service_error(404), "config"),
    (oci.exceptions.ConnectTimeout("slow"), "unreachable"),
    (oci.exceptions.RequestException("refused"), "unreachable"),
])
def test_e37_call_level_failures_raise(device, method, error, kind):
    device.errors[method] = error
    with pytest.raises(DeviceError) as caught:
        client().remove_rules_bulk(IPS)
    assert (caught.value.kind, caught.value.success) == (kind, [])


def test_rejected_removal_stays_a_per_ip_failure(device):
    device.errors["remove"] = service_error(409)
    result = client().remove_rules_bulk(IPS)
    assert [f["ip"] for f in result["failed"]] == IPS


@pytest.mark.parametrize("error, reachable, kind", [
    (None, True, None),
    (service_error(401), True, "auth"),
    (oci.exceptions.ConnectTimeout("slow"), False, "unreachable"),
])
def test_probe(device, error, reachable, kind):
    if error:
        device.errors["get"] = error
    result = client().probe()
    assert (result.reachable, result.kind) == (reachable, kind)
    assert client().check_health() is (error is None)
