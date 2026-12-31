"""Failure kinds of the AWS WAF, Azure NSG and GCP Firewall clients (E-37)."""
from types import SimpleNamespace

import pytest
import requests
from azure.core import exceptions as azure_errors
from botocore import exceptions as boto_errors
from google.api_core import exceptions as gcp_errors
from google.auth import exceptions as auth_errors

import clients.azure_nsg_client as azure_module
import clients.gcp_firewall_client as gcp_module
from clients.aws_waf_client import IP_SET_CAPACITY, AwsWafClient
from clients.azure_nsg_client import AzureNsgClient
from clients.errors import DeviceError
from clients.gcp_firewall_client import GcpFirewallClient

IPS = ["192.0.2.1/32", "192.0.2.2/32"]


def aws_error(code, status=400):
    return boto_errors.ClientError(
        {"Error": {"Code": code, "Message": "why"},
         "ResponseMetadata": {"HTTPStatusCode": status}}, "Operation")


def azure_error(status, code=""):
    error = azure_errors.HttpResponseError(message="why")
    error.status_code = status
    error.error = SimpleNamespace(code=code)
    return error


class Fake:
    """Shared failure injection: ``errors`` maps a call name to an exception."""

    def __init__(self):
        self.errors = {}
        self.after = {}  # call name -> successful calls before it fails

    def call(self, name):
        if name in self.errors:
            if self.after.get(name, 0) == 0:
                raise self.errors[name]
            self.after[name] -= 1


class FakeWaf(Fake):
    def __init__(self):
        super().__init__()
        self.addresses = []

    def list_ip_sets(self, **kwargs):
        self.call("list")
        return {"IPSets": [{"Name": "soc-ipv4", "Id": "1", "LockToken": "t"}]}

    def get_ip_set(self, **kwargs):
        self.call("list")
        return {"IPSet": {"Id": "1", "Addresses": list(self.addresses)},
                "LockToken": "t"}

    def update_ip_set(self, **kwargs):
        self.call("write")
        self.addresses = kwargs["Addresses"]
        return {"NextLockToken": "t"}


class FakeAzure(Fake):
    def __init__(self):
        super().__init__()
        self.rules = []
        self.network_security_groups = SimpleNamespace(get=self._get)
        self.security_rules = SimpleNamespace(
            begin_create_or_update=self._write, begin_delete=self._write)

    def _get(self, group, nsg):
        self.call("list")
        return SimpleNamespace(security_rules=list(self.rules))

    def _write(self, *args):
        self.call("write")
        return SimpleNamespace(result=lambda timeout: None, done=lambda: True)


class FakeGcp(Fake):
    def __init__(self):
        super().__init__()
        self.rules = []

    def list(self, request):
        self.call("list")
        return list(self.rules)

    def insert(self, **kwargs):
        self.call("write")

    delete = insert


def aws():
    client = AwsWafClient("id", "secret-placeholder", "us-east-1", "soc")
    client.wafv2 = FakeWaf()
    return client, client.wafv2


def azure():
    client = AzureNsgClient("tenant", "client", "secret-placeholder",
                            "sub", "group", "nsg")
    client.network_client = FakeAzure()
    return client, client.network_client


def gcp():
    # The constructor needs a real private key, so it is bypassed
    client = GcpFirewallClient.__new__(GcpFirewallClient)
    client.project_id, client.network_name = "project", "default"
    client.capacity_limit = 500
    client.firewalls_client = FakeGcp()
    return client, client.firewalls_client


CASES = [
    (aws, boto_errors.EndpointConnectionError(endpoint_url="x"), "unreachable"),
    (aws, boto_errors.ConnectTimeoutError(endpoint_url="x"), "unreachable"),
    (aws, boto_errors.ReadTimeoutError(endpoint_url="x"), "timeout"),
    (aws, boto_errors.SSLError(endpoint_url="x", error="why"), "config"),
    (aws, boto_errors.NoCredentialsError(), "auth"),
    (aws, aws_error("UnrecognizedClientException"), "auth"),
    (aws, aws_error("AccessDeniedException"), "auth"),
    (aws, aws_error("WAFNonexistentItemException"), "config"),
    (azure, azure_errors.ServiceRequestError("refused"), "unreachable"),
    (azure, azure_errors.ServiceRequestTimeoutError("slow"), "unreachable"),
    (azure, azure_errors.ServiceResponseTimeoutError("slow"), "timeout"),
    (azure, azure_errors.ClientAuthenticationError("why"), "auth"),
    (azure, azure_error(403), "auth"),
    (azure, azure_error(404), "config"),
    (gcp, requests.exceptions.ConnectionError("refused"), "unreachable"),
    (gcp, requests.exceptions.ConnectTimeout("slow"), "unreachable"),
    (gcp, requests.exceptions.ReadTimeout("slow"), "timeout"),
    (gcp, requests.exceptions.SSLError("why"), "config"),
    (gcp, auth_errors.TransportError("dns"), "unreachable"),
    (gcp, auth_errors.RefreshError("invalid_grant"), "auth"),
    (gcp, gcp_errors.Forbidden("why"), "auth"),
    (gcp, gcp_errors.NotFound("why"), "config"),
]


@pytest.mark.parametrize("make, error, kind", CASES)
def test_e37_call_level_failures_raise(make, error, kind):
    client, fake = make()
    fake.errors["list"] = error
    for call in (client.add_rules_bulk, client.remove_rules_bulk):
        with pytest.raises(DeviceError) as caught:
            call(IPS)
        assert (caught.value.kind, caught.value.success) == (kind, [])
    probe = client.probe()
    assert (probe.reachable, probe.kind) == (kind != "unreachable", kind)
    assert client.check_health() is False


@pytest.mark.parametrize("make", [aws, azure, gcp])
def test_probe_healthy(make):
    assert make()[0].probe() == (True, None, "")


@pytest.mark.parametrize("make, error", [
    (azure, azure_errors.ServiceRequestError("reset")),
    (gcp, requests.exceptions.ConnectionError("reset")),
])
def test_e37_confirmed_ips_survive_a_failure_midway(make, error):
    client, fake = make()
    fake.errors["write"], fake.after["write"] = error, 1
    with pytest.raises(DeviceError) as caught:
        client.add_rules_bulk(IPS)
    assert (caught.value.kind, caught.value.success) == ("unreachable", IPS[:1])


def test_e37_aws_ipv4_success_survives_an_ipv6_failure():
    client, fake = aws()
    fake.errors["write"] = boto_errors.EndpointConnectionError(endpoint_url="x")
    fake.after["write"] = 1
    fake.create_ip_set = lambda **kw: {"Summary": {"Id": "6", "LockToken": "t"}}
    with pytest.raises(DeviceError) as caught:
        client.add_rules_bulk([IPS[0], "2001:db8::1/128"])
    assert (caught.value.kind, caught.value.success) == ("unreachable", IPS[:1])


@pytest.mark.parametrize("make", [aws, azure, gcp])
def test_rejected_write_stays_a_per_ip_failure(make):
    client, fake = make()
    fake.errors["write"] = {aws: aws_error("WAFInvalidParameterException"),
                            azure: azure_error(400),
                            gcp: gcp_errors.BadRequest("why")}[make]
    result = client.add_rules_bulk(IPS)
    assert [f["ip"] for f in result["failed"]] == IPS


def test_e37_aws_full_set_is_capacity_with_confirmed_ips():
    client, fake = aws()
    fake.addresses = [f"10.{n // 256}.{n % 256}.1/32"
                      for n in range(IP_SET_CAPACITY - 1)]
    with pytest.raises(DeviceError) as caught:
        client.add_rules_bulk(IPS)
    assert caught.value.kind == "capacity"
    assert caught.value.success == IPS[:1]
    assert [f["ip"] for f in caught.value.failed] == IPS[1:]


@pytest.mark.parametrize("make, limit", [
    (azure, azure_module.DEFAULT_RULE_LIMIT), (gcp, gcp_module.DEFAULT_RULE_LIMIT)])
def test_e37_full_rule_table_is_capacity(make, limit):
    client, fake = make()
    fake.rules = [SimpleNamespace(name=f"soc-block-{n}", priority=100 + n)
                  for n in range(limit - 1)]
    with pytest.raises(DeviceError) as caught:
        client.add_rules_bulk(IPS)
    assert caught.value.kind == "capacity"
    assert caught.value.success == IPS[:1]


@pytest.mark.parametrize("make, error", [
    (aws, aws_error("WAFLimitsExceededException")),
    (azure, azure_error(400, "SecurityRuleCountLimitReached")),
    (gcp, gcp_errors.Forbidden("Quota 'FIREWALLS' exceeded. Limit: 100.0")),
])
def test_e37_limit_reported_by_the_service_is_capacity(make, error, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    client, fake = make()
    fake.errors["write"] = error
    with pytest.raises(DeviceError) as caught:
        client.add_rules_bulk(IPS)
    assert caught.value.kind == "capacity"
    assert [f["ip"] for f in caught.value.failed] == IPS


@pytest.mark.parametrize("build", [
    lambda: GcpFirewallClient("not json", "project", "default"),
    lambda: AwsWafClient("id", "secret-placeholder", "not a region!", "soc"),
])
def test_e37_invalid_stored_settings_are_config(build):
    with pytest.raises(DeviceError) as caught:
        build()
    assert caught.value.kind == "config"


def test_e37_unreachable_azure_login_endpoint_is_not_auth():
    error = azure_errors.ClientAuthenticationError("token request failed")
    error.__cause__ = azure_errors.ServiceRequestError("dns")
    client, fake = azure()
    fake.errors["list"] = error
    with pytest.raises(DeviceError) as caught:
        client.add_rules_bulk(IPS)
    assert caught.value.kind == "unreachable"


@pytest.mark.parametrize("cause, kind", [
    (requests.exceptions.SSLError("why"), "config"),
    (requests.exceptions.ReadTimeout("slow"), "timeout"),
    (requests.exceptions.ConnectTimeout("slow"), "unreachable"),
    (requests.exceptions.ConnectionError("refused"), "unreachable"),
])
def test_e37_gcp_token_transport_error_is_classified_by_cause(cause, kind):
    error = auth_errors.TransportError(cause)
    error.__cause__ = cause
    client, fake = gcp()
    fake.errors["list"] = error
    with pytest.raises(DeviceError) as caught:
        client.add_rules_bulk(IPS)
    assert caught.value.kind == kind
