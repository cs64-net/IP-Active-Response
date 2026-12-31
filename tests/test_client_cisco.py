"""Block sending and error replies of the Cisco IOS and ASA clients (E-32)."""

from types import SimpleNamespace

import pytest

from clients.cisco_asa_client import CiscoASAClient
from clients.cisco_ios_client import CiscoIOSClient
from clients.errors import DeviceError
from fake_shell import FakeShell

IPS = ["192.0.2.1", "192.0.2.2", "2001:db8::/32"]


def connect(cls, replies=None):
    """A client whose session is a FakeShell; *replies* match line substrings."""
    replies = replies or {}
    shell = FakeShell(
        lambda line: next((v for k, v in replies.items() if k in line), ""),
        prompt="device(config)# ", chunk=4096)
    client = cls("h.invalid", 22, "u", "placeholder", "placeholder")
    client._get_ssh_shell = lambda: (SimpleNamespace(close=lambda: None), shell)
    return client, shell


@pytest.mark.parametrize("cls", [CiscoIOSClient, CiscoASAClient])
@pytest.mark.parametrize("error", [
    "% Incomplete command.", "ERROR: % Invalid input detected at '^' marker.",
    "Adding obj to grp failed; limit reached"])
def test_e32_every_error_reply_fails_that_ip(cls, error):
    client, _ = connect(cls, {"192.0.2.2": error})
    result = client.add_rules_bulk(IPS)
    assert sorted(result["success"]) == ["192.0.2.1", "2001:db8::/32"]
    assert result["failed"] == [{"ip": "192.0.2.2", "error": error}]


def test_e32_asa_ipv6_syntax_and_block_with_paging_off():
    client, shell = connect(CiscoASAClient)
    client.add_rules_bulk(["2001:db8::/32", "2001:db8::1/128", "10.0.0.0/8"])
    assert shell.sent[0] == "terminal pager 0"
    assert shell.sent[2:8] == [
        "configure terminal", "object-group network SOC_BLOCKLIST",
        "network-object 2001:db8::/32", "network-object host 2001:db8::1",
        "network-object 10.0.0.0 255.0.0.0", "end"]


@pytest.mark.parametrize("action, reply", [
    ("add_rules_bulk", "Adding obj to grp failed; object already exists"),
    ("remove_rules_bulk", "Removing obj from grp failed; object does not exist"),
    ("add_rules_bulk", "WARNING: something harmless"),
])
def test_no_op_and_warning_replies_succeed(action, reply):
    client, _ = connect(CiscoASAClient, {"network-object": reply})
    assert getattr(client, action)(IPS[:2]) == {"success": IPS[:2], "failed": []}


@pytest.mark.parametrize("cls, header", [
    (CiscoIOSClient, "access-list"), (CiscoASAClient, "object-group")])
def test_refused_list_fails_every_ip(cls, header):
    client, _ = connect(cls, {header: "ERROR: % Invalid input"})
    result = client.remove_rules_bulk(IPS)
    assert result["success"] == []
    assert len(result["failed"]) == len(IPS)


@pytest.mark.parametrize("cls", [CiscoIOSClient, CiscoASAClient])
def test_silence_raises_timeout(cls, monkeypatch):
    module = cls.__module__
    monkeypatch.setattr(f"{module}.READ_TIMEOUT", 0.2)
    client, _ = connect(cls, {"192.0.2.2": None})
    with pytest.raises(DeviceError) as caught:
        client.add_rules_bulk(IPS[:2])
    assert (caught.value.kind, caught.value.success) == ("timeout", [])


def test_object_exists_and_cleanup():
    client, _ = connect(CiscoASAClient, {
        "show running-config": "object-group network SOC_BLOCKLIST"})
    assert client.object_exists() is True
    assert client.cleanup() is True
    client, _ = connect(CiscoASAClient, {
        "no object-group": "ERROR: Removing object-group not allowed, it is in use",
        "show running-config": "ERROR: % Invalid input"})
    assert client.cleanup() is False
    with pytest.raises(DeviceError):
        client.object_exists()
