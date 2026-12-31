"""FortiGate client: block send, strict replies, safe reads (E-25, E-35)."""

import pytest
import requests

from clients.errors import DeviceError
from clients.fortinet_client import FortinetClient
from fake_shell import FakeShell

IPS = ["192.0.2.1", "192.0.2.2"]
NOT_FOUND = "entry is not found in table\nCommand fail. Return code -3"


def show_group(*members):
    quoted = " ".join(f'"{m}"' for m in members)
    return ('config firewall addrgrp\n    edit "SOC_BLOCKLIST"\n'
            f"        set member {quoted}\n    next\nend")


def ssh_client(monkeypatch, reply):
    shell = FakeShell(reply, prompt="FGT # ")
    client = FortinetClient("h.invalid", username="u")
    session = type("S", (), {"close": lambda self: None})()
    monkeypatch.setattr(client, "_get_ssh_shell", lambda: (session, shell))
    return client, shell


def test_ssh_rejected_member_fails_only_that_ip(monkeypatch):
    client, _ = ssh_client(monkeypatch, lambda line: (
        "Command fail. Return code -3" if line == 'append member "SOC_192.0.2.2"' else ""))
    result = client.add_rules_bulk(IPS)
    assert result["success"] == IPS[:1]
    assert [f["ip"] for f in result["failed"]] == IPS[1:]


@pytest.mark.parametrize("reply, expected", [
    (NOT_FOUND, None),
    (show_group("SOC_192.0.2.1", "other"), 'unselect member "SOC_192.0.2.1"'),
    (show_group("SOC_192.0.2.1"), 'unselect member "SOC_192.0.2.1"'),
])
def test_ssh_remove(monkeypatch, reply, expected):
    client, shell = ssh_client(
        monkeypatch, lambda line: reply if line.startswith("show ") else "")
    assert client.remove_rules_bulk(IPS)["success"] == IPS
    changes = [c for c in shell.sent
               if c.startswith(("unselect", 'delete "SOC_BLOCKLIST"'))]
    assert changes == ([expected] if expected else [])


def test_ssh_unreadable_group_writes_nothing(monkeypatch):
    client, shell = ssh_client(monkeypatch, lambda line: (
        "Command fail. Return code -37" if line.startswith("show ") else ""))
    with pytest.raises(DeviceError):
        client.remove_rules_bulk(IPS)
    assert not any(c.startswith("config") for c in shell.sent)


def test_ssh_paged_read_is_read_to_the_end(monkeypatch):
    pages = show_group("SOC_192.0.2.1", "other").split("    next")
    client, shell = ssh_client(monkeypatch, lambda line: "")

    def sendall(data):
        shell.feed("    next" + pages[1] + "\nFGT # " if data == " "
                   else f"{data}{pages[0]}--More--")

    shell.sendall = sendall
    assert client._read_members(shell, "SOC_BLOCKLIST") == ["SOC_192.0.2.1", "other"]


class Response:
    def __init__(self, status=200, body=None):
        self.status_code, self.body, self.text = status, body or {"status": "success"}, ""

    def json(self):
        return self.body


def https_client(monkeypatch, group):
    calls, verify = [], []

    class Session:
        def __getattr__(self, method):
            def send(url, **kwargs):
                calls.append((method, url.rsplit("/", 1)[1], kwargs.get("json")))
                verify.append(kwargs["verify"])
                return group if method == "get" else Response()
            return send

    monkeypatch.setattr(requests, "Session", Session)
    client = FortinetClient("h.invalid", connection_protocol="https", api_key="k")
    client.verify_tls = True
    return client, calls, verify


@pytest.mark.parametrize("status", [500, 200])
@pytest.mark.parametrize("action", ["add_rules_bulk", "remove_rules_bulk"])
def test_e25_unreadable_group_is_not_written(monkeypatch, status, action):
    client, calls, _ = https_client(monkeypatch, Response(status))
    with pytest.raises(DeviceError):
        getattr(client, action)(IPS)
    assert not any(method in ("put", "delete") or name == "addrgrp"
                   for method, name, _ in calls)


def test_e35_removing_the_last_members_keeps_a_placeholder(monkeypatch):
    members = [{"name": f"SOC_{ip}"} for ip in IPS]
    client, calls, verify = https_client(
        monkeypatch, Response(body={"results": [{"member": members}]}))
    assert client.remove_rules_bulk(IPS)["success"] == IPS
    assert ("post", "address", {"name": "SOC_PLACEHOLDER", "type": "ipmask",
                                "subnet": "192.0.2.0/32"}) in calls
    assert ("put", "SOC_BLOCKLIST", {"member": [{"name": "SOC_PLACEHOLDER"}]}) in calls
    assert not any(name == "SOC_BLOCKLIST" for method, name, _ in calls
                   if method == "delete")
    assert all(verify)


def test_ssh_last_member_is_replaced_by_the_placeholder(monkeypatch):
    client, shell = ssh_client(monkeypatch, lambda line: (
        show_group("SOC_192.0.2.1", "SOC_PLACEHOLDER") if line.startswith("show ") else ""))
    assert client._read_members(shell, "SOC_BLOCKLIST") == ["SOC_192.0.2.1"]
    client.also_names = ("NEW",)
    monkeypatch.setattr(client, "_read_members", lambda *args: ["SOC_192.0.2.1"])
    assert client.remove_rules_bulk(IPS[:1])["success"] == IPS[:1]
    assert "set subnet 192.0.2.0/32" in shell.sent
    for group in ("SOC_BLOCKLIST", "NEW"):
        at = shell.sent.index(f'edit "{group}"')
        assert shell.sent[at + 1:at + 3] == [
            'append member "SOC_PLACEHOLDER"', 'unselect member "SOC_192.0.2.1"']
    assert not any(c.startswith(f'delete "{g}') for c in shell.sent
                   for g in ("SOC_BLOCKLIST", "NEW"))


def test_ssh_ipv6_uses_the_ipv6_tables(monkeypatch):
    client, shell = ssh_client(monkeypatch, lambda line: "")
    ips = ["2001:db8::1/128", "2001:db8::/32", "192.0.2.1/32"]
    assert sorted(client.add_rules_bulk(ips)["success"]) == sorted(ips)
    at = shell.sent.index("config firewall address6")
    assert shell.sent[at + 1:at + 7] == [
        'edit "SOC_2001-db8--1"', "set ip6 2001:db8::1/128", "next",
        'edit "SOC_2001-db8--_32"', "set ip6 2001:db8::/32", "next"]
    at = shell.sent.index("config firewall addrgrp6")
    assert shell.sent[at + 1:at + 3] == [
        'edit "SOC_BLOCKLIST_V6"', 'append member "SOC_2001-db8--1"']
    assert not any(c.startswith("set subnet 2001") for c in shell.sent)


def test_https_ipv6_uses_the_ipv6_tables(monkeypatch):
    client, calls, _ = https_client(monkeypatch, Response(
        body={"results": [{"member": [{"name": "SOC_2001-db8--1"}]}]}))
    assert client.add_rules_bulk(["2001:db8::2"])["success"] == ["2001:db8::2"]
    assert client.remove_rules_bulk(["2001:db8::1"])["success"] == ["2001:db8::1"]
    assert ("post", "address6", {"name": "SOC_2001-db8--2", "type": "ipprefix",
                                 "ip6": "2001:db8::2/128"}) in calls
    assert ("put", "SOC_BLOCKLIST_V6",
            {"member": [{"name": "SOC_PLACEHOLDER6"}]}) in calls
    assert ("delete", "SOC_2001-db8--1", None) in calls


def test_https_cleanup_removes_groups_objects_and_placeholders(monkeypatch):
    client, calls, _ = https_client(monkeypatch, Response(body={"results": [
        {"name": "SOC_192.0.2.1"}, {"name": "SOC_PLACEHOLDER"}, {"name": "all"}]}))
    assert client.cleanup() is True
    deleted = [name for method, name, _ in calls if method == "delete"]
    assert deleted[:2] == ["SOC_BLOCKLIST", "SOC_BLOCKLIST_V6"]
    assert deleted[-2:] == ["SOC_PLACEHOLDER", "SOC_PLACEHOLDER6"]
    assert "SOC_192.0.2.1" in deleted and "all" not in deleted


def test_ssh_cleanup_tolerates_a_placeholder_in_use(monkeypatch):
    def reply(line):
        if line.startswith("show firewall address"):
            table = line.split()[-1]
            return (f'config firewall {table}\n    edit "SOC_PLACEHOLDER"\n    next\n'
                    "end")
        return "Command fail. Return code -23" if "PLACEHOLDER" in line else ""

    client, shell = ssh_client(monkeypatch, reply)
    assert client.cleanup() is True
    assert 'delete "SOC_BLOCKLIST_V6"' in shell.sent
    assert 'delete "SOC_PLACEHOLDER"' in shell.sent
