"""Palo Alto client: block send, explicit commit, parsed XML replies (E-31, E-34)."""
import pytest
import requests

from clients.errors import DeviceError
from clients.palo_alto_client import PaloAltoClient
from fake_shell import FakeShell

IPS = ["192.0.2.1", "192.0.2.2"]
COMMITTED = "Commit job 4 is in progress\n..55%..100%\nConfiguration committed successfully"
OK = '<response status="success" code="20"><msg>command succeeded</msg></response>'
MISSING = '<response status="success" code="7"><msg>Object doesn\'t exist</msg></response>'
ERROR = '<response status="error" code="10"><msg><line>referenced</line></msg></response>'


def ssh_client(monkeypatch, reply):
    shell = FakeShell(lambda line: reply(line), prompt="admin@fw# ")
    client = PaloAltoClient("h.invalid", username="u")
    session = type("S", (), {"close": lambda self: None})()
    monkeypatch.setattr(client, "_get_ssh_shell", lambda: (session, shell))
    return client, shell


def test_ssh_add_fails_only_the_refused_ip(monkeypatch):
    def reply(line):
        if line == "commit":
            return COMMITTED
        if line.startswith("set address SOC_192.0.2.2 "):
            return "Server error : out of space\n[edit]"
        return "[edit]" if line.startswith("set ") else ""

    client, shell = ssh_client(monkeypatch, reply)
    result = client.add_rules_bulk(IPS)
    assert result["success"] == IPS[:1]
    assert [f["ip"] for f in result["failed"]] == IPS[1:]
    assert shell.sent.index("configure") < shell.sent.index("commit")


@pytest.mark.parametrize("output", ["", "Commit job 4 is in progress", "Commit failed"])
def test_ssh_commit_without_success_message_fails_every_ip(monkeypatch, output):
    client, _ = ssh_client(monkeypatch, lambda line: output if line == "commit" else "")
    with pytest.raises(DeviceError) as caught:
        client.add_rules_bulk(IPS)
    assert caught.value.success == []
    assert [f["ip"] for f in caught.value.failed] == IPS


def test_ssh_silent_commit_is_a_timeout(monkeypatch):
    monkeypatch.setattr("clients.palo_alto_client.COMMIT_TIMEOUT", 0.1)
    client, _ = ssh_client(monkeypatch, lambda line: None if line == "commit" else "")
    with pytest.raises(DeviceError) as caught:
        client.add_rules_bulk(IPS)
    assert (caught.value.kind, caught.value.success) == ("timeout", [])


def test_ssh_remove_of_absent_objects_succeeds(monkeypatch):
    def reply(line):
        if line == "commit":
            return "There are no changes to commit."
        return "Object doesn't exist\n[edit]" if line.startswith("delete ") else ""

    client, _ = ssh_client(monkeypatch, reply)
    client.also_names = ("OLD",)
    assert client.remove_rules_bulk(IPS) == {"success": IPS, "failed": []}


@pytest.mark.parametrize("reply, exists", [
    ("SOC_BLOCKLIST {\n  static [ SOC_192.0.2.1 ];\n}\n[edit]", True),
    ("Object doesn't exist\n[edit]", False),
])
def test_ssh_object_exists(monkeypatch, reply, exists):
    client, _ = ssh_client(
        monkeypatch, lambda line: reply if line.startswith("show ") else "")
    assert client.object_exists() is exists


def https_client(monkeypatch, answer):
    sessions = []

    class Session:
        def __init__(self):
            sessions.append(self)

        def get(self, url, params, verify, timeout):
            assert verify is False
            text = answer(params)
            if params["type"] == "commit":
                text = ('<response status="success" code="19">'
                        '<msg>There are no changes to commit.</msg></response>')
            return type("R", (), {"status_code": 200, "text": text})()

    monkeypatch.setattr(requests, "Session", Session)
    client = PaloAltoClient("h.invalid", connection_protocol="https", api_key="k")
    return client, sessions


@pytest.mark.parametrize("reply, done", [(OK, IPS), (MISSING, IPS), (ERROR, []),
                                         ("<response", [])])
def test_https_delete_status_is_parsed(monkeypatch, reply, done):
    client, sessions = https_client(
        monkeypatch, lambda p: reply if p.get("action") == "delete" else OK)
    result = client.remove_rules_bulk(IPS)
    assert result["success"] == done
    assert len(result["failed"]) == len(IPS) - len(done)
    assert len(sessions) == 1


def test_https_unreadable_group_raises(monkeypatch):
    client, _ = https_client(monkeypatch, lambda p: ERROR)
    with pytest.raises(DeviceError):
        client.object_exists()
