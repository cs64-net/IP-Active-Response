"""Failure kinds and probe of the SSH clients, with a fake paramiko client."""

import socket
import threading
import time

import paramiko
import pytest
from paramiko.ssh_exception import IncompatiblePeer, NoValidConnectionsError

from clients.cisco_asa_client import CiscoASAClient
from clients.cisco_ios_client import CiscoIOSClient
from clients.errors import DeviceError
from clients.fortinet_client import FortinetClient
from clients.juniper_mx_client import JuniperMxClient
from clients.juniper_srx_client import JuniperSrxClient
from clients.linux_client import LinuxClient
from clients.palo_alto_client import PaloAltoClient
from clients.ssh_errors import device_error
from fake_routes import FakeLinux

IPS = ["192.0.2.1/32", "192.0.2.2/32"]

CLIENTS = {
    "linux": lambda: LinuxClient("h.invalid", 22, "root", password="placeholder"),
    "cisco_ios": lambda: CiscoIOSClient("h.invalid", 22, "u", "placeholder", "placeholder"),
    "cisco_asa": lambda: CiscoASAClient("h.invalid", 22, "u", "placeholder", "placeholder"),
    "fortinet": lambda: FortinetClient("h.invalid", 22, "u", "placeholder"),
    "palo_alto": lambda: PaloAltoClient("h.invalid", 22, "u", "placeholder"),
    "juniper_srx": lambda: JuniperSrxClient("h.invalid", 22, "u", "placeholder"),
    "juniper_mx": lambda: JuniperMxClient("h.invalid", 22, "u", "placeholder"),
}
SHELL_CLIENTS = [name for name in CLIENTS if name != "linux"]

CONNECT_FAILURES = [
    (ConnectionRefusedError("refused"), "unreachable"),
    (socket.timeout("timed out"), "unreachable"),
    (socket.gaierror("name not known"), "unreachable"),
    (NoValidConnectionsError({("192.0.2.9", 22): OSError("no route")}), "unreachable"),
    (paramiko.SSHException("Error reading SSH protocol banner"), "unreachable"),
    (EOFError(), "unreachable"),
    (paramiko.AuthenticationException("Authentication failed."), "auth"),
    (paramiko.BadHostKeyException("h", paramiko.ECDSAKey.generate(),
                                  paramiko.ECDSAKey.generate()), "config"),
    (IncompatiblePeer("no acceptable kex algorithm"), "config"),
]


class Shell:
    """Echoes a prompt. ``fail_on`` text makes that send fail with ``error``."""

    def __init__(self, fail_on=None, error=None, replies=None):
        self.fail_on, self.error = fail_on, error
        self.replies = replies or {}
        self.closed = False
        self.output = b"device# "

    def settimeout(self, seconds):
        pass

    def send(self, data):
        if self.fail_on and self.fail_on in data:
            if self.error is None:  # the device drops the connection
                self.closed, self.output = True, b""
                return
            raise self.error
        reply = next((v for k, v in self.replies.items() if k in data), "")
        self.output = f"{reply}\ndevice# ".encode()

    def sendall(self, data):
        echoed = b""
        for line in data.splitlines():
            self.send(line)
            if self.closed:
                return
            echoed += line.encode() + b"\n" + self.output
        self.output = echoed

    def recv_ready(self):
        return bool(self.output)

    def recv(self, size):
        data, self.output = self.output, b""
        return data


@pytest.fixture
def ssh(monkeypatch):
    """Replace paramiko.SSHClient; set ``connect_error`` or ``shell``."""

    class Fake:
        connect_error = None
        shell = Shell()
        closed = 0

        def set_missing_host_key_policy(self, policy):
            pass

        def connect(self, *args, **kwargs):
            if Fake.connect_error:
                raise Fake.connect_error

        def invoke_shell(self):
            return Fake.shell

        def close(self):
            Fake.closed += 1

    monkeypatch.setattr(paramiko, "SSHClient", Fake)
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    return Fake


@pytest.mark.parametrize("name", CLIENTS)
@pytest.mark.parametrize("error, kind", CONNECT_FAILURES, ids=lambda v: type(v).__name__)
def test_e37_connect_failure_raises_and_probe_agrees(ssh, name, error, kind):
    ssh.connect_error = error
    client = CLIENTS[name]()
    for call in (client.add_rules_bulk, client.remove_rules_bulk):
        with pytest.raises(DeviceError) as caught:
            call(IPS)
        assert caught.value.kind == kind
        assert caught.value.success == caught.value.failed == []
    probe = client.probe()
    assert (probe.reachable, probe.kind) == (kind != "unreachable", kind)
    assert client.check_health() is False
    assert "placeholder" not in probe.message


@pytest.mark.parametrize("name", SHELL_CLIENTS)
def test_probe_healthy(ssh, name):
    ssh.shell = Shell(replies={"show version": "Junos: 1"})
    client = CLIENTS[name]()
    assert client.probe() == (True, None, "")


@pytest.mark.parametrize("name", SHELL_CLIENTS)
@pytest.mark.parametrize("error, kind", [
    (None, "unreachable"),  # closed by the device
    (ConnectionResetError("reset"), "unreachable"),
    (socket.timeout("timed out"), "timeout"),
])
@pytest.mark.parametrize("action", ["add_rules_bulk", "remove_rules_bulk"])
def test_e37_failure_during_a_session_raises(ssh, name, error, kind, action):
    ssh.shell = Shell(fail_on="192", error=error, replies={
        "show firewall addrgrp": "entry is not found in table",
        "show policy-options": "set policy-options prefix-list SOC_BLOCKLIST 192.0.2.1/32"})
    with pytest.raises(DeviceError) as caught:
        getattr(CLIENTS[name](), action)(IPS)
    assert caught.value.kind == kind
    assert caught.value.success == []
    assert ssh.closed


@pytest.mark.parametrize("name", ["cisco_ios", "cisco_asa", "juniper_mx", "juniper_srx"])
def test_e37_confirmed_ips_travel_with_the_error(ssh, monkeypatch, name):
    for module in ("cisco_ios", "cisco_asa", "juniper_mx", "juniper_srx"):
        monkeypatch.setattr(f"clients.{module}_client.BATCH_SIZE", 1)
    ssh.shell = Shell(fail_on="192.0.2.2", error=ConnectionResetError("reset"),
                      replies={"commit": "commit complete"})
    with pytest.raises(DeviceError) as caught:
        CLIENTS[name]().add_rules_bulk(IPS)
    assert caught.value.success == IPS[:1]


def test_e37_uncommitted_palo_alto_changes_are_not_confirmed(ssh):
    ssh.shell = Shell(replies={"commit": "Commit failed"})
    with pytest.raises(DeviceError) as caught:
        PaloAltoClient("h.invalid", username="u").add_rules_bulk(IPS)
    assert (caught.value.kind, caught.value.success) == ("rejected", [])


def test_rejected_command_keeps_the_per_ip_result(ssh):
    ssh.shell = Shell(replies={"192.0.2.2": "% Invalid input"})
    result = CLIENTS["cisco_ios"]().add_rules_bulk(IPS)
    assert result["success"] == IPS[:1]
    assert [f["ip"] for f in result["failed"]] == IPS[1:]


@pytest.mark.parametrize("reply, kind", [("% Access denied", "auth"), ("", "timeout")])
def test_cisco_enable_failure(ssh, reply, kind):
    class NoEnable(Shell):
        def send(self, data):
            self.output = reply.encode()

    ssh.shell = NoEnable()
    ssh.shell.output = b"device> "
    assert CLIENTS["cisco_asa"]().probe().kind == kind


@pytest.mark.parametrize("error, kind", [
    (paramiko.AuthenticationException("Authentication timeout."), "timeout"),
    (paramiko.SSHException("Timeout opening channel."), "timeout"),
    (paramiko.SSHException("SSH session not active"), "unreachable"),
    (paramiko.SSHException("something else"), "rejected"),
    (FileNotFoundError("key file"), "config"),
])
def test_session_error_kinds(error, kind):
    assert device_error(error, "failed").kind == kind


@pytest.mark.parametrize("error, kind", [
    (socket.timeout("timed out"), "timeout"),
    (ConnectionResetError("reset"), "unreachable"),
    (EOFError(), "unreachable"),
])
def test_e37_linux_batch_failure_raises(monkeypatch, error, kind):
    client = FakeLinux().install(monkeypatch)

    def fail(*args):
        raise error

    monkeypatch.setattr(client, "_run_batch", fail)
    with pytest.raises(DeviceError) as caught:
        client.add_rules_bulk(IPS)
    assert (caught.value.kind, caught.value.success) == (kind, [])


def test_e37_linux_missing_exit_status_is_unreachable():
    class Stream:
        channel = property(lambda self: self)
        status_event = threading.Event()
        status_event.set()

        def read(self):
            return b""

        def recv_exit_status(self):
            return -1

    session = type("S", (), {"exec_command": lambda *a, **k: (None, Stream(), Stream())})()
    with pytest.raises(EOFError):
        LinuxClient("h.invalid", 22, "root")._run_cmd(session, "ip -V")


def test_linux_unusable_key_is_config():
    client = LinuxClient("h.invalid", 22, "root", key_content="not a key")
    assert client.probe().kind == "config"
