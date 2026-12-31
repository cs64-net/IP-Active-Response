"""Exec timeout and output draining in LinuxClient (Requirements 5.6, 7.1, 7.2).

Only the SSH transport is replaced, so the real ``_run_cmd`` runs.
"""

import socket
import threading

import pytest

from clients.errors import DeviceError
from clients.linux_client import LinuxClient
from fake_routes import FakeLinux, Route


class _Stream:
    def __init__(self, text):
        self.text = text
        self.drained = False

    def read(self):
        self.drained = True
        return self.text.encode()


class _Channel:
    def __init__(self, status, streams):
        self.status = status
        self.streams = streams
        self.status_event = threading.Event()
        self.status_event.set()

    def recv_exit_status(self):
        assert all(s.drained for s in self.streams), "exit status read before the output"
        return self.status


class _Ssh:
    def __init__(self, device, stalled=False):
        self.device = device
        self.stalled = stalled
        self.timeouts = []

    def exec_command(self, command, timeout=None):
        self.timeouts.append(timeout)
        if command == 'echo "$SSH_CONNECTION"':
            status, out, err = 0, "192.0.2.10 50000 192.0.2.20 22", ""
        else:
            status, out, err = self.device.run(command)
        streams = [_Stream(out), _Stream(err)]
        if self.stalled:
            def read():
                raise socket.timeout()
            streams[0].read = read
        streams[0].channel = _Channel(status, streams)
        return None, streams[0], streams[1]

    def close(self):
        pass


def make(monkeypatch, *routes, **kwargs):
    ssh = _Ssh(FakeLinux(*routes), **kwargs)
    monkeypatch.setattr(LinuxClient, "_get_ssh_client", lambda client: ssh)
    return ssh, LinuxClient("linux.invalid", 22, "root")


@pytest.mark.parametrize("prompt", ["[sudo] password for soc: ", "[sudo: authenticate] Password: "])
def test_sudo_prompt_is_removed_but_the_error_after_it_is_kept(prompt):
    class Ssh:
        def exec_command(self, command, timeout=None):
            streams = [_Stream(""), _Stream(prompt + "RTNETLINK answers: denied")]
            streams[0].channel = _Channel(2, streams)
            stdin = type("Stdin", (), {"write": lambda *a: None, "flush": lambda *a: None})()
            return stdin, streams[0], streams[1]

    client = LinuxClient("linux.invalid", 22, "soc", sudo_password="x")
    assert client._run_cmd(Ssh(), "ip route") == (2, "", "RTNETLINK answers: denied")


def test_every_command_has_the_timeout_and_is_drained(monkeypatch):
    ssh, client = make(monkeypatch, Route("198.51.100.7/32"))
    assert client.tag_routes(["198.51.100.7"])["success"] == ["198.51.100.7"]
    assert client.add_rules_bulk(["203.0.113.5"])["success"] == ["203.0.113.5"]
    assert client.remove_rules_bulk(["203.0.113.5"])["success"] == ["203.0.113.5"]
    assert client.source_addresses() == ["192.0.2.10"]
    assert ssh.timeouts and set(ssh.timeouts) == {60}


@pytest.mark.parametrize("call", ["add_rules_bulk", "remove_rules_bulk", "tag_routes"])
def test_a_stalled_command_is_a_timeout(monkeypatch, call):
    _, client = make(monkeypatch, stalled=True)
    with pytest.raises(DeviceError) as raised:
        getattr(client, call)(["203.0.113.5"])
    assert raised.value.kind == "timeout"


def test_a_missing_exit_status_is_a_timeout(monkeypatch):
    ssh, client = make(monkeypatch)
    monkeypatch.setattr("clients.linux_client.EXEC_TIMEOUT", 0.05)
    run = ssh.exec_command

    def never_exits(command, timeout=None):
        streams = run(command, timeout)
        streams[1].channel.status_event.clear()
        streams[1].channel.recv_exit_status = lambda: pytest.fail("would block forever")
        return streams

    monkeypatch.setattr(ssh, "exec_command", never_exits)
    with pytest.raises(DeviceError) as raised:
        client.add_rules_bulk(["203.0.113.5"])
    assert raised.value.kind == "timeout"
