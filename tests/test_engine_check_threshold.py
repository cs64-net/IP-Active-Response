"""Check timeout and offline failure threshold (E-60). No network access.

**Validates: Requirements 14.8, 14.9, 14.10, 14.11, 17.1, 17.4**
"""

import socket
from datetime import timedelta
from types import SimpleNamespace

import pytest
import requests

from clock_fake import FakeClock
from database import get_db, init_db
from engine_fakes import add_device, make_db, query
from services import clock, connectivity, op_queue, status_monitor
from services.status_monitor import StatusMonitor

V6, V4 = "2001:db8::1", "192.0.2.1"


@pytest.fixture
def db(tmp_path, monkeypatch):
    FakeClock().install(monkeypatch)
    path = make_db(tmp_path, monkeypatch)
    setting(path, "monitor_interval", 300)
    return path


def setting(db, name, value):
    with get_db(db) as conn:
        conn.execute(f"UPDATE app_settings SET {name} = ?", (value,))


def at(seconds=0):
    return (clock.now() + timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S")


def device(db, device_id):
    return query(db, "SELECT * FROM managed_devices WHERE id = ?", (device_id,))[0]


def operations(db):
    return query(db, "SELECT * FROM operation_queue ORDER BY id")


def queued_device(db, **columns):
    device_id = add_device(db, **columns)
    with get_db(db) as conn:
        op_queue.enqueue(conn, device_id, "add", ["203.0.113.5/32"], "api", "op-1")
    return device_id


class Host:
    """A host with two addresses. Each connect takes simulated time.

    ``behaviour`` maps an address to "ok", "refused" or "silent".
    """

    def __init__(self, monkeypatch, **behaviour):
        self.behaviour = {V6: behaviour["v6"], V4: behaviour["v4"]}
        self.attempts = []  # (address, timeout)
        self.elapsed = 0.0
        monkeypatch.setattr(socket, "getaddrinfo", self.resolve)
        monkeypatch.setattr(socket, "create_connection", self.connect)
        monkeypatch.setattr(status_monitor, "time",
                            SimpleNamespace(monotonic=lambda: self.elapsed),
                            raising=False)

    def resolve(self, host, port, *args, **kwargs):
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (V6, port, 0, 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", (V4, port))]

    def connect(self, address, timeout=None):
        # A name stands for every address, each with the full timeout
        names = [address[0]] if address[0] in self.behaviour else list(self.behaviour)
        for name in names:
            self.attempts.append((name, timeout))
            if self.behaviour[name] == "ok":
                return socket.socket()
            if self.behaviour[name] == "silent":
                self.elapsed += timeout
        raise ConnectionRefusedError()


def ssh_check(db):
    return StatusMonitor(db).check_device(
        {"id": 1, "hostname": "dual.invalid", "device_type": "linux"})


def test_e60_new_settings_have_their_defaults_and_survive_a_second_init(db):
    device_id = add_device(db)
    init_db(db)
    assert query(db, "SELECT check_timeout, offline_failure_threshold FROM app_settings") == [
        {"check_timeout": 10, "offline_failure_threshold": 1}]
    assert device(db, device_id)["failed_checks"] == 0


@pytest.mark.parametrize("v6, v4, status, waited", [
    ("refused", "ok", "online", 0),
    ("silent", "ok", "online", 4),
    ("silent", "silent", "offline", 8),
    ("refused", "refused", "offline", 0),
])
def test_e60_two_address_host_is_checked_within_one_timeout(
        db, monkeypatch, v6, v4, status, waited):
    setting(db, "check_timeout", 8)
    host = Host(monkeypatch, v6=v6, v4=v4)
    assert ssh_check(db) == status
    assert [a for a, _ in host.attempts] == [V6, V4]
    assert host.elapsed == waited


def test_e60_check_timeout_is_read_for_each_check(db, monkeypatch):
    host = Host(monkeypatch, v6="silent", v4="silent")
    for value in (6, 40):
        setting(db, "check_timeout", value)
        host.elapsed = 0.0
        ssh_check(db)
        assert host.elapsed == value


def test_e60_http_check_uses_check_timeout(db, monkeypatch):
    timeouts = []

    def get(url, timeout=None, **kwargs):
        timeouts.append(timeout)
        return requests.Response()

    monkeypatch.setattr(requests, "get", get)
    setting(db, "check_timeout", 25)
    StatusMonitor(db).check_device(
        {"id": 1, "hostname": "device.invalid", "device_type": "pfsense"})
    assert timeouts == [25]


@pytest.mark.parametrize("scheduled", [True, False])
def test_e60_failed_checks_below_the_threshold_keep_status_and_work(db, scheduled):
    setting(db, "offline_failure_threshold", 3)
    device_id = queued_device(db)
    before, work = device(db, device_id), operations(db)

    for count in (1, 2):
        connectivity.record_unreachable(
            device_id, by_call=False, scheduled_check=scheduled, db_path=db)
        assert device(db, device_id) == {
            **before, "failed_checks": count, "last_checked": at(),
            "next_check_at": at(300), "check_delay": 300}
        assert operations(db) == work

    connectivity.record_unreachable(
        device_id, by_call=False, scheduled_check=scheduled, db_path=db)
    state = device(db, device_id)
    assert (state["status"], state["offline_since"], state["failed_checks"]) == (
        "offline", at(), 3)
    assert [r["status"] for r in operations(db)] == ["cancelled"]


def test_e60_failed_call_marks_the_device_offline_at_once(db):
    setting(db, "offline_failure_threshold", 3)
    device_id = queued_device(db)
    connectivity.record_unreachable(device_id, db_path=db)
    assert device(db, device_id)["status"] == "offline"
    assert [r["status"] for r in operations(db)] == ["cancelled"]


@pytest.mark.parametrize("by_call", [True, False])
def test_e60_reaching_the_device_resets_the_count(db, by_call):
    setting(db, "offline_failure_threshold", 2)
    device_id = add_device(db)
    connectivity.record_unreachable(device_id, by_call=False, db_path=db)
    connectivity.record_reached(device_id, by_call=by_call, db_path=db)
    assert device(db, device_id)["failed_checks"] == 0

    # The next failure is the first of a new run
    connectivity.record_unreachable(device_id, by_call=False, db_path=db)
    assert device(db, device_id)["status"] == "online"
