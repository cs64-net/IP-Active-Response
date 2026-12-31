"""The status monitor's check schedule (task 24.3). No network access."""

import socket
import threading
from concurrent.futures import wait
from datetime import timedelta

import pytest

from database import get_db
from services import clock
from services.status_monitor import StatusMonitor
from tests.clock_fake import FakeClock
from tests.engine_fakes import add_device, make_db, query


class Network:
    """Stands in for ``socket.create_connection``."""

    def __init__(self):
        self.up = True
        self.calls = 0
        self.gate = None

    def connect(self, address, timeout=None):
        self.calls += 1
        if self.gate:
            self.gate.wait(5)
        if not self.up:
            raise ConnectionRefusedError()
        return socket.socket()


@pytest.fixture
def network(monkeypatch):
    fake = Network()
    monkeypatch.setattr(socket, "create_connection", fake.connect)
    return fake


@pytest.fixture
def fake_clock(monkeypatch):
    return FakeClock().install(monkeypatch)


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = make_db(tmp_path, monkeypatch)
    setting(path, "monitor_interval", 300)
    return path


@pytest.fixture
def monitor(db):
    monitor = StatusMonitor(db)
    yield monitor
    monitor.stop()


def setting(db, name, value):
    with get_db(db) as conn:
        conn.execute(f"UPDATE app_settings SET {name} = ?", (value,))


def at(seconds=0):
    return (clock.now() + timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S")


def device(db, device_id):
    return query(db, "SELECT * FROM managed_devices WHERE id = ?", (device_id,))[0]


def tick(monitor):
    checks = monitor.check_due_devices()
    assert not wait(checks, 5).not_done
    return len(checks)


def test_reachable_device_is_due_every_monitor_interval(db, monitor, network, fake_clock):
    target = add_device(db, status="unknown")
    assert tick(monitor) == 1  # no next check time yet
    state = device(db, target)
    assert (state["status"], state["next_check_at"]) == ("online", at(300))
    assert state["last_scheduled_check_at"] == at()

    fake_clock.advance(299)
    assert tick(monitor) == 0
    fake_clock.advance(1)
    assert tick(monitor) == 1


def test_e43_first_failed_check_after_upgrade_starts_the_outage(
        db, monitor, network, fake_clock):
    target = add_device(db, status="offline")  # no offline_since or schedule yet
    network.up = False
    assert tick(monitor) == 1
    state = device(db, target)
    assert (state["offline_since"], state["next_check_at"]) == (at(), at(300))


def test_e39_e43_offline_delays_double_to_the_cap_and_reset(
        db, monitor, network, fake_clock):
    target = add_device(db)
    network.up = False
    delays = []
    for _ in range(6):
        assert tick(monitor) == 1
        delays.append(device(db, target)["check_delay"])
        fake_clock.advance(delays[-1] - 1)
        assert tick(monitor) == 0
        fake_clock.advance(1)
    assert delays == [300, 600, 1200, 2400, 3600, 3600]

    network.up = True
    tick(monitor)
    state = device(db, target)
    assert (state["status"], state["recovery_pending"], state["next_check_at"]) == (
        "online", 1, at(300))


def test_manual_check_leaves_the_offline_schedule(db, monitor, network, fake_clock):
    target = add_device(db)
    network.up = False
    tick(monitor)
    due = device(db, target)["next_check_at"]

    fake_clock.advance(100)
    assert monitor.check_all_devices() == {target: "offline"}

    state = device(db, target)
    assert (state["check_delay"], state["next_check_at"]) == (300, due)
    assert state["last_checked"] == at()


@pytest.mark.parametrize("up, name, value, delay", [
    (True, "monitor_interval", 60, 60),
    (True, "monitor_interval", 900, 900),
    (False, "monitor_interval", 900, 900),
    (False, "offline_max_check_interval", 400, 400),
])
def test_e42_saved_interval_moves_the_scheduled_check(
        db, monitor, network, fake_clock, up, name, value, delay):
    target = add_device(db)
    network.up = up
    tick(monitor)
    if not up:  # reach a delay of 600
        fake_clock.advance(300)
        tick(monitor)
    scheduled_from = clock.now()

    setting(db, name, value)
    fake_clock.advance(10)
    tick(monitor)

    expected = delay
    state = device(db, target)
    assert state["check_delay"] == expected
    assert state["next_check_at"] == (
        scheduled_from + timedelta(seconds=expected)).strftime("%Y-%m-%d %H:%M:%S")


def test_tick_does_not_wait_or_start_a_second_check(db, monitor, network):
    add_device(db)
    network.gate = threading.Event()

    first = monitor.check_due_devices()
    assert len(first) == 1 and monitor.check_due_devices() == []

    network.gate.set()
    assert not wait(first, 5).not_done
    assert network.calls == 1
