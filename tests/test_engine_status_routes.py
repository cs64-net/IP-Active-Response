"""Status writes of the web routes go through ``connectivity`` (task 24.4).

**Validates: Requirements 12.5, 14.3, 14.5**

No network access.
"""

import socket

import pytest
from flask import Flask

from clients.base_client import ProbeResult
from database import get_db
from routes.dashboard_routes import dashboard_bp
from routes.device_routes import devices_bp
from routes.settings_routes import settings_bp
from services import connectivity, push_orchestrator, recovery
from tests.clock_fake import FakeClock
from tests.engine_fakes import add_device, make_db, query

IP = "203.0.113.5/32"
# Every route that checks a device on request
CHECKS = ["/devices/test/{}", "/settings/setup-device/{}", "/settings/refresh-all",
          "/dashboard/refresh", "/dashboard/refresh-all"]


class Network:
    """Decides whether the reachability check and the client probe succeed."""

    up = True

    def connect(self, address, timeout=None):
        if not self.up:
            raise ConnectionRefusedError()
        return socket.socket()

    def probe(self):
        return ProbeResult(self.up, None if self.up else "unreachable", "")


@pytest.fixture
def network(monkeypatch):
    fake = Network()
    monkeypatch.setattr(socket, "create_connection", fake.connect)
    monkeypatch.setitem(push_orchestrator.CLIENT_REGISTRY, "linux", lambda device: fake)
    return fake


@pytest.fixture
def fake_clock(monkeypatch):
    return FakeClock().install(monkeypatch)


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


@pytest.fixture
def client():
    app = Flask(__name__)
    app.secret_key = "placeholder"
    for blueprint in (devices_bp, settings_bp, dashboard_bp):
        app.register_blueprint(blueprint)
    client = app.test_client()
    with client.session_transaction() as session:
        session["user"] = "analyst"
    return client


def device(db, device_id):
    return query(db, "SELECT * FROM managed_devices WHERE id = ?", (device_id,))[0]


def queued(db):
    return query(db, "SELECT action, status FROM operation_queue ORDER BY id")


def block(db):
    with get_db(db) as conn:
        conn.execute("INSERT INTO block_entries (ip_address, added_by) VALUES (?, 'x')", (IP,))


@pytest.mark.parametrize("path", CHECKS)
def test_e39_manual_check_that_reaches_an_offline_device_starts_recovery(
        db, client, network, fake_clock, path):
    block(db)
    target = add_device(db)
    connectivity.record_unreachable(target, by_call=False, db_path=db)
    fake_clock.advance(100)

    client.post(path.format(target), json={})

    state = device(db, target)
    assert (state["status"], state["recovery_pending"]) == ("online", 1)
    assert state["release_not_before"] is not None
    assert queued(db) == []  # Recovery queues the work, not the request

    recovery.run(db)

    assert queued(db) == [{"action": "add", "status": "pending"}]


@pytest.mark.parametrize("path", CHECKS)
def test_manual_check_that_fails_leaves_the_offline_schedule(
        db, client, network, fake_clock, path):
    target = add_device(db)
    connectivity.record_unreachable(target, by_call=False, db_path=db)
    before = device(db, target)
    fake_clock.advance(100)
    network.up = False

    client.post(path.format(target), json={})

    state = device(db, target)
    for column in ("offline_since", "check_delay", "next_check_at"):
        assert state[column] == before[column], column
    assert state["last_checked"] != before["last_checked"]


@pytest.mark.parametrize("path", CHECKS)
def test_manual_check_that_fails_takes_the_device_offline(
        db, client, network, fake_clock, path):
    block(db)
    target = add_device(db)
    client.post(f"/devices/sync/{target}")
    network.up = False

    client.post(path.format(target), json={})

    state = device(db, target)
    assert state["status"] == "offline" and state["offline_since"] is not None
    assert queued(db) == [{"action": "add", "status": "cancelled"}]
