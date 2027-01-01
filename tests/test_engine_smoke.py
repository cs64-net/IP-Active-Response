"""Smoke test: the app starts, and block and unblock reach a device through the queue.

Schedulers are registered but never started; the test runs the queue poll itself.
"""

import hashlib
import socket

import pytest
from apscheduler.schedulers.background import BackgroundScheduler

import app as app_module
from database import get_db
from engine_fakes import FakeFleet, add_device, make_db, query
from routes import dns_block_routes, feed_routes, geo_routes, honeypot_routes

API_KEY = "placeholder-smoke-key"
IP = "203.0.113.5/32"


@pytest.fixture
def engine_app(tmp_path, monkeypatch):
    db_path = make_db(tmp_path, monkeypatch)
    monkeypatch.setenv("DATABASE_PATH", db_path)  # the log file goes next to it
    fleet = FakeFleet().install(monkeypatch)

    def no_network(*args, **kwargs):
        raise AssertionError("the smoke test must not open network connections")

    monkeypatch.setattr(socket.socket, "connect", no_network)
    monkeypatch.setattr(BackgroundScheduler, "start", lambda self, *a, **k: None)
    # Restore the module globals afterwards: other tests may hold a running app
    for name in ("_status_monitor", "_queue_processor",
                 "_reconciliation_scheduler", "_alert_forwarder"):
        monkeypatch.setattr(app_module, name, None)
    for module, name in ((feed_routes, "_feed_scheduler"), (geo_routes, "_feed_scheduler"),
                         (dns_block_routes, "_dns_block_scheduler"),
                         (honeypot_routes, "_honeypot_manager"),
                         (honeypot_routes, "_alert_forwarder")):
        monkeypatch.setattr(module, name, getattr(module, name))

    application = app_module.create_app()
    with get_db(db_path) as conn:
        conn.execute(
            "INSERT INTO api_keys (name, key_hash, key_prefix, created_by, permissions, expires_at) "
            "VALUES ('smoke', ?, 'placeh...', 'tester', 'view,add_ips,delete_ips', '9999-12-31 00:00:00')",
            (hashlib.sha256(API_KEY.encode()).hexdigest(),),
        )
    yield application, db_path, fleet
    app_module._alert_forwarder.shutdown()  # the only thread that was started


def run_queue():
    """Run one poll and wait for the dispatch to finish."""
    orchestrator = app_module._queue_processor.orchestrator
    orchestrator.process_pending_operations()
    wait_idle = getattr(orchestrator, "wait_idle", None)  # once dispatch is asynchronous
    if wait_idle:
        wait_idle(10)


def test_block_and_unblock_reach_the_device_through_the_queue(engine_app):
    application, db_path, fleet = engine_app
    device_id = add_device(db_path)
    device = fleet.device(device_id)
    client = application.test_client()

    def post(path):
        response = client.post(path, json={"ip": IP}, headers={"X-API-Key": API_KEY})
        assert response.status_code == 200, response.get_json()

    post("/api/v1/block")
    assert device.calls == []  # the request only queues the work
    run_queue()

    assert device.present == {IP}
    assert query(db_path, "SELECT status FROM push_statuses") == [{"status": "success"}]

    post("/api/v1/unblock")
    run_queue()

    assert device.present == set()
    assert device.calls == [("add", [IP]), ("remove", [IP])]
    assert query(db_path, "SELECT action, status FROM operation_queue ORDER BY id") == [
        {"action": "add", "status": "completed"},
        {"action": "remove", "status": "completed"},
    ]
    assert query(db_path, "SELECT * FROM block_entries") == []
    assert query(db_path, "SELECT * FROM push_statuses") == []
