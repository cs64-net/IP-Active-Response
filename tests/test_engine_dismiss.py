"""Dismissing failures and hiding resolved and dismissed ones.

**Validates: Requirements 18.6, 21.4, 21.5, 21.6, 21.7**
"""

import json
import os

import pytest

from conftest import login
from config import Config
from database import get_db
from engine_fakes import FakeFleet, add_device, make_db, query
from services import dismissal, pending_work
from services.blocklist_service import BlocklistService
from services.push_orchestrator import PushOrchestrator
from services.rules_engine import RulesEngine

WAIT = 10
A, B = "203.0.113.5/32", "203.0.113.6/32"


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


@pytest.fixture
def fleet(monkeypatch):
    return FakeFleet().install(monkeypatch)


def dispatch(db):
    orchestrator = PushOrchestrator(db)
    orchestrator.process_pending_operations()
    assert orchestrator.wait_idle(WAIT)


def retry_now(db):
    with get_db(db) as conn:
        conn.execute("UPDATE operation_queue SET next_retry_at = '2000-01-01 00:00:00' "
                     "WHERE next_retry_at IS NOT NULL")


def push_statuses(db):
    return {e["ip_address"]: [(s["status"], s["error_message"]) for s in e["push_statuses"]]
            for e in BlocklistService(db).get_blocklist()}


def test_dismissed_add_is_not_retried_or_shown(db, fleet):
    device_id = add_device(db)
    device = fleet.device(device_id)
    device.fail_ips = {A: "rejected", B: "rejected"}
    operation = RulesEngine(db).process_block([A, B], "u")["operation_id"]
    dispatch(db)
    records = query(db, "SELECT ip, confirmed FROM device_records ORDER BY ip")

    dismissal.dismiss(db, "u", "item", device_id=device_id, ip=A, action="add")
    device.fail_ips = {}
    device.calls.clear()
    retry_now(db)

    assert push_statuses(db)[A] == [("cancelled", None)]
    assert query(db, "SELECT ip, confirmed FROM device_records ORDER BY ip") == records
    dispatch(db)
    assert [ips for verb, ips in device.calls if verb == "add"] == [[B]]
    with get_db(db) as conn:
        assert pending_work.pending_adds(conn, device_id) == []
        assert pending_work.sync_status(conn, device_id)["failed"] == 0
    [audit] = query(db, "SELECT * FROM audit_log WHERE action = 'failures dismissed'")
    assert (audit["user"], audit["device_id"], audit["operation_id"],
            json.loads(audit["target_ips"])) == ("u", device_id, operation, [A])


def test_dismissing_the_operation_of_an_add_ends_its_retries(db, fleet):
    device_id = add_device(db)
    fleet.device(device_id).fail_ips = {A: "rejected"}
    operation = RulesEngine(db).process_block([A], "u")["operation_id"]
    dispatch(db)

    assert dismissal.dismiss(db, "u", "operation",
                             operation_id=operation) == {"dismissed": 1}

    [row] = query(db, "SELECT next_retry_at, dismissed_at FROM operation_queue")
    assert row["next_retry_at"] is None and row["dismissed_at"]


def test_dismissed_remove_is_hidden_but_still_retried(db, fleet):
    device_id = add_device(db)
    device = fleet.device(device_id)
    engine = RulesEngine(db)
    engine.process_block([A], "u")
    dispatch(db)
    device.fail_ips = {A: "rejected"}
    engine.process_unblock([A], "u")
    dispatch(db)

    assert dismissal.dismiss(db, "u", "all") == {"dismissed": 1}

    with get_db(db) as conn:
        assert pending_work.pending_removes(conn, device_id) == [A]
    device.calls.clear()
    retry_now(db)
    dispatch(db)
    assert [ips for verb, ips in device.calls if verb == "remove"] == [[A]]
    # The repeated failure stays dismissed
    [item] = query(db, "SELECT dismissed_at, resolved_at FROM failed_items")
    assert item["dismissed_at"] and item["resolved_at"] is None


def test_operations_view_shows_only_active_failures(db, fleet, client, monkeypatch):
    device_id = add_device(db)
    fleet.device(device_id).fail_ips = {A: "rejected", B: "rejected"}
    engine = RulesEngine(db)
    engine.process_block([A, B], "u")
    dispatch(db)
    with get_db(db) as conn:  # out of attempts
        conn.execute("UPDATE operation_queue SET next_retry_at = NULL")
    # Log in against the app's database, then read the view of this one
    monkeypatch.setattr(Config, "DATABASE_PATH", os.environ["DATABASE_PATH"])
    token = login(client)
    monkeypatch.setattr(Config, "DATABASE_PATH", db)
    # The session is checked against the users of the database in use
    with get_db(os.environ["DATABASE_PATH"]) as conn:
        user = dict(conn.execute("SELECT * FROM users WHERE username = 'analyst'").fetchone())
    with get_db(db) as conn:
        conn.execute(f"INSERT OR REPLACE INTO users ({','.join(user)}) "
                     f"VALUES ({','.join('?' for _ in user)})", tuple(user.values()))

    def listed():
        data = client.get("/api/operations").get_json()
        return [(o["failed_ips"], o["error_message"]) for o in data["operations"]
                ], data["summary"]["failed"]

    response = client.post("/api/failures/dismiss", headers={"X-CSRF-Token": token},
                           json={"scope": "item", "device_id": device_id, "ip": A})
    assert response.status_code == 200, response.get_data(as_text=True)
    assert response.get_json()["dismissed"] == 1
    [(ips, error)], count = listed()
    assert ips == [B] and error.startswith("1 IPs failed: ") and count == 1

    engine.process_unblock([B], "u")  # resolves the other one
    operations, count = listed()
    assert count == 0 and all(not ips and error is None for ips, error in operations)


@pytest.mark.parametrize("body", [
    None, [], {}, {"scope": "device", "device_id": 1}, {"scope": "operation"},
    {"scope": "item", "device_id": "1", "ip": A},
    {"scope": "item", "device_id": 1, "ip": "nonsense"},
    {"scope": "item", "device_id": 1, "ip": A, "action": "drop"},
])
def test_dismiss_route_rejects_invalid_input(client, body):
    token = login(client)
    response = client.post("/api/failures/dismiss", json=body,
                           headers={"X-CSRF-Token": token})
    assert response.status_code == 400
    assert "session expired" not in response.get_json()["message"]


def test_dismiss_route_needs_login_and_csrf_token(client):
    assert client.post("/api/failures/dismiss",
                       json={"scope": "all"}).status_code in (302, 400, 401, 403)
    login(client)
    assert client.post("/api/failures/dismiss",
                       json={"scope": "all"}).status_code in (400, 403)
