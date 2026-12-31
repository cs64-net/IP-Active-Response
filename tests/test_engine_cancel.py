"""Cancel and Clear Stats.

**Validates: Requirements 12.11, 13.4, 16.14**
"""

import json

import pytest
from flask import Flask

from config import Config
from database import get_db
from engine_fakes import add_device, make_db, query
from routes.dashboard_routes import clear_stats
from routes.operation_routes import cancel_all_operations, cancel_operation

A, B, C = "203.0.113.1/32", "203.0.113.2/32", "203.0.113.3/32"
LATER = "2030-01-01 00:00:00"
UNFINISHED = [("pending", 0, None), ("in_progress", 0, None), ("failed", 1, LATER)]
FINISHED = [("completed", 0, None), ("cancelled", 0, None),
            ("failed", 0, None), ("failed", 3, LATER)]


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = make_db(tmp_path, monkeypatch)
    monkeypatch.setattr(Config, "DATABASE_PATH", path)
    with get_db(path) as conn:
        conn.executemany(
            "INSERT INTO block_entries (ip_address, added_by) VALUES (?, 'tester')",
            [(A,), (B,), (C,)])
    return path


def run(db, sql, params=()):
    with get_db(db) as conn:
        return conn.execute(sql, params).lastrowid


def queue(db, device_id, action="add", ips=(A,), state=UNFINISHED[0],
          source="api", pending=None):
    status, attempts, next_retry_at = state
    return run(db, """INSERT INTO operation_queue
                   (operation_id, device_id, action, ip_addresses, pending_ips,
                    status, attempt_count, max_attempts, next_retry_at, source)
                   VALUES ('op', ?, ?, ?, ?, ?, ?, 3, ?, ?)""",
               (device_id, action, json.dumps(list(ips)),
                None if pending is None else json.dumps(pending),
                status, attempts, next_retry_at, source))


def call(view, *args):
    with Flask(__name__).app_context():
        result = view.__wrapped__(*args)
    response, code = result if isinstance(result, tuple) else (result, 200)
    return code, response.get_json()


def statuses(db):
    return {r["id"]: r["status"] for r in query(db, "SELECT id, status FROM operation_queue")}


def excluded(db):
    return sorted((r["device_id"], r["ip"], r["action"], r["kind"])
                  for r in query(db, "SELECT * FROM failed_items"))


def decommissioning(db, device_id):
    rows = query(db, "SELECT decommissioning FROM managed_devices WHERE id = ?", (device_id,))
    return rows[0]["decommissioning"] if rows else None


@pytest.mark.parametrize("state", UNFINISHED)
def test_cancel_add_excludes_the_remaining_listed_ips(db, state):
    device = add_device(db)
    unlisted = "203.0.113.9/32"
    row = queue(db, device, ips=[A, B, unlisted], state=state, pending=[B, unlisted])

    assert call(cancel_operation, row) == (
        200, {"success": True, "message": "Operation cancelled."})

    assert statuses(db) == {row: "cancelled"}
    assert excluded(db) == [(device, B, "add", "cancelled")]


@pytest.mark.parametrize("state", FINISHED)
def test_cancel_rejects_finished_rows(db, state):
    row = queue(db, add_device(db), state=state)

    code, body = call(cancel_operation, row)

    assert (code, body) == (400, {
        "success": False, "message": f"Cannot cancel operation with status '{state[0]}'."})
    assert call(cancel_all_operations)[1]["message"] == "0 operation(s) cancelled."
    assert statuses(db) == {row: state[0]} and excluded(db) == []


def test_cancel_remove_writes_nothing(db):
    device = add_device(db)
    row = queue(db, device, "remove", state=UNFINISHED[2])

    assert call(cancel_operation, row)[0] == 200
    assert statuses(db) == {row: "cancelled"} and excluded(db) == []


@pytest.mark.parametrize("cancel_all", [False, True])
def test_cancelling_a_cleanup_clears_decommissioning(db, cancel_all):
    device = add_device(db, decommissioning=1)
    run(db, "INSERT INTO device_records (device_id, ip, confirmed) VALUES (?, ?, 1)",
        (device, A))
    rows = [queue(db, device, "remove", [ip], state, "decommission")
            for ip, state in ((A, UNFINISHED[1]), (B, UNFINISHED[0]))]

    if cancel_all:
        assert call(cancel_all_operations)[1]["message"] == "2 operation(s) cancelled."
    else:
        assert call(cancel_operation, rows[1])[0] == 200

    # The other cleanup rows would remove listed IPs, so they end too
    assert statuses(db) == dict.fromkeys(rows, "cancelled")
    assert decommissioning(db, device) == 0 and excluded(db) == []


@pytest.mark.parametrize("cancel_all", [False, True])
def test_cancelling_the_last_removal_deletes_an_empty_device(db, cancel_all):
    device = add_device(db, decommissioning=1)
    row = queue(db, device, "remove")

    call(cancel_all_operations) if cancel_all else call(cancel_operation, row)

    assert decommissioning(db, device) is None


def test_cancel_all_includes_retryable_failed_rows(db):
    first, second = add_device(db), add_device(db)
    for device, ip, state in zip((first, first, second), (A, B, C), UNFINISHED):
        queue(db, device, ips=[ip], state=state)

    assert call(cancel_all_operations) == (
        200, {"success": True, "message": "3 operation(s) cancelled."})

    assert set(statuses(db).values()) == {"cancelled"}
    assert excluded(db) == [(first, A, "add", "cancelled"), (first, B, "add", "cancelled"),
                            (second, C, "add", "cancelled")]


def test_clear_stats_keeps_statuses_of_unfinished_rows(db):
    device, other = add_device(db), add_device(db)
    ids = {r["ip_address"]: r["id"] for r in query(db, "SELECT * FROM block_entries")}
    for ip, status in ((A, "pending"), (B, "failed"), (C, "in_progress")):
        for target in (device, other):
            run(db, "INSERT INTO push_statuses (block_entry_id, device_id, status) "
                    "VALUES (?, ?, ?)", (ids[ip], target, status))
    queue(db, device, ips=[A], state=UNFINISHED[0])
    queue(db, device, "remove", [B], UNFINISHED[2])
    queue(db, device, ips=[C], state=("failed", 3, None))
    run(db, "INSERT INTO device_records (device_id, ip, confirmed) VALUES (?, ?, 0)",
        (device, C))
    run(db, "INSERT INTO failed_items (device_id, ip, action, kind, failed_at) "
            "VALUES (?, ?, 'add', 'auth', ?)", (device, C, LATER))
    before = [query(db, f"SELECT * FROM {t}") for t in ("device_records", "failed_items")]

    assert call(clear_stats) == (200, {"success": True})

    assert sorted((r["device_id"], r["block_entry_id"]) for r in
                  query(db, "SELECT * FROM push_statuses")) == [
        (device, ids[A]), (device, ids[B])]
    assert before == [query(db, f"SELECT * FROM {t}")
                      for t in ("device_records", "failed_items")]
