"""Per-chunk filtering and checkpoints.

**Validates: Requirements 2.8, 3.3, 4.1, 4.2, 6.1, 6.8, 7.4**
"""

import json
import sqlite3

import pytest

from database import get_db
from engine_fakes import FakeFleet, add_device, make_db, query
from services import push_orchestrator
from services.push_orchestrator import PushOrchestrator
from services.rules_engine import RulesEngine

WAIT = 10
IPS = [f"10.{n // 250}.{n % 250}.1/32" for n in range(1200)]


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


@pytest.fixture
def fleet(monkeypatch):
    fleet = FakeFleet().install(monkeypatch)
    yield fleet
    for device in list(fleet._devices.values()):
        device.release()


def run(db, sql, params=()):
    with get_db(db) as conn:
        conn.execute(sql, params)


def legacy_row(db, device_id, ips, action="add", source="api", listed=None):
    """A row as the previous version left it: any size, no recorded progress."""
    with get_db(db) as conn:
        for ip in (ips if listed is None else listed):
            conn.execute("INSERT OR IGNORE INTO block_entries (ip_address, added_by) "
                         "VALUES (?, 't')", (ip,))
            conn.execute(
                "INSERT OR IGNORE INTO push_statuses (block_entry_id, device_id, status) "
                "SELECT id, ?, 'pending' FROM block_entries WHERE ip_address = ?",
                (device_id, ip))
        return conn.execute(
            "INSERT INTO operation_queue (operation_id, device_id, action, ip_addresses, "
            "source) VALUES ('op', ?, ?, ?, ?)",
            (device_id, action, json.dumps(ips), source)).lastrowid


def row(db, row_id):
    [found] = query(db, "SELECT status, pending_ips, remaining_count "
                        "FROM operation_queue WHERE id = ?", (row_id,))
    found["pending_ips"] = json.loads(found["pending_ips"] or "null")
    return found


def statuses(db):
    return {r["status"]: r["n"] for r in query(
        db, "SELECT status, COUNT(*) AS n FROM push_statuses GROUP BY status")}


def dispatch(db):
    orchestrator = PushOrchestrator(db)
    orchestrator.process_pending_operations()
    assert orchestrator.wait_idle(WAIT)


def retry_now(db):
    run(db, "UPDATE operation_queue SET next_retry_at = '2000-01-01 00:00:00'")


def on_call(monkeypatch, device, number, action):
    """Run *action* while the device call with this number is in progress."""
    real = device.apply

    def apply(verb, ips):
        result = real(verb, ips)
        if len(device.calls) == number:
            action()
        return result

    monkeypatch.setattr(device, "apply", apply)


def test_e04_status_updates_grow_with_chunks_not_ips(db, fleet, monkeypatch):
    device_id = add_device(db)
    row_id = legacy_row(db, device_id, IPS)
    updates = []
    real_connect = sqlite3.connect

    def traced(*args, **kwargs):
        conn = real_connect(*args, **kwargs)
        conn.set_trace_callback(
            lambda sql: sql.lstrip().startswith("UPDATE push_statuses")
            and updates.append(sql))
        return conn

    monkeypatch.setattr(sqlite3, "connect", traced)
    dispatch(db)

    assert [len(ips) for _, ips in fleet.device(device_id).calls] == [500, 500, 200]
    # in_progress and success for each of the three chunks
    assert len(updates) == 6
    assert statuses(db) == {"success": 1200}
    assert row(db, row_id) == {"status": "completed", "pending_ips": [],
                               "remaining_count": 0}


def test_e20_retry_sends_only_the_failed_ips(db, fleet):
    device_id = add_device(db)
    device = fleet.device(device_id)
    device.fail_ips = {IPS[3]: "rejected", IPS[700]: "rejected"}
    row_id = legacy_row(db, device_id, IPS[:800])

    dispatch(db)
    assert row(db, row_id) == {"status": "failed", "pending_ips": [IPS[3], IPS[700]],
                               "remaining_count": 2}
    assert statuses(db) == {"success": 798, "failed": 2}

    device.fail_ips = {}
    device.calls.clear()
    retry_now(db)
    dispatch(db)

    assert device.calls == [("add", [IPS[3], IPS[700]])]
    assert row(db, row_id)["status"] == "completed"


def test_e20_an_error_keeps_the_chunks_already_confirmed(db, fleet, monkeypatch):
    device_id = add_device(db)
    device = fleet.device(device_id)
    row_id = legacy_row(db, device_id, IPS)
    on_call(monkeypatch, device, 1, lambda: device.raise_next(RuntimeError("boom")))

    dispatch(db)

    assert len(device.calls) == 2  # the third chunk is not tried
    assert row(db, row_id)["pending_ips"] == IPS[500:]
    assert statuses(db) == {"success": 500, "failed": 700}


def test_restart_resumes_from_pending_ips(db, fleet):
    device_id = add_device(db)
    row_id = legacy_row(db, device_id, IPS[:3])
    run(db, "UPDATE operation_queue SET status = 'in_progress', pending_ips = ?",
        (json.dumps([IPS[2]]),))
    PushOrchestrator(db).reset_in_progress()

    dispatch(db)

    assert fleet.device(device_id).calls == [("add", [IPS[2]])]
    assert row(db, row_id)["status"] == "completed"


def test_row_with_nothing_left_completes_without_a_device_call(db, fleet):
    device_id = add_device(db)
    unlisted = legacy_row(db, device_id, IPS[:2], listed=[])
    finished = legacy_row(db, device_id, IPS[2:3])
    run(db, "UPDATE operation_queue SET pending_ips = '[]' WHERE id = ?", (finished,))

    dispatch(db)

    assert fleet.device(device_id).calls == []
    assert row(db, unlisted) == {"status": "completed", "pending_ips": [],
                                 "remaining_count": 0}
    assert row(db, finished)["status"] == "completed"


def test_e03_ip_unblocked_between_chunks_is_not_added(db, fleet, monkeypatch):
    device_id = add_device(db)
    device = fleet.device(device_id)
    row_id = legacy_row(db, device_id, IPS[:600])
    on_call(monkeypatch, device, 1,
            lambda: run(db, "DELETE FROM block_entries WHERE ip_address = ?", (IPS[550],)))

    dispatch(db)

    assert IPS[550] not in device.calls[1][1] and len(device.calls[1][1]) == 99
    assert row(db, row_id)["status"] == "completed"


@pytest.mark.parametrize("source", ["api", "decommission"])
def test_e22_remove_skips_listed_ips_except_for_decommission(db, fleet, monkeypatch, source):
    device_id = add_device(db)
    device = fleet.device(device_id)
    monkeypatch.setattr(PushOrchestrator, "_maybe_delete_device_after_cleanup",
                        lambda *args: None)
    device.present = set(IPS[:2])
    # IPS[0] was blocked again, stored without the prefix
    legacy_row(db, device_id, IPS[:2], action="remove", source=source,
               listed=[IPS[0].split("/")[0]])

    dispatch(db)

    assert device.present == ({IPS[0]} if source == "api" else set())


def test_cancel_stops_the_remaining_chunks(db, fleet, monkeypatch):
    device_id = add_device(db)
    device = fleet.device(device_id)
    row_id = legacy_row(db, device_id, IPS)
    on_call(monkeypatch, device, 1,
            lambda: run(db, "UPDATE operation_queue SET status = 'cancelled'"))

    dispatch(db)

    assert len(device.calls) == 1
    assert row(db, row_id)["status"] == "cancelled"
    assert statuses(db) == {"success": 500, "pending": 700}


def test_cancelled_decommission_keeps_the_device(db, fleet, monkeypatch):
    device_id = add_device(db)
    device = fleet.device(device_id)
    legacy_row(db, device_id, IPS[:600], action="remove", source="decommission")
    on_call(monkeypatch, device, 1,
            lambda: run(db, "UPDATE operation_queue SET status = 'cancelled'"))

    dispatch(db)

    assert query(db, "SELECT id FROM managed_devices") == [{"id": device_id}]


def test_one_client_serves_all_chunks(db, fleet, monkeypatch):
    built = []
    device_id = add_device(db)
    legacy_row(db, device_id, IPS)
    monkeypatch.setitem(push_orchestrator.CLIENT_REGISTRY, "linux",
                        lambda device: built.append(1) or fleet.client(device))

    dispatch(db)

    assert len(built) == 1 and len(fleet.device(device_id).calls) == 3


def test_full_cloud_device_is_not_called_for_the_rest(db, fleet):
    device_id = add_device(db, device_type="oci_nsg")
    device = fleet.device(device_id)
    device.fail_ips = {ip: "full" for ip in IPS[:120]}
    row_id = legacy_row(db, device_id, IPS[:120])

    dispatch(db)

    assert len(device.calls) == 1
    assert row(db, row_id)["pending_ips"] == IPS[:120]
    assert statuses(db) == {"failed": 120}


def test_e07_operation_status_with_more_ips_than_sql_variables(db, monkeypatch):
    device_id = add_device(db)
    legacy_row(db, device_id, IPS)
    real_connect = sqlite3.connect

    def limited(*args, **kwargs):
        conn = real_connect(*args, **kwargs)
        conn.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, 999)
        return conn

    monkeypatch.setattr(sqlite3, "connect", limited)

    [device] = RulesEngine(db).get_operation_status("op")["devices"]

    assert len(device["push_statuses"]) == 1200
