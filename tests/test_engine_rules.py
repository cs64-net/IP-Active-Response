"""RulesEngine queues through op_queue, in the transaction that changes the blocklist.

**Validates: Requirements 3.2, 4.1, 6.2, 7.4, 15.1, 15.6, 15.7**
"""

import json
import sqlite3
from itertools import groupby

import pytest

from database import get_db
from engine_fakes import add_device, make_db, query
from services.rules_engine import RulesEngine

IP = "203.0.113.5/32"
IP2 = "203.0.113.6/32"


@pytest.fixture
def db_path(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


@pytest.fixture
def engine(db_path):
    return RulesEngine(db_path=db_path)


def make_ips(count):
    return [f"10.{i // 65536}.{i // 256 % 256}.{i % 256}/32" for i in range(count)]


def execute(db_path, sql, params=()):
    with get_db(db_path) as conn:
        conn.execute(sql, params)


def rows(db_path, device_id, action="add"):
    return query(db_path, "SELECT * FROM operation_queue WHERE device_id = ? "
                          "AND action = ? ORDER BY id", (device_id, action))


def queued(db_path, device_id, action="add"):
    return [ip for row in rows(db_path, device_id, action)
            for ip in json.loads(row["ip_addresses"])]


def listed(db_path):
    return {r["ip_address"] for r in query(db_path, "SELECT ip_address FROM block_entries")}


def record(db_path, device_id, *ips):
    """Records as a dispatched add leaves them."""
    for ip in ips:
        execute(db_path, "INSERT INTO device_records (device_id, ip, confirmed) "
                         "VALUES (?, ?, 1)", (device_id, ip))


def break_queue(db_path, device_id):
    """Make the database reject queue rows for one device."""
    execute(db_path, f"""CREATE TRIGGER break_queue BEFORE INSERT ON operation_queue
                         WHEN NEW.device_id = {int(device_id)}
                         BEGIN SELECT RAISE(ABORT, 'queue unavailable'); END""")


# ── One transaction ──────────────────────────────────────────────────────

def test_block_rolls_back_when_enqueue_fails(db_path, engine):
    add_device(db_path)
    break_queue(db_path, add_device(db_path, hostname="other.invalid"))

    with pytest.raises(sqlite3.IntegrityError):
        engine.process_block([IP], "tester")

    assert listed(db_path) == set()
    for table in ("operation_queue", "push_statuses", "audit_log"):
        assert query(db_path, f"SELECT * FROM {table}") == [], table


def test_e03_unblock_rolls_back_when_enqueue_fails(db_path, engine):
    device_id = add_device(db_path)
    engine.process_block([IP], "tester")
    break_queue(db_path, device_id)

    with pytest.raises(sqlite3.IntegrityError):
        engine.process_unblock([IP], "tester")

    assert listed(db_path) == {IP}
    assert len(query(db_path, "SELECT * FROM push_statuses")) == 1
    assert rows(db_path, device_id, "remove") == []


def test_decommission_rolls_back_when_enqueue_fails(db_path, engine):
    device_id = add_device(db_path)
    engine.process_block([IP], "tester")
    record(db_path, device_id, IP)
    break_queue(db_path, device_id)

    with pytest.raises(sqlite3.IntegrityError):
        engine.decommission_device(device_id)

    assert [r["status"] for r in rows(db_path, device_id)] == ["pending"]
    assert query(db_path, "SELECT decommissioning FROM managed_devices") == [
        {"decommissioning": 0}]


# ── Chunks, retry limit and database work ────────────────────────────────

def test_e07_e13_every_path_queues_chunks_with_the_configured_limit(db_path, engine):
    execute(db_path, "UPDATE app_settings SET max_retry_attempts = 7")
    device_id = add_device(db_path)
    ips = make_ips(501)

    engine.process_block(ips, "tester")
    engine.process_unblock(ips, "tester")
    engine.process_block(ips, "tester")
    execute(db_path, "DELETE FROM operation_queue")

    added = add_device(db_path, hostname="new.invalid")
    engine.onboard_device(added)
    record(db_path, device_id, *ips)
    engine.decommission_device(device_id)
    engine.process_unblock(ips, "tester")

    for target, action, source in ((added, "add", "onboarding"),
                                   (device_id, "remove", "decommission"),
                                   (added, "remove", "api")):
        found = [r for r in rows(db_path, target, action) if r["source"] == source]
        assert [r["ip_count"] for r in found] == [500, 1], (action, source)
        assert {r["max_attempts"] for r in found} == {7}


def test_e06_block_statements_do_not_grow_with_devices_times_ips(db_path, engine, monkeypatch):
    for number in range(4):
        add_device(db_path, hostname=f"d{number}.invalid")
    statements = []
    connect = sqlite3.connect

    def traced(*args, **kwargs):
        conn = connect(*args, **kwargs)
        conn.set_trace_callback(statements.append)
        return conn

    monkeypatch.setattr(sqlite3, "connect", traced)

    def count(call, ips):
        statements.clear()
        call(ips, "tester")
        # Trigger lines are comments. A cascading delete repeats its statement
        # once per row, so consecutive repeats are one statement
        return len([s for s, _ in groupby(statements) if not s.startswith("--")])

    ips = make_ips(400)
    assert count(engine.process_block, ips[:10]) == count(engine.process_block, ips[10:])
    assert count(engine.process_unblock, ips[:10]) == count(engine.process_unblock, ips[10:])


# ── Sync and onboarding ──────────────────────────────────────────────────

def set_row(db_path, status, attempts=0, next_retry_at=None):
    execute(db_path, "UPDATE operation_queue SET status = ?, attempt_count = ?, "
                     "next_retry_at = ?", (status, attempts, next_retry_at))


@pytest.mark.parametrize("status, attempts, next_retry_at, covered", [
    ("pending", 0, None, True),
    ("in_progress", 0, None, True),
    ("failed", 1, "2030-01-01 00:00:00", True),
    ("failed", 3, None, False),   # attempts used up
    ("failed", 0, None, False),   # authentication or configuration failure
    ("completed", 0, None, False),
    ("cancelled", 0, None, False),
])
def test_e41_sync_queues_only_uncovered_ips(db_path, engine, status, attempts,
                                            next_retry_at, covered):
    device_id = add_device(db_path)
    engine.process_block([IP], "tester")
    set_row(db_path, status, attempts, next_retry_at)
    execute(db_path, "INSERT INTO block_entries (ip_address, added_by) VALUES (?, 't')", (IP2,))

    engine.onboard_device(device_id)

    new = [r for r in rows(db_path, device_id) if r["source"] == "onboarding"]
    assert [json.loads(r["ip_addresses"]) for r in new] == [[IP2] if covered else [IP, IP2]]


def test_sync_covers_only_the_unsent_ips_of_a_checkpointed_row(db_path, engine):
    device_id = add_device(db_path)
    engine.process_block([IP, IP2], "tester")
    execute(db_path, "UPDATE operation_queue SET pending_ips = ?", (json.dumps([IP2]),))

    engine.onboard_device(device_id)

    assert queued(db_path, device_id) == [IP, IP2, IP]


def test_onboarding_an_empty_blocklist_queues_nothing(db_path, engine):
    device_id = add_device(db_path)

    assert engine.onboard_device(device_id)

    assert query(db_path, "SELECT * FROM operation_queue") == []
    assert query(db_path, "SELECT * FROM audit_log") == []


def test_block_and_unblock_of_nothing_queue_nothing(db_path, engine):
    add_device(db_path)

    assert engine.process_block([], "tester")["ips_added"] == []
    assert engine.process_unblock([IP], "tester")["ips_removed"] == []

    assert query(db_path, "SELECT * FROM operation_queue") == []


# ── Decommission ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("status, attempts, next_retry_at, expected", [
    ("pending", 0, None, "cancelled"),
    ("in_progress", 0, None, "cancelled"),
    ("failed", 1, "2030-01-01 00:00:00", "cancelled"),
    ("failed", 3, None, "failed"),
    ("completed", 0, None, "completed"),
])
def test_e23_decommission_cancels_unfinished_adds(db_path, engine, status, attempts,
                                                  next_retry_at, expected):
    device_id = add_device(db_path)
    engine.process_block([IP], "tester")
    set_row(db_path, status, attempts, next_retry_at)
    record(db_path, device_id, IP)

    engine.decommission_device(device_id)

    assert [r["status"] for r in rows(db_path, device_id)] == [expected]
    assert queued(db_path, device_id, "remove") == [IP]
    assert query(db_path, "SELECT decommissioning FROM managed_devices") == [
        {"decommissioning": 1}]
    assert query(db_path, "SELECT * FROM failed_items") == []


def test_e23_block_and_onboard_skip_a_decommissioning_device(db_path, engine):
    leaving = add_device(db_path)
    staying = add_device(db_path, hostname="other.invalid")
    engine.process_block([IP], "tester")
    record(db_path, leaving, IP)
    engine.decommission_device(leaving)

    engine.process_block([IP2], "tester")
    engine.onboard_device(leaving)

    assert queued(db_path, leaving) == [IP]
    assert queued(db_path, staying) == [IP, IP2]
    assert [r["device_id"] for r in query(
        db_path, "SELECT ps.device_id FROM push_statuses ps JOIN block_entries be "
                 "ON be.id = ps.block_entry_id WHERE be.ip_address = ?", (IP2,))] == [staying]

    # A rule already on the device is still removed by an unblock
    engine.process_unblock([IP], "tester")
    assert [r["source"] for r in rows(db_path, leaving, "remove")] == ["decommission", "api"]


def test_decommission_with_an_empty_blocklist_deletes_the_device(db_path, engine):
    device_id = add_device(db_path)

    engine.decommission_device(device_id)

    for table in ("managed_devices", "operation_queue", "push_statuses"):
        assert query(db_path, f"SELECT * FROM {table}") == [], table
