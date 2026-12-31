"""Device record tables and their seeding when an older database is upgraded.

``schema_a5c30ed.sql`` is the previous version's schema. ``schema_held_model.sql``
is that database after the held-row code migrated it, before ``device_records``.

**Validates: Requirements 2.6, 13.12, 17.1, 19.8**
"""

import json
import sqlite3
from pathlib import Path

import pytest

import database
from database import get_db, init_db
from engine_fakes import query

FIXTURES = Path(__file__).parent / "fixtures"
A5C30ED, HELD = "schema_a5c30ed.sql", "schema_held_model.sql"

LINUX, PFSENSE, CISCO = 1, 2, 3
DEVICES = [(LINUX, "linux", "null_route"), (PFSENSE, "pfsense", "floating_rule"),
           (CISCO, "cisco_ios", None)]


def ip(n):
    return f"203.0.113.{n}/32"


def t(second):
    return f"2025-01-01 00:00:{second:02d}"


def build(tmp_path, schema, statements):
    """Create a database from a fixture schema, add devices and run *statements*."""
    path = str(tmp_path / "old.db")
    conn = sqlite3.connect(path)
    try:
        conn.executescript((FIXTURES / schema).read_text(encoding="utf-8"))
        conn.execute("INSERT INTO app_settings (id) VALUES (1)")
        conn.executemany(
            "INSERT INTO managed_devices (id, hostname, device_type, block_method) "
            "VALUES (?, 'device.invalid', ?, ?)", DEVICES)
        for sql, params in statements:
            conn.execute(sql, params)
        conn.commit()
    finally:
        conn.close()
    return path


def block(n):
    return ("INSERT INTO block_entries (id, ip_address, added_by) VALUES (?, ?, 'tester')",
            (n, ip(n)))


def pushed(n, device_id, status):
    return ("INSERT INTO push_statuses (block_entry_id, device_id, status) VALUES (?, ?, ?)",
            (n, device_id, status))


def row(device_id, action, status, ips, **columns):
    values = {"operation_id": "op", "device_id": device_id, "action": action,
              "status": status, "ip_addresses": json.dumps(ips), **columns}
    return (f"INSERT INTO operation_queue ({', '.join(values)}) "
            f"VALUES ({', '.join('?' * len(values))})", tuple(values.values()))


def records(path):
    return {(r["device_id"], r["ip"]): r["confirmed"]
            for r in query(path, "SELECT * FROM device_records")}


def backlog(path):
    return {(r["device_id"], r["ip_address"])
            for r in query(path, "SELECT * FROM linux_tag_backlog")}


def dump(path):
    conn = sqlite3.connect(path)
    try:
        return list(conn.iterdump())
    finally:
        conn.close()


def test_push_statuses_of_every_state_are_recorded(tmp_path):
    states = ["success", "pending", "in_progress", "failed", "retrying"]
    statements = [block(n) for n in range(1, 6)]
    statements += [pushed(n, CISCO, state) for n, state in enumerate(states, 1)]
    path = build(tmp_path, A5C30ED, statements)

    init_db(path)

    # A failed status may hide an IP that an earlier push applied
    assert records(path) == {(CISCO, ip(n)): int(n == 1) for n in range(1, 6)}
    assert query(path, "SELECT * FROM failed_items") == []


def test_unfinished_failed_and_cancelled_removals_are_recorded(tmp_path):
    statements = [block(1), pushed(1, LINUX, "success")]
    statements += [
        row(LINUX, "remove", "pending", [ip(1), "203.0.113.2"]),
        row(LINUX, "remove", "in_progress", [ip(3)]),
        row(LINUX, "remove", "failed", [ip(4)]),
        row(LINUX, "remove", "cancelled", [ip(5)]),
        row(LINUX, "remove", "completed", [ip(6)], started_at=t(1)),
        row(PFSENSE, "remove", "failed", [ip(4)]),
    ]
    path = build(tmp_path, A5C30ED, statements)

    init_db(path)

    # The removal overrides the success status of IP 1; bare addresses are normalized
    assert records(path) == {**{(LINUX, ip(n)): 0 for n in range(1, 6)}, (PFSENSE, ip(4)): 0}
    # Success records and unfinished or failed removals of Linux devices only
    assert backlog(path) == {(LINUX, ip(n)) for n in range(1, 5)}


def test_add_history_is_recorded_until_a_later_removal_completed(tmp_path):
    def add(n, status="completed", second=10):
        return row(CISCO, "add", status, [ip(n)], created_at=t(1),
                   started_at=t(second), completed_at=t(second))

    def removed(n, second):
        return row(CISCO, "remove", "completed", [ip(n)], created_at=t(2),
                   started_at=t(second), completed_at=t(second))

    path = build(tmp_path, A5C30ED, [
        add(1),  # unblocked, then the removal was dropped from the history
        add(2), removed(2, 20),  # removed afterwards
        add(3, "failed"), removed(3, 20),
        add(4, "failed", second=30), removed(4, 20),  # a retry ran after the removal
        add(5), removed(5, 10),  # same batch, order unknown
        add(6, "cancelled"),
        add(7), removed(7, 20), add(7, second=30),  # blocked again
        block(8), add(8), removed(8, 20),  # listed: the removal may have skipped it
    ])

    init_db(path)

    assert records(path) == {(CISCO, ip(n)): 0 for n in (1, 4, 5, 6, 7, 8)}


def test_pfsense_records_name_both_block_methods(tmp_path):
    path = build(tmp_path, A5C30ED, [
        block(1), pushed(1, PFSENSE, "success"), pushed(1, LINUX, "success")])

    init_db(path)

    assert {r["device_id"]: r["methods"]
            for r in query(path, "SELECT * FROM device_records")} == {
        PFSENSE: '["null_route", "floating_rule"]', LINUX: None}


def test_pfsense_add_history_is_recorded_despite_a_completed_removal(tmp_path):
    path = build(tmp_path, A5C30ED, [
        row(PFSENSE, "add", "completed", [ip(1)], created_at=t(1), completed_at=t(1)),
        row(PFSENSE, "remove", "completed", [ip(1)], created_at=t(2), started_at=t(9)),
    ])

    init_db(path)

    # The removal ran under one block method; the other may still hold the IP
    assert records(path) == {(PFSENSE, ip(1)): 0}


def test_unsafe_and_unreadable_values_are_skipped(tmp_path):
    path = build(tmp_path, A5C30ED, [
        row(CISCO, "remove", "failed", ["0.0.0.0/0", "not-an-ip", 7, ip(1)]),
        row(CISCO, "add", "pending", "not a list"),
    ])

    init_db(path)

    assert records(path) == {(CISCO, ip(1)): 0}


def test_database_written_by_the_held_model(tmp_path):
    statements = [block(n) for n in range(1, 4)]
    statements += [
        ("INSERT INTO push_statuses (block_entry_id, device_id, status, error_message, "
         "exclude_reason) VALUES (1, ?, 'failed', 'login refused', 'auth')", (CISCO,)),
        ("INSERT INTO push_statuses (block_entry_id, device_id, status, exclude_reason) "
         "VALUES (2, ?, 'success', 'capacity')", (CISCO,)),
        pushed(3, LINUX, "pending"),
        # Unblocked before tagging finished
        ("INSERT INTO linux_tag_backlog VALUES (?, ?)", (LINUX, ip(4))),
        row(LINUX, "add", "pending", [ip(3)], held=1),
        row(LINUX, "remove", "pending", [ip(5), ip(6)], held=1,
            pending_ips=json.dumps([ip(6)])),
        # Compaction completed this removal without sending it
        row(CISCO, "add", "completed", [ip(7)], started_at=t(1), completed_at=t(1)),
        row(CISCO, "remove", "completed", [ip(7)], started_at=t(9), superseded_count=1,
            pending_ips="[]"),
    ]
    path = build(tmp_path, HELD, statements)

    init_db(path)

    assert records(path) == {
        (CISCO, ip(1)): 0, (CISCO, ip(2)): 1, (CISCO, ip(7)): 0,
        (LINUX, ip(3)): 0, (LINUX, ip(4)): 0, (LINUX, ip(6)): 0,
    }
    assert backlog(path) == {(LINUX, ip(4)), (LINUX, ip(6))}
    items = query(path, "SELECT device_id, ip, action, kind, message, resolved_at, "
                        "dismissed_at FROM failed_items")
    assert [tuple(i.values()) for i in items] == [
        (CISCO, ip(1), "add", "auth", "login refused", None, None)]
    assert query(path, "SELECT DISTINCT status, failure_kind, error_message "
                       "FROM operation_queue WHERE held = 1") == [
        {"status": "cancelled", "failure_kind": "offline", "error_message": "device offline"}]


@pytest.mark.parametrize("schema", [A5C30ED, HELD])
def test_second_init_db_seeds_nothing(tmp_path, schema):
    path = build(tmp_path, schema, [block(1), pushed(1, LINUX, "success")])
    init_db(path)
    with get_db(path) as conn:
        conn.execute("DELETE FROM device_records")
        conn.execute("UPDATE push_statuses SET status = 'pending'")
    before = dump(path)

    init_db(path)

    assert dump(path) == before


def test_interrupted_seeding_runs_again(tmp_path, monkeypatch):
    path = build(tmp_path, A5C30ED, [block(1), pushed(1, LINUX, "success")])

    def interrupt(value):
        raise RuntimeError("interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(database, "parse_network", interrupt)
        with pytest.raises(RuntimeError):
            init_db(path)
    assert query(path, "SELECT name FROM sqlite_master WHERE name = 'device_records'") == []

    init_db(path)

    assert records(path) == {(LINUX, ip(1)): 1}


def test_new_database_and_device_deletion(tmp_path):
    path = str(tmp_path / "new.db")
    init_db(path)
    assert records(path) == {}
    assert query(path, "SELECT full_resync_interval_hours FROM app_settings") == [
        {"full_resync_interval_hours": 24}]
    with get_db(path) as conn:
        conn.execute("INSERT INTO managed_devices (id, hostname, device_type) "
                     "VALUES (1, 'device.invalid', 'linux')")
        conn.execute("INSERT INTO device_records (device_id, ip) VALUES (1, ?)", (ip(1),))
        conn.execute("INSERT INTO failed_items (device_id, ip, action, kind) "
                     "VALUES (1, ?, 'add', 'auth')", (ip(1),))
        conn.execute("DELETE FROM managed_devices WHERE id = 1")
    assert records(path) == {}
    assert query(path, "SELECT * FROM failed_items") == []
