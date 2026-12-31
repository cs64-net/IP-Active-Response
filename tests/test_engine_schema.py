"""The additive engine migration, run on a database with the a5c30ed schema.

**Validates: Requirements 2.6, 2.7, 6.7**
"""

import sqlite3
from pathlib import Path

import pytest

from database import ENGINE_COLUMNS, init_db

SCHEMA_A5C30ED = Path(__file__).parent / "fixtures" / "schema_a5c30ed.sql"

# (operation_id, device_id, action, ips, status, attempts, next_retry_at, error, source)
LATER = "2030-01-01 00:00:00"
OPERATIONS = [
    ("done", 1, "add", '["a", "b"]', "completed", 0, None, None, "api"),
    ("waiting", 1, "add", '["a"]', "pending", 0, None, None, "api"),
    ("running", 1, "add", '["a", "b", "c"]', "in_progress", 0, None, None, "api"),
    ("retrying", 1, "add", '["a"]', "failed", 1, LATER, "Authentication failed", "api"),
    ("auth", 1, "add", '["a"]', "failed", 0, None, "Authentication failed", "api"),
    ("config", 1, "add", '["a"]', "failed", 0, None, "Invalid config: no list", "api"),
    ("capacity", 1, "add", '["a"]', "failed", 0, None, "Capacity limit reached", "api"),
    ("exhausted", 1, "remove", '["a"]', "failed", 3, LATER, "timed out", "api"),
    ("no-message", 1, "add", '["a"]', "failed", 3, None, None, "api"),
    ("cleanup", 2, "remove", '["a"]', "failed", 3, None, "boom", "decommission"),
    ("kept", 3, "remove", '["a"]', "cancelled", 0, None, None, "decommission"),
]


def rows(path, sql):
    conn = sqlite3.connect(path)
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


@pytest.fixture
def upgraded(tmp_path):
    path = str(tmp_path / "old.db")
    conn = sqlite3.connect(path)
    try:
        conn.executescript(SCHEMA_A5C30ED.read_text(encoding="utf-8"))
        conn.execute("INSERT INTO app_settings (id) VALUES (1)")
        conn.executemany(
            "INSERT INTO managed_devices (id, hostname, device_type) VALUES (?, ?, 'linux')",
            [(1, "a.invalid"), (2, "b.invalid"), (3, "c.invalid")])
        conn.executemany(
            "INSERT INTO operation_queue (operation_id, device_id, action, ip_addresses, "
            "status, attempt_count, next_retry_at, error_message, source) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", OPERATIONS)
        conn.commit()
    finally:
        conn.close()
    init_db(path)
    return path


def test_columns_and_indexes_are_added(upgraded):
    for table, column, _ in ENGINE_COLUMNS:
        assert column in {r[1] for r in rows(upgraded, f"PRAGMA table_info({table})")}, column
    for index, columns in (
            ("idx_push_statuses_device_status", ["device_id", "status"]),
            ("idx_opq_dispatch", ["status", "held", "next_retry_at"]),
            ("idx_opq_device_status", ["device_id", "status"])):
        assert [r[2] for r in rows(upgraded, f"PRAGMA index_info({index})")] == columns


def test_existing_rows_are_filled(upgraded):
    filled = {r[0]: r[1:] for r in rows(
        upgraded, "SELECT operation_id, ip_count, remaining_count, failure_kind, "
                  "held, superseded_count, pending_ips FROM operation_queue")}
    assert filled["done"][:2] == (2, 0)
    assert filled["running"][:2] == (3, 3)
    assert {name: values[2] for name, values in filled.items()} == {
        "done": None, "waiting": None, "running": None, "retrying": None,
        "auth": "auth", "config": "config", "capacity": "capacity",
        "exhausted": "rejected", "no-message": "rejected", "cleanup": "rejected",
        "kept": None,
    }
    assert all(values[3:] == (0, 0, None) for values in filled.values())
    assert rows(upgraded, "SELECT id, decommissioning FROM managed_devices ORDER BY id") == [
        (1, 0), (2, 1), (3, 0)]
    assert rows(upgraded, "SELECT offline_max_check_interval, full_resync_after_offline_hours, "
                          "status_summary_threshold FROM app_settings") == [(3600, 24, 20)]


def test_second_init_db_changes_nothing(upgraded):
    def dump():
        conn = sqlite3.connect(upgraded)
        try:
            return list(conn.iterdump())
        finally:
            conn.close()

    conn = sqlite3.connect(upgraded)
    try:
        conn.execute("UPDATE managed_devices SET decommissioning = 0 WHERE id = 2")
        conn.commit()
    finally:
        conn.close()
    before = dump()

    init_db(upgraded)

    assert dump() == before
