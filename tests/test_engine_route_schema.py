"""The route ownership migration, run on a database with the a5c30ed schema.

**Validates: Requirements 2.6, 19.9**
"""

import sqlite3
from pathlib import Path

import pytest
from flask import Flask

from config import Config
from database import get_db, init_db
from engine_fakes import query
from routes.dashboard_routes import clear_stats
from services.rules_engine import RulesEngine, cleanup_audit_log

SCHEMA_A5C30ED = Path(__file__).parent / "fixtures" / "schema_a5c30ed.sql"

LINUX_A, LINUX_B, PFSENSE = 1, 2, 3
IPS = {1: "203.0.113.1/32", 2: "203.0.113.2/32", 3: "2001:db8::3/128", 4: "203.0.113.4/32"}
# (block_entry_id, device_id, status)
STATUSES = [
    (1, LINUX_A, "success"), (2, LINUX_A, "success"), (3, LINUX_A, "failed"),
    (4, LINUX_A, "pending"), (1, LINUX_B, "in_progress"), (3, LINUX_B, "success"),
    (4, LINUX_B, "retrying"), (1, PFSENSE, "success"),
]
BACKLOG = [(LINUX_A, IPS[1]), (LINUX_A, IPS[2]), (LINUX_B, IPS[3])]


def backlog(path):
    return [(r["device_id"], r["ip_address"]) for r in query(
        path, "SELECT device_id, ip_address FROM linux_tag_backlog "
              "ORDER BY device_id, ip_address")]


@pytest.fixture
def upgraded(tmp_path, monkeypatch):
    path = str(tmp_path / "old.db")
    monkeypatch.setattr(Config, "DATABASE_PATH", path)
    conn = sqlite3.connect(path)
    try:
        conn.executescript(SCHEMA_A5C30ED.read_text(encoding="utf-8"))
        conn.execute("INSERT INTO app_settings (id) VALUES (1)")
        conn.executemany(
            "INSERT INTO managed_devices (id, hostname, device_type) VALUES (?, ?, ?)",
            [(LINUX_A, "a.invalid", "linux"), (LINUX_B, "b.invalid", "linux"),
             (PFSENSE, "c.invalid", "pfsense")])
        conn.executemany(
            "INSERT INTO block_entries (id, ip_address, added_by) VALUES (?, ?, 'tester')",
            IPS.items())
        conn.executemany(
            "INSERT INTO push_statuses (block_entry_id, device_id, status) VALUES (?, ?, ?)",
            STATUSES)
        conn.commit()
    finally:
        conn.close()
    init_db(path)
    return path


def test_e52_upgrade_records_successful_linux_routes(upgraded):
    assert backlog(upgraded) == BACKLOG
    for table, column in (("push_statuses", "note"), ("operation_queue", "ip_notes")):
        assert column in {r["name"] for r in query(upgraded, f"PRAGMA table_info({table})")}


def test_second_init_db_adds_no_backlog_rows(upgraded):
    with get_db(upgraded) as conn:
        conn.execute("UPDATE push_statuses SET status = 'success'")
        conn.execute("DELETE FROM linux_tag_backlog WHERE device_id = ?", (LINUX_B,))

    init_db(upgraded)

    assert backlog(upgraded) == [row for row in BACKLOG if row[0] == LINUX_A]


def test_new_database_gets_an_empty_backlog(tmp_path):
    path = str(tmp_path / "new.db")
    init_db(path)
    assert backlog(path) == []


def test_unblock_clear_stats_and_cleanup_leave_the_backlog(upgraded):
    result = RulesEngine(upgraded).process_unblock(list(IPS.values()), "tester")
    assert sorted(result["ips_removed"]) == sorted(IPS.values())
    assert backlog(upgraded) == BACKLOG

    with Flask(__name__).app_context():
        assert clear_stats.__wrapped__().get_json() == {"success": True}
    assert backlog(upgraded) == BACKLOG

    with get_db(upgraded) as conn:
        conn.execute("INSERT INTO audit_log (timestamp, event_type, action) "
                     "VALUES ('2000-01-01 00:00:00', 'block', 'old')")
    assert cleanup_audit_log(upgraded) >= 1
    assert backlog(upgraded) == BACKLOG


def test_deleting_a_device_deletes_its_backlog(upgraded):
    with get_db(upgraded) as conn:
        conn.execute("DELETE FROM managed_devices WHERE id = ?", (LINUX_A,))
    assert backlog(upgraded) == [row for row in BACKLOG if row[0] != LINUX_A]
