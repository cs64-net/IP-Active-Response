"""Cleanup of finished work (task 26.3; E-14; Requirements 10.1 to 10.4)."""

from contextlib import contextmanager

import pytest

from database import get_db
from services import rules_engine
from tests.engine_fakes import add_device, make_db, query

OLD = "2000-01-01 00:00:00"
NEW = "2999-01-01 00:00:00"


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


def add_row(conn, device_id, name, status, when, next_retry_at=None, attempts=0):
    conn.execute(
        """INSERT INTO operation_queue (operation_id, device_id, action, ip_addresses,
               status, created_at, completed_at, next_retry_at, attempt_count, max_attempts)
           VALUES (?, ?, 'remove', '[]', ?, ?, ?, ?, ?, 3)""",
        (name, device_id, status, OLD if when is None else when, when, next_retry_at, attempts))


def test_e14_only_expired_finished_work_is_purged(db):
    device_id = add_device(db)
    with get_db(db) as conn:
        for status in ("completed", "cancelled", "failed"):
            add_row(conn, device_id, f"old {status}", status, OLD)
            add_row(conn, device_id, f"new {status}", status, NEW)
        add_row(conn, device_id, "old exhausted", "failed", OLD, OLD, attempts=3)
        # Unfinished, however old
        add_row(conn, device_id, "pending", "pending", None)
        add_row(conn, device_id, "in progress", "in_progress", None)
        add_row(conn, device_id, "retryable", "failed", None, OLD, attempts=1)
        # A terminal row without a completion time ages from its creation
        add_row(conn, device_id, "old no completion", "failed", None)
        conn.execute(
            "INSERT INTO device_records (device_id, ip, confirmed) VALUES (?, '192.0.2.1/32', 0)",
            (device_id,))
        conn.executemany(
            """INSERT INTO failed_items (device_id, ip, action, kind, failed_at,
                   resolved_at, dismissed_at) VALUES (?, ?, 'remove', 'auth', ?, ?, ?)""",
            [(device_id, "old resolved", OLD, OLD, None),
             (device_id, "new resolved", OLD, NEW, None),
             (device_id, "active", OLD, None, None),
             (device_id, "dismissed", OLD, None, OLD)])
        conn.executemany(
            "INSERT INTO audit_log (timestamp, event_type, action) VALUES (?, 'block', 'x')",
            [(OLD,), (OLD,), (NEW,)])

    assert rules_engine.cleanup_audit_log(db) == 2

    assert {r["operation_id"] for r in query(db, "SELECT operation_id FROM operation_queue")} == {
        "new completed", "new cancelled", "new failed",
        "pending", "in progress", "retryable"}
    assert {r["ip"] for r in query(db, "SELECT ip FROM failed_items")} == {
        "new resolved", "active", "dismissed"}
    assert len(query(db, "SELECT * FROM device_records")) == 1
    assert query(db, "SELECT timestamp FROM audit_log") == [{"timestamp": NEW}]


def test_e14_deletion_is_split_into_transactions_of_5000(db, monkeypatch):
    device_id = add_device(db)
    with get_db(db) as conn:
        conn.executemany(
            "INSERT INTO audit_log (timestamp, event_type, action) VALUES (?, 'block', 'x')",
            [(OLD,)] * 12001)
        for number in range(5001):
            add_row(conn, device_id, str(number), "completed", OLD)
    real, changes = rules_engine.get_db, []

    @contextmanager
    def counting(path=None):
        with real(path) as conn:
            yield conn
            changes.append(conn.total_changes)

    monkeypatch.setattr(rules_engine, "get_db", counting)

    assert rules_engine.cleanup_audit_log(db) == 12001
    assert max(changes) == 5000 and sum(changes) == 17002
    assert query(db, "SELECT COUNT(*) AS n FROM operation_queue") == [{"n": 0}]
