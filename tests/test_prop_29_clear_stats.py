"""Property 29: Clear Stats keeps unfinished statuses.

**Validates: Requirements 16.14**
"""
import json
import tempfile
from pathlib import Path

import pytest
from flask import Flask
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from database import get_db
from routes.dashboard_routes import clear_stats
from tests.engine_fakes import add_device, make_db, query

IPS = ("203.0.113.1/32", "203.0.113.2/32", "198.51.100.0/24", "2001:db8::1/128")
STATUSES = ("pending", "in_progress", "success", "failed", "retrying")
# (status, attempt_count, next_retry_at); the first three are unfinished
ROWS = {
    "pending": ("pending", 0, None),
    "in_progress": ("in_progress", 0, None),
    "retryable": ("failed", 1, "2099-01-01 00:00:00"),
    "exhausted": ("failed", 3, None),
    "completed": ("completed", 0, None),
    "cancelled": ("cancelled", 0, None),
}
UNFINISHED = ("pending", "in_progress", "retryable")

some_ips = st.lists(st.sampled_from(IPS), min_size=1, max_size=3, unique=True)
rows = st.tuples(st.integers(0, 1), st.sampled_from(("add", "remove")), some_ips,
                 st.none() | st.lists(st.sampled_from(IPS), max_size=2, unique=True),
                 st.sampled_from(sorted(ROWS)))
pairs = st.tuples(st.integers(0, 1), st.sampled_from(IPS))


def snapshot(db):
    return [query(db, f"SELECT * FROM {table} ORDER BY 1, 2, 3")
            for table in ("device_records", "failed_items", "operation_queue")]


def statuses(db):
    return {(r["device_id"], r["ip_address"]): r["status"] for r in query(
        db, """SELECT p.device_id, b.ip_address, p.status FROM push_statuses p
               JOIN block_entries b ON b.id = p.block_entry_id""")}


def check(db, shown, queue, records, failed):
    ids = [add_device(db), add_device(db, "cisco_ios")]
    covered = set()
    with get_db(db) as conn:
        entries = {ip: conn.execute(
            "INSERT INTO block_entries (ip_address, added_by) VALUES (?, 't')",
            (ip,)).lastrowid for ip in IPS}
        for (device, ip), status in shown.items():
            conn.execute(
                "INSERT INTO push_statuses (block_entry_id, device_id, status) VALUES (?, ?, ?)",
                (entries[ip], ids[device], status))
        for device, action, ips, remaining, name in queue:
            status, attempts, next_retry = ROWS[name]
            conn.execute(
                """INSERT INTO operation_queue (operation_id, device_id, action, ip_addresses,
                       pending_ips, status, attempt_count, max_attempts, next_retry_at)
                   VALUES ('op', ?, ?, ?, ?, ?, ?, 3, ?)""",
                (ids[device], action, json.dumps(ips),
                 None if remaining is None else json.dumps(remaining),
                 status, attempts, next_retry))
            if name in UNFINISHED:
                covered |= {(ids[device], ip) for ip in (ips if remaining is None else remaining)}
        conn.executemany("INSERT INTO device_records (device_id, ip) VALUES (?, ?)",
                         [(ids[d], ip) for d, ip in records])
        conn.executemany(
            "INSERT INTO failed_items (device_id, ip, action, kind) VALUES (?, ?, 'add', 'auth')",
            [(ids[d], ip) for d, ip in failed])
    before, others = statuses(db), snapshot(db)

    with Flask(__name__).test_request_context():
        assert clear_stats.__wrapped__().get_json() == {"success": True}

    assert statuses(db) == {key: status for key, status in before.items()
                            if key in covered or status not in ("pending", "in_progress",
                                                                "failed")}
    assert snapshot(db) == others


# Feature: engine-scale-review, Property 29: Clear Stats keeps unfinished statuses
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(shown=st.dictionaries(pairs, st.sampled_from(STATUSES), max_size=8),
       queue=st.lists(rows, max_size=5), records=st.sets(pairs), failed=st.sets(pairs))
def test_property_29_clear_stats_keeps_unfinished_statuses(shown, queue, records, failed):
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder, \
            pytest.MonkeyPatch.context() as monkeypatch:
        check(make_db(Path(folder), monkeypatch), shown, queue, records, failed)
