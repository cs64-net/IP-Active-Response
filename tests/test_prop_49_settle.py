"""Property 49: State is read before removals are queued.

**Validates: Requirements 28.8, 28.9, 28.10**

The changes "during the read" are made after the device has answered and before
the engine applies the answer.
"""
import json
import tempfile
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from database import get_db
from services import device_records, manual_retry, push_orchestrator, recovery, seed_cleanup
from services.reconciliation_engine import ReconciliationEngine
from tests.clock_fake import FakeClock
from tests.engine_fakes import add_device, make_db, query
from tests.fake_routes import FakeLinux, Route

IPS = ("203.0.113.1/32", "203.0.113.2/32", "198.51.100.0/24", "2001:db8::1/128",
       "2001:db8:5::/48")
# What happens to the record of an IP while the device is read
CHANGES = (None, None, "written", "blocked", "in_progress")
# ip -> (on the device, seeded, change)
RECORDS = st.dictionaries(
    st.sampled_from(IPS),
    st.tuples(st.booleans(), st.booleans(), st.sampled_from(CHANGES)),
    min_size=1)
PATHS = ("sweep", "recovery", "retry")


def setup(db, path, records):
    device_id = add_device(db, recovery_pending=int(path == "recovery"))
    with get_db(db) as conn:
        conn.executemany(
            "INSERT INTO device_records (device_id, ip, confirmed, seeded) VALUES (?, ?, 1, ?)",
            [(device_id, ip, int(seeded)) for ip, (_, seeded, _) in records.items()])
        if path == "retry":
            conn.executemany(
                """INSERT INTO failed_items (device_id, ip, action, kind)
                   VALUES (?, ?, 'remove', 'auth')""",
                [(device_id, ip) for ip in records])
    return device_id


def change_during_read(db, device_id, records):
    with get_db(db) as conn:
        for ip, (_, _, change) in records.items():
            if change == "written":
                device_records.unconfirm(conn, device_id, [ip])
            elif change == "blocked":
                conn.execute("INSERT INTO block_entries (ip_address, added_by) VALUES (?, 't')",
                             (ip,))
            elif change == "in_progress":
                conn.execute(
                    """INSERT INTO operation_queue (operation_id, device_id, action,
                           ip_addresses, status) VALUES ('running', ?, 'remove', ?, 'in_progress')""",
                    (device_id, json.dumps([ip])))


def check(db, monkeypatch, path, records):
    FakeClock().install(monkeypatch)
    device = FakeLinux(*[Route(ip, proto="201") for ip, (there, _, _) in records.items() if there])
    client = device.install(monkeypatch)
    monkeypatch.setitem(push_orchestrator.CLIENT_REGISTRY, "linux", lambda d: client)
    monkeypatch.setattr(ReconciliationEngine, "get_actual_state",
                        lambda self, d: client.get_route_table())
    device_id = setup(db, path, records)
    read = seed_cleanup._read_state
    reads = []

    def read_then_change(row, factory):
        found = read(row, factory)
        if not reads:
            change_during_read(db, device_id, records)
        reads.append(1)
        return found
    monkeypatch.setattr(seed_cleanup, "_read_state", read_then_change)

    if path == "sweep":
        ReconciliationEngine(db).run_reconciliation()
    elif path == "recovery":
        recovery.run(db)
    else:
        manual_retry.retry(db, "analyst", "device", device_id=device_id)

    assert reads and device.changes() == []
    absent = {ip for ip, (there, _, change) in records.items() if not there and change is None}
    left = {r["ip"] for r in query(db, "SELECT ip FROM device_records")}
    assert left == set(records) - absent  # 28.10: busy or changed records are kept

    queued = [ip for r in query(db, "SELECT * FROM operation_queue WHERE status = 'pending'")
              for ip in json.loads(r["ip_addresses"]) if r["action"] == "remove"]
    assert not set(queued) & absent
    # What the read found, and nothing else touched, is queued for removal
    assert {ip for ip, (there, _, change) in records.items()
            if there and change is None} <= set(queued)

    audit = query(db, "SELECT * FROM audit_log WHERE action = 'absent removals settled'")
    assert [(a["device_id"], json.loads(a["details"])["ip_count"]) for a in audit] == (
        [(device_id, len(absent))] if absent else [])
    # An IP blocked during the read may get an add; a removal gets no push status
    statuses = query(db, "SELECT b.ip_address FROM push_statuses p "
                         "JOIN block_entries b ON b.id = p.block_entry_id")
    assert {s["ip_address"] for s in statuses} <= {
        ip for ip, (_, _, change) in records.items() if change == "blocked"}
    for item in query(db, "SELECT * FROM failed_items"):  # none new, absent ones resolved
        assert path == "retry" and (item["ip"] not in absent or item["resolved_at"])


# Feature: engine-scale-review, Property 49: State is read before removals are queued
@pytest.mark.parametrize("path", PATHS)
@settings(max_examples=100, deadline=None,
          suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture])
@given(records=RECORDS)
def test_property_49_state_is_read_before_removals_are_queued(path, records):
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder, \
            pytest.MonkeyPatch.context() as monkeypatch:
        check(make_db(Path(folder), monkeypatch), monkeypatch, path, records)
