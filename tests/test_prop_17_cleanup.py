"""Property 17: Cleanup removes only expired finished work.

**Validates: Requirements 10.1, 10.2, 10.3, 10.4**

Queue rows, failed items, device records and audit entries are generated in any
state, with ages on both sides of the retention limit. ``CLEANUP_BATCH`` is made
small so that deletion takes several transactions. A decommissioned device is
then deleted, which has to take all of its rows with it.
"""

from datetime import timedelta

from hypothesis import given, settings
from hypothesis import strategies as st

from clock_fake import FakeClock
from database import get_db
from engine_fakes import add_device, query
from engine_model import temp_db
from services import pending_work, rules_engine
from services.push_orchestrator import PushOrchestrator

IPS = tuple(f"203.0.113.{n}/32" for n in range(1, 6))

# Seconds relative to the cutoff; negative is older than the retention period
ages = st.one_of(st.sampled_from((-1, 0, 1)), st.integers(-10 ** 7, 10 ** 5))
maybe_age = st.one_of(st.none(), ages)
device = st.integers(0, 1)
queue_row = st.fixed_dictionaries({
    "device": device,
    "status": st.sampled_from(("pending", "in_progress", "completed", "cancelled", "failed")),
    "action": st.sampled_from(("add", "remove")),
    "created": ages, "started": maybe_age, "completed": maybe_age,
    "next_retry": maybe_age,
    "attempts": st.integers(0, 3), "max_attempts": st.integers(1, 3),
})
items = st.dictionaries(
    st.tuples(device, st.sampled_from(("add", "remove")), st.sampled_from(IPS)),
    st.tuples(st.sampled_from(("auth", "config", "capacity", "rejected", "cancelled")),
              maybe_age, maybe_age),  # resolved, dismissed
    max_size=10)
records = st.dictionaries(st.tuples(device, st.sampled_from(IPS)), st.booleans(), max_size=8)


def unfinished(row):
    return row["status"] in ("pending", "in_progress") or (
        row["status"] == "failed" and row["next_retry"] is not None
        and row["attempts"] < row["max_attempts"])


def expired(row):
    age = next(row[k] for k in ("completed", "started", "created") if row[k] is not None)
    return not unfinished(row) and age < 0


# Feature: engine-scale-review, Property 17: Cleanup removes only expired finished work
@settings(max_examples=150, deadline=None)
@given(retention=st.sampled_from((1, 90, 3650)),
       batch=st.integers(1, 4),
       rows=st.lists(queue_row, max_size=12),
       failed=items,
       recorded=records,
       audit=st.lists(ages, max_size=8),
       listed=st.sets(st.sampled_from(IPS)))
def test_prop_17_cleanup_removes_only_expired_finished_work(
        retention, batch, rows, failed, recorded, audit, listed):
    """**Validates: Requirements 10.1, 10.2, 10.3, 10.4**"""
    with temp_db() as (db, monkeypatch):
        clock = FakeClock().install(monkeypatch)
        monkeypatch.setattr(rules_engine, "CLEANUP_BATCH", batch)
        cutoff = clock.now() - timedelta(days=retention)

        def at(age):
            if age is None:
                return None
            return (cutoff + timedelta(seconds=age)).strftime("%Y-%m-%d %H:%M:%S")

        ids = [add_device(db, "cisco_ios"), add_device(db, "cisco_ios")]
        with get_db(db) as conn:
            conn.execute("UPDATE app_settings SET audit_retention_days = ?", (retention,))
            conn.executemany("INSERT INTO block_entries (ip_address, added_by) VALUES (?, 't')",
                             [(ip,) for ip in sorted(listed)])
            for number, r in enumerate(rows):
                conn.execute(
                    """INSERT INTO operation_queue (operation_id, device_id, action,
                           ip_addresses, status, created_at, started_at, completed_at,
                           next_retry_at, attempt_count, max_attempts)
                       VALUES (?, ?, ?, '[]', ?, ?, ?, ?, ?, ?, ?)""",
                    (str(number), ids[r["device"]], r["action"], r["status"],
                     at(r["created"]), at(r["started"]), at(r["completed"]),
                     at(r["next_retry"]), r["attempts"], r["max_attempts"]))
            conn.executemany(
                """INSERT INTO failed_items (device_id, ip, action, kind, failed_at,
                       resolved_at, dismissed_at) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                [(ids[d], ip, action, kind, at(-10 ** 7), at(resolved), at(dismissed))
                 for (d, action, ip), (kind, resolved, dismissed) in failed.items()])
            conn.executemany(
                "INSERT INTO device_records (device_id, ip, confirmed) VALUES (?, ?, ?)",
                [(ids[d], ip, int(ok)) for (d, ip), ok in recorded.items()])
            conn.executemany(
                "INSERT INTO audit_log (timestamp, event_type, action) VALUES (?, 'block', ?)",
                [(at(age), str(number)) for number, age in enumerate(audit)])

        def table(name):
            return query(db, f"SELECT * FROM {name} ORDER BY rowid")

        def pending():
            with get_db(db) as conn:
                return [(pending_work.pending_adds(conn, i),
                         pending_work.pending_removes(conn, i)) for i in ids]

        queue_before, items_before = table("operation_queue"), table("failed_items")
        kept_records, audit_before = table("device_records"), table("audit_log")
        work = pending()

        deleted = rules_engine.cleanup_audit_log(db)

        assert deleted == sum(age < 0 for age in audit)
        assert table("audit_log") == [r for r in audit_before if audit[int(r["action"])] >= 0]
        assert table("operation_queue") == [
            r for r in queue_before if not expired(rows[int(r["operation_id"])])]
        assert table("failed_items") == [
            r for r in items_before
            if not r["resolved_at"] or r["resolved_at"] >= at(0)]
        assert table("device_records") == kept_records
        assert pending() == work

        # Deleting a device takes its rows with it and leaves the other's
        gone, stays = ids
        with get_db(db) as conn:
            conn.execute("DELETE FROM device_records WHERE device_id = ?", (gone,))
            conn.execute("UPDATE operation_queue SET status = 'completed' "
                         "WHERE device_id = ? AND status = 'in_progress'", (gone,))
            conn.execute("UPDATE managed_devices SET decommissioning = 1 WHERE id = ?", (gone,))
            row = dict(conn.execute(
                "SELECT * FROM managed_devices WHERE id = ?", (gone,)).fetchone())
        names = ("operation_queue", "push_statuses", "device_records", "failed_items")
        others = {n: [r for r in table(n) if r["device_id"] == stays] for n in names}

        PushOrchestrator(db)._maybe_delete_device_after_cleanup(gone, row)

        assert [r["id"] for r in table("managed_devices")] == [stays]
        assert {n: table(n) for n in names} == others
