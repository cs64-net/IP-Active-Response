"""Pending_Work queries, ``queue_pending`` and ``sync_status``.

**Validates: Requirements 6.2, 13.4, 15.4, 15.5, 15.6**
"""

import json

import pytest

from database import get_db
from engine_fakes import add_device, make_db, query
from services import device_records, op_queue, pending_work

A, B, C, D = (f"203.0.113.{n}/32" for n in range(1, 5))


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


def queue(db, device_id, action, ips):
    with get_db(db) as conn:
        row_id, = op_queue.enqueue(conn, device_id, action, ips, "api", "op")
    return row_id


def execute(db, sql, params=()):
    with get_db(db) as conn:
        conn.execute(sql, params)


def list_ips(db, *ips):
    for ip in ips:
        execute(db, "INSERT INTO block_entries (ip_address, added_by) VALUES (?, 't')", (ip,))


def records(db, device_id, ips, confirmed=True):
    with get_db(db) as conn:
        device_records.add_unconfirmed(conn, device_id, ips)
        if confirmed:
            device_records.confirm(conn, device_id, ips)


def fail(db, device_id, action, ips, kind):
    with get_db(db) as conn:
        device_records.record_failures(conn, device_id, action, ips, kind)


def pending(db, device_id):
    with get_db(db) as conn:
        return (pending_work.pending_adds(conn, device_id),
                pending_work.pending_removes(conn, device_id))


def queue_pending(db, device_id):
    """Run ``queue_pending`` and return the new rows as ``(action, ips)``."""
    with get_db(db) as conn:
        row_ids = pending_work.queue_pending(conn, device_id, "sync")
    stored = {r["id"]: r for r in query(db, "SELECT * FROM operation_queue")}
    return [(stored[i]["action"], json.loads(stored[i]["ip_addresses"])) for i in row_ids]


def status_of(db, device_id):
    with get_db(db) as conn:
        return pending_work.sync_status(conn, device_id)


def test_pending_work_is_the_difference_between_blocklist_and_records(db):
    list_ips(db, A, B, C)
    device_id = add_device(db)
    other = add_device(db)
    records(db, device_id, [A, D])                 # A applied, D unlisted
    records(db, device_id, [B], confirmed=False)   # B may be there
    records(db, other, [C])                        # another device's record

    assert pending(db, device_id) == ([B, C], [D])


def test_decommissioning_device_has_no_adds_and_removes_every_record(db):
    list_ips(db, A, B)
    device_id = add_device(db, decommissioning=1)
    records(db, device_id, [A, D])

    assert pending(db, device_id) == ([], [A, D])


@pytest.mark.parametrize("kind", ["auth", "config", "capacity", "cancelled", "rejected"])
def test_exclusions(db, kind):
    list_ips(db, A)
    device_id = add_device(db)
    records(db, device_id, [D])
    fail(db, device_id, "add", [A], kind)
    fail(db, device_id, "remove", [D], kind)

    adds, removes = pending(db, device_id)

    assert adds == ([A] if kind == "rejected" else [])
    # A cancelled removal stays Pending_Work
    assert removes == ([D] if kind in ("rejected", "cancelled") else [])


def test_dismissal_excludes_an_add_but_not_a_remove_until_resolved(db):
    list_ips(db, A)
    device_id = add_device(db)
    records(db, device_id, [D])
    for action, ip in (("add", A), ("remove", D)):
        fail(db, device_id, action, [ip], "rejected")
        with get_db(db) as conn:
            device_records.dismiss_failures(conn, device_id, action, [ip])

    assert pending(db, device_id) == ([], [D])

    with get_db(db) as conn:
        device_records.resolve_failures(conn, device_id, "add", [A])
    assert pending(db, device_id) == ([A], [D])


def test_e41_queue_pending_skips_ips_a_retrying_add_covers(db):
    list_ips(db, A, B, C)
    device_id = add_device(db)
    queue(db, device_id, "add", [A, B])
    # A was sent; B awaits a retry
    execute(db, "UPDATE operation_queue SET status = 'failed', attempt_count = 1, "
                "next_retry_at = '2030-01-01 00:00:00', pending_ips = ?",
            (json.dumps([B]),))
    records(db, device_id, [A])

    assert queue_pending(db, device_id) == [("add", [C])]
    assert queue_pending(db, device_id) == []


def test_queue_pending_covers_by_action_and_queues_removes_first(db):
    list_ips(db, A)
    device_id = add_device(db)
    records(db, device_id, [D])
    queue(db, device_id, "add", [D])     # opposite action, does not cover
    queue(db, device_id, "remove", [A])

    assert queue_pending(db, device_id) == [("remove", [D]), ("add", [A])]


def test_queue_pending_requeues_terminal_work(db):
    list_ips(db, A)
    device_id = add_device(db)
    queue(db, device_id, "add", [A])
    execute(db, "UPDATE operation_queue SET status = 'failed', next_retry_at = NULL")

    assert queue_pending(db, device_id) == [("add", [A])]


@pytest.mark.parametrize("count", [1, 1500])
def test_statement_count_does_not_depend_on_ip_count(db, count):
    ips = [f"10.0.{n // 250}.{n % 250}/32" for n in range(count)]
    list_ips(db, *ips)
    device_id = add_device(db)
    queue_pending(db, device_id)  # everything is now covered
    statements = []

    with get_db(db) as conn:
        conn.set_trace_callback(statements.append)
        pending_work.pending_adds(conn, device_id)
        pending_work.pending_removes(conn, device_id)
        assert len(statements) == 2
        assert pending_work.queue_pending(conn, device_id, "sync") == []
        assert len(statements) == 4


def test_e40_sync_status_of_a_new_unreachable_device_is_offline(db):
    list_ips(db, A, B, C)
    device_id = add_device(db, status="offline")
    fail(db, device_id, "add", [C], "config")

    # No rows are needed: the work waits for the device
    assert status_of(db, device_id) == {
        "applied": 0, "remaining": 2, "failed": 1, "state": "offline"}


def test_sync_status_of_a_recovering_device_is_running(db):
    list_ips(db, A)
    device_id = add_device(db, recovery_pending=1)

    assert status_of(db, device_id) == {
        "applied": 0, "remaining": 1, "failed": 0, "state": "running"}


def test_e40_sync_status_counts_each_listed_ip_once(db):
    list_ips(db, A, B, C, D)
    device_id = add_device(db)
    queue(db, device_id, "add", [A, B, C])
    records(db, device_id, [A])
    records(db, device_id, [B], confirmed=False)
    # B awaits a retry, so it remains. No row covers D, so it has failed
    execute(db, "UPDATE operation_queue SET status = 'failed', attempt_count = 1, "
                "next_retry_at = '2030-01-01 00:00:00', pending_ips = ?",
            (json.dumps([B, C]),))

    assert status_of(db, device_id) == {
        "applied": 1, "remaining": 2, "failed": 1, "state": "running"}

    execute(db, "UPDATE operation_queue SET next_retry_at = NULL")  # terminal

    assert status_of(db, device_id) == {
        "applied": 1, "remaining": 0, "failed": 3, "state": "failed"}


def test_sync_status_is_complete_without_unapplied_ips(db):
    device_id = add_device(db, status="offline")
    complete = {"applied": 0, "remaining": 0, "failed": 0, "state": None}
    assert status_of(db, device_id) == complete  # empty blocklist

    list_ips(db, A)
    records(db, device_id, [A])

    assert status_of(db, device_id) == {**complete, "applied": 1}
