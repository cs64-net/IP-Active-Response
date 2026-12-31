"""Tests for services/op_queue.py, the queue inserter."""

import json

import pytest

from database import get_db
from engine_fakes import add_device, make_db, query
from services import device_records
from services.op_queue import chunked, enqueue


@pytest.fixture
def db_path(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


def make_ips(count):
    return [f"10.{i // 65536}.{i // 256 % 256}.{i % 256}/32" for i in range(count)]


def add_entries(db_path, ips):
    with get_db(db_path) as conn:
        conn.executemany(
            "INSERT INTO block_entries (ip_address, added_by) VALUES (?, 'tester')",
            [(ip,) for ip in ips])


def run_enqueue(db_path, device_id, action, ips, source="api", operation_id="op-1"):
    with get_db(db_path) as conn:
        return enqueue(conn, device_id, action, ips, source, operation_id)


def queue_rows(db_path):
    return query(db_path, "SELECT * FROM operation_queue ORDER BY id")


def test_chunked_splits_in_order_and_handles_empty_input():
    assert list(chunked([1, 2, 3, 4, 5], 2)) == [[1, 2], [3, 4], [5]]
    assert [len(c) for c in chunked(range(1001))] == [500, 500, 1]
    assert list(chunked([])) == []


@pytest.mark.parametrize("device_type, limit", [
    ("linux", 500), ("pfsense", 500), ("aws_waf", 500),
    ("azure_nsg", 200), ("gcp_firewall", 200), ("oci_nsg", 50),
])
def test_e07_rows_are_split_at_the_chunk_size_of_the_device_type(db_path, device_type, limit):
    device_id = add_device(db_path, device_type)
    ips = make_ips(limit * 2 + 1)

    row_ids = run_enqueue(db_path, device_id, "remove", ips, "decommission")

    rows = queue_rows(db_path)
    assert row_ids == [row["id"] for row in rows]
    assert [row["ip_count"] for row in rows] == [limit, limit, 1]
    assert [row["remaining_count"] for row in rows] == [limit, limit, 1]
    assert [ip for row in rows for ip in json.loads(row["ip_addresses"])] == ips
    for row in rows:
        assert (row["operation_id"], row["device_id"], row["action"], row["source"],
                row["status"], row["pending_ips"]) == (
                    "op-1", device_id, "remove", "decommission", "pending", None)


@pytest.mark.parametrize("stored, expected", [(7, 7), (1000, 20), (None, 3)])
def test_e13_max_attempts_comes_from_the_setting(db_path, stored, expected):
    device_id = add_device(db_path)
    with get_db(db_path) as conn:
        conn.execute("UPDATE app_settings SET max_retry_attempts = ?", (stored,))

    run_enqueue(db_path, device_id, "add", ["192.0.2.1/32"])

    assert [row["max_attempts"] for row in queue_rows(db_path)] == [expected]


def test_repeated_ips_are_queued_once_and_no_ips_queue_nothing(db_path):
    device_id = add_device(db_path)

    assert run_enqueue(db_path, device_id, "add", []) == []
    assert queue_rows(db_path) == []

    run_enqueue(db_path, device_id, "add", ["192.0.2.1/32", "192.0.2.1/32"])

    assert [row["ip_count"] for row in queue_rows(db_path)] == [1]


def test_add_upserts_statuses_and_keeps_failed_items(db_path):
    device_id = add_device(db_path)
    other_id = add_device(db_path, hostname="other.invalid")
    ips = make_ips(4)
    add_entries(db_path, ips)
    with get_db(db_path) as conn:
        conn.executemany(
            "INSERT INTO push_statuses (block_entry_id, device_id, status, error_message) "
            "VALUES (?, ?, ?, ?)",
            [(1, device_id, "failed", "boom"),
             (2, device_id, "success", None),
             (1, other_id, "failed", "boom")])
        device_records.record_failures(conn, device_id, "add", ips[:1], "auth", "boom")
    items = query(db_path, "SELECT * FROM failed_items")

    # The last address has no block entry, so it gets no status row
    run_enqueue(db_path, device_id, "add", ips + ["198.51.100.1/32"])

    sql = ("SELECT block_entry_id, status, error_message "
           "FROM push_statuses WHERE device_id = ? ORDER BY block_entry_id")
    rows = [tuple(r.values()) for r in query(db_path, sql, (device_id,))]
    assert rows == [(1, "pending", None), (2, "success", None),
                    (3, "pending", None), (4, "pending", None)]
    assert [tuple(r.values()) for r in query(db_path, sql, (other_id,))] == [
        (1, "failed", "boom")]
    assert query(db_path, "SELECT * FROM failed_items") == items


def test_remove_leaves_statuses_alone(db_path):
    device_id = add_device(db_path)
    add_entries(db_path, ["192.0.2.1/32"])

    run_enqueue(db_path, device_id, "remove", ["192.0.2.1/32"])

    assert query(db_path, "SELECT * FROM push_statuses") == []


@pytest.mark.parametrize("count, chunks", [(1, 1), (500, 1), (1500, 3)])
def test_statement_count_grows_with_chunks_not_ips(db_path, count, chunks):
    device_id = add_device(db_path)
    ips = make_ips(count)
    add_entries(db_path, ips)
    statements = []

    with get_db(db_path) as conn:
        conn.set_trace_callback(statements.append)
        enqueue(conn, device_id, "add", ips, "api", "op-1")
        conn.set_trace_callback(None)

    # Trigger and BEGIN lines are not statements the module issued
    issued = [s for s in statements if not s.startswith(("--", "BEGIN"))]
    assert len(issued) == 2 + 2 * chunks  # device type, setting, then two per chunk


def test_enqueue_is_part_of_the_callers_transaction(db_path):
    device_id = add_device(db_path)
    add_entries(db_path, ["192.0.2.1/32"])

    with pytest.raises(RuntimeError):
        with get_db(db_path) as conn:
            enqueue(conn, device_id, "add", ["192.0.2.1/32"], "api", "op-1")
            raise RuntimeError("caller fails")

    assert queue_rows(db_path) == []
    assert query(db_path, "SELECT * FROM push_statuses") == []
