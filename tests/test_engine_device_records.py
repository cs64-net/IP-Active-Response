"""Tests for ``services/device_records.py``.

**Validates: Requirements 10.5, 13.1, 13.4, 13.10, 13.11, 21.5**
"""

import json

import pytest

from database import get_db
from services import device_records as records
from tests.engine_fakes import add_device, make_db

A, B = "10.0.0.1/32", "10.0.0.2/32"


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


@pytest.fixture
def device(db):
    return add_device(db)


def state(db, device_id):
    """Return ``{ip: (confirmed, methods)}`` for a device."""
    with get_db(db) as conn:
        return {
            r["ip"]: (r["confirmed"], r["methods"] and json.loads(r["methods"]))
            for r in conn.execute(
                "SELECT * FROM device_records WHERE device_id = ?", (device_id,))
        }


def items(db, device_id):
    with get_db(db) as conn:
        return {
            (r["ip"], r["action"]): dict(r)
            for r in conn.execute(
                "SELECT * FROM failed_items WHERE device_id = ?", (device_id,))
        }


def test_record_lifecycle_uses_canonical_ips(db, device):
    with get_db(db) as conn:
        records.add_unconfirmed(conn, device, ["10.0.0.1", A, B])
    assert state(db, device) == {A: (0, None), B: (0, None)}

    with get_db(db) as conn:
        records.confirm(conn, device, ["10.0.0.1", B])
        records.add_unconfirmed(conn, device, [A])  # keeps confirmed
        records.unconfirm(conn, device, ["10.0.0.2"])
    assert state(db, device) == {A: (1, None), B: (0, None)}

    with get_db(db) as conn:
        records.confirm(conn, device, [B])
        records.unconfirm(conn, device, [])  # empty is not "all"
    assert state(db, device) == {A: (1, None), B: (1, None)}

    with get_db(db) as conn:
        records.unconfirm(conn, device)
        records.delete_records(conn, device, ["10.0.0.1"])
    assert state(db, device) == {B: (0, None)}


def test_records_of_other_devices_are_untouched(db, device):
    other = add_device(db)
    with get_db(db) as conn:
        for device_id in (device, other):
            records.add_unconfirmed(conn, device_id, [A])
        records.confirm(conn, device, [A])
        records.delete_records(conn, device, [A])
    assert state(db, device) == {}
    assert state(db, other) == {A: (0, None)}


def test_methods_are_added_once_and_the_record_goes_with_the_last(db, device):
    with get_db(db) as conn:
        records.add_unconfirmed(conn, device, [A], method="null_route")
        records.add_unconfirmed(conn, device, [A], method="floating_rule")
        records.add_unconfirmed(conn, device, [A], method="floating_rule")
    assert state(db, device) == {A: (0, ["null_route", "floating_rule"])}

    with get_db(db) as conn:
        records.delete_records(conn, device, [A], method="null_route")
    assert state(db, device) == {A: (0, ["floating_rule"])}

    with get_db(db) as conn:
        records.delete_records(conn, device, [A], method="floating_rule")
    assert state(db, device) == {}


def test_writes_share_the_callers_transaction(db, device):
    with pytest.raises(RuntimeError):
        with get_db(db) as conn:
            records.add_unconfirmed(conn, device, [A])
            records.record_failures(conn, device, "add", [A], "auth")
            raise RuntimeError("roll back")
    assert state(db, device) == {}
    assert items(db, device) == {}


def test_failure_upsert_reactivates_and_keeps_dismissal(db, device):
    with get_db(db) as conn:
        records.record_failures(conn, device, "add", [A, B], "rejected",
                                {"10.0.0.1": "first"}, "op-1")
        records.dismiss_failures(conn, device, "add", [A])
        records.resolve_failures(conn, device, "add", ["10.0.0.1"])
    item = items(db, device)[A, "add"]
    assert item["resolved_at"] and item["dismissed_at"]
    assert item["message"] == "first"
    assert items(db, device)[B, "add"]["resolved_at"] is None

    with get_db(db) as conn:
        records.record_failures(conn, device, "add", [A], "auth", "second", "op-2")
    item = items(db, device)[A, "add"]
    assert (item["kind"], item["message"], item["operation_id"]) == ("auth", "second", "op-2")
    assert item["resolved_at"] is None
    assert item["dismissed_at"]


def test_cancelled_add_is_recorded(db, device):
    with get_db(db) as conn:
        records.record_cancelled_adds(conn, device, [A], "op-1")
    assert items(db, device)[A, "add"]["kind"] == "cancelled"


@pytest.mark.parametrize("event, deleted, resolved", [
    (records.ip_blocked, "add", "remove"),
    (records.ip_unblocked, "remove", "add"),
])
def test_block_and_unblock_supersede_items(db, device, event, deleted, resolved):
    other = add_device(db)
    with get_db(db) as conn:
        for device_id in (device, other):
            for action in ("add", "remove"):
                records.record_failures(conn, device_id, action, [A, B], "auth")
        event(conn, ["10.0.0.1"], device_id=device)
    after = items(db, device)
    assert (A, deleted) not in after
    assert after[A, resolved]["resolved_at"]
    assert after[B, deleted]["resolved_at"] is None
    assert len(items(db, other)) == 4

    with get_db(db) as conn:
        event(conn, [A])  # every device
    assert (A, deleted) not in items(db, other)
    assert items(db, other)[A, resolved]["resolved_at"]


def test_delete_failures_narrows_by_action_ip_and_kind(db, device):
    with get_db(db) as conn:
        records.record_failures(conn, device, "add", [A], "auth")
        records.record_failures(conn, device, "add", [B], "rejected")
        records.record_failures(conn, device, "remove", [A], "config")
        records.record_failures(conn, device, "remove", [B], "rejected")
        records.delete_failures(conn, device, kinds=("auth", "config"))
    assert set(items(db, device)) == {(B, "add"), (B, "remove")}

    with get_db(db) as conn:
        records.delete_failures(conn, device, action="add", ips=["10.0.0.2"])
    assert set(items(db, device)) == {(B, "remove")}

    with get_db(db) as conn:
        records.delete_failures(conn, device)
    assert items(db, device) == {}


def test_large_lists_use_statements_per_chunk(db, device):
    ips = [f"10.1.{i // 256}.{i % 256}/32" for i in range(1200)]
    statements = []
    with get_db(db) as conn:
        conn.set_trace_callback(statements.append)
        records.add_unconfirmed(conn, device, ips, method="null_route")
        records.confirm(conn, device, ips)
        records.record_failures(conn, device, "remove", ips, "rejected")
        records.delete_records(conn, device, ips, method="null_route")
        conn.set_trace_callback(None)
    assert state(db, device) == {}
    assert len(items(db, device)) == 1200
    # 3 chunks: add, confirm and fail take 1 statement each, delete takes 2,
    # plus the transaction's BEGIN
    assert len(statements) <= 3 * 5 + 1
