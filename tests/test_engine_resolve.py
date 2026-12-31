"""Failed items that are no longer current are resolved.

**Validates: Requirements 21.2, 21.3, 21.7**
"""

import json

import pytest

from engine_fakes import FakeFleet, add_device, make_db, query
from services.push_orchestrator import PushOrchestrator
from services.rules_engine import RulesEngine

WAIT = 10
A, B = "203.0.113.5/32", "203.0.113.6/32"


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


@pytest.fixture
def fleet(monkeypatch):
    return FakeFleet().install(monkeypatch)


def dispatch(db):
    orchestrator = PushOrchestrator(db)
    orchestrator.process_pending_operations()
    assert orchestrator.wait_idle(WAIT)


def retry_now(db):
    from database import get_db
    with get_db(db) as conn:
        conn.execute("UPDATE operation_queue SET next_retry_at = '2000-01-01 00:00:00' "
                     "WHERE next_retry_at IS NOT NULL")


def active(db):
    return {(r["ip"], r["action"]) for r in query(
        db, "SELECT ip, action FROM failed_items WHERE resolved_at IS NULL")}


def resolutions(db):
    return [(r["device_id"], r["operation_id"], json.loads(r["target_ips"]))
            for r in query(db, "SELECT * FROM audit_log WHERE action = 'failures resolved'")]


def test_unblock_resolves_the_add_and_the_retry_drops_the_ip(db, fleet):
    device_id = add_device(db)
    device = fleet.device(device_id)
    device.fail_ips = {A: "rejected", B: "rejected"}
    engine = RulesEngine(db)
    operation = engine.process_block([A, B], "u")["operation_id"]
    dispatch(db)
    assert active(db) == {(A, "add"), (B, "add")}

    engine.process_unblock([A], "u")

    assert active(db) == {(B, "add")}
    assert resolutions(db) == [(device_id, operation, [A])]

    device.fail_ips = {}
    device.calls.clear()
    retry_now(db)
    dispatch(db)

    assert [ips for verb, ips in device.calls if verb == "add"] == [[B]]
    assert active(db) == set()
    # The success that resolved B is in the audit entry of its push
    assert any(json.loads(r["details"]).get("resolved") == [B] for r in query(
        db, "SELECT details FROM audit_log WHERE action = 'push add completed'"))


def test_block_keeps_the_removal_of_a_decommissioning_device(db, fleet):
    staying, leaving = add_device(db), add_device(db)
    for device_id in (staying, leaving):
        fleet.device(device_id).fail_ips = {A: "rejected"}
    engine = RulesEngine(db)
    engine.process_block([A], "u")
    dispatch(db)
    engine.process_unblock([A], "u")
    dispatch(db)
    from database import get_db
    with get_db(db) as conn:
        conn.execute("UPDATE managed_devices SET decommissioning = 1 WHERE id = ?",
                     (leaving,))

    engine.process_block([A], "u")

    assert [r["device_id"] for r in query(
        db, "SELECT device_id FROM failed_items "
            "WHERE action = 'remove' AND resolved_at IS NULL")] == [leaving]


@pytest.mark.parametrize("action", ["add", "remove"])
def test_failure_of_a_call_the_blocklist_overtook_is_not_recorded(
        db, fleet, monkeypatch, action):
    device_id = add_device(db)
    device = fleet.device(device_id)
    engine = RulesEngine(db)
    engine.process_block([A], "u")
    if action == "remove":
        dispatch(db)
        engine.process_unblock([A], "u")
    device.fail_ips = {A: "rejected"}
    change = engine.process_unblock if action == "add" else engine.process_block
    real = device.apply

    def apply(verb, ips):
        result = real(verb, ips)
        if verb == action:
            change([A], "u")  # while the device call is running
        return result

    monkeypatch.setattr(device, "apply", apply)
    PushOrchestrator(db).dispatch_batch(device_id)

    assert active(db) == set()
