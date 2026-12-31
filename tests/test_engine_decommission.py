"""Decommission deletes a device only when its cleanup is done.

**Validates: Requirements 4.3, 4.4, 10.4**
"""

import json

import pytest

from database import get_db
from engine_fakes import FakeFleet, add_device, make_db, query
from services.push_orchestrator import PushOrchestrator
from services.rules_engine import RulesEngine

WAIT = 10
IP = "203.0.113.5/32"
IP2 = "203.0.113.6/32"


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


@pytest.fixture
def fleet(monkeypatch):
    return FakeFleet().install(monkeypatch)


def run(db, sql, params=()):
    with get_db(db) as conn:
        conn.execute(sql, params)


def dispatch(db):
    orchestrator = PushOrchestrator(db)
    orchestrator.process_pending_operations()
    assert orchestrator.wait_idle(WAIT)


def retry_now(db):
    run(db, "UPDATE operation_queue SET next_retry_at = '2000-01-01 00:00:00' "
            "WHERE next_retry_at IS NOT NULL")


def exists(db, device_id):
    return bool(query(db, "SELECT 1 FROM managed_devices WHERE id = ?", (device_id,)))


def blocked_device(db, fleet, ips=(IP, IP2)):
    """A device that holds *ips*."""
    device_id = add_device(db)
    RulesEngine(db).process_block(list(ips), "tester")
    dispatch(db)
    assert fleet.device(device_id).present == set(ips)
    return device_id


def audit(db, action):
    return [(r["device_id"], json.loads(r["details"] or "{}")) for r in query(
        db, "SELECT device_id, details FROM audit_log WHERE action = ?", (action,))]


@pytest.mark.parametrize("failing", [[IP], [IP, IP2]], ids=["partial", "total"])
def test_e02_failed_cleanup_keeps_the_device(db, fleet, failing):
    device_id = blocked_device(db, fleet)
    device = fleet.device(device_id)
    device.fail_ips = dict.fromkeys(failing, "rejected")
    RulesEngine(db).decommission_device(device_id)

    dispatch(db)

    assert exists(db, device_id)
    assert query(db, "SELECT status FROM operation_queue WHERE source = 'decommission'"
                 ) == [{"status": "failed"}]

    device.fail_ips = {}
    retry_now(db)
    dispatch(db)

    assert not exists(db, device_id) and device.present == set()


def test_e02_one_failed_row_of_a_split_cleanup_keeps_the_device(db, fleet):
    ips = [f"10.{n // 250}.{n % 250}.1/32" for n in range(600)]
    device_id = blocked_device(db, fleet, ips)
    fleet.device(device_id).fail_ips = {ips[0]: "rejected"}
    RulesEngine(db).decommission_device(device_id)

    dispatch(db)

    assert exists(db, device_id)


def test_e02_retrying_unblock_removal_delays_the_deletion(db, fleet):
    device_id = blocked_device(db, fleet)
    device = fleet.device(device_id)
    device.fail_ips = {IP: "rejected"}
    engine = RulesEngine(db)
    engine.process_unblock([IP], "tester")
    dispatch(db)
    engine.decommission_device(device_id)

    dispatch(db)  # the cleanup of IP2 completes; IP waits for its retry

    assert exists(db, device_id)

    device.fail_ips = {}
    retry_now(db)
    dispatch(db)

    assert not exists(db, device_id) and device.present == set()


def test_e02_empty_blocklist_waits_for_unfinished_removals(db, fleet):
    device_id = blocked_device(db, fleet)
    engine = RulesEngine(db)
    engine.process_unblock([IP, IP2], "tester")

    engine.decommission_device(device_id)

    assert exists(db, device_id)
    dispatch(db)
    assert not exists(db, device_id)
    assert fleet.device(device_id).present == set()


def test_second_decommission_supersedes_a_failed_one(db, fleet):
    device_id = blocked_device(db, fleet)
    device = fleet.device(device_id)
    device.fail_ips = {IP: "rejected"}
    engine = RulesEngine(db)
    engine.decommission_device(device_id)
    dispatch(db)
    run(db, "UPDATE operation_queue SET next_retry_at = NULL")  # attempts used up
    device.fail_ips = {}

    engine.decommission_device(device_id)
    dispatch(db)

    assert not exists(db, device_id)


def test_e58_cleanup_entries_are_audited_after_the_device_is_gone(db, fleet):
    device_id = blocked_device(db, fleet)
    RulesEngine(db).decommission_device(device_id)

    dispatch(db)

    assert not exists(db, device_id)
    for action in ("device deleted after cleanup", "push remove completed"):
        [(column, details)] = audit(db, action)
        assert column is None and details["device_id"] == device_id, action


@pytest.mark.parametrize("cleanup, action", [
    (False, "device removed immediately"), (True, "device decommissioned")])
def test_e58_immediate_deletion_is_audited(db, cleanup, action):
    device_id = add_device(db)

    RulesEngine(db).decommission_device(device_id, cleanup=cleanup)

    assert audit(db, action) == [(None, {"cleanup": cleanup, "device_id": device_id})]


def test_cleanup_queues_a_removal_for_every_record(db, fleet):
    device_id = blocked_device(db, fleet)
    run(db, "DELETE FROM block_entries WHERE ip_address = ?", (IP,))  # no removal queued

    RulesEngine(db).decommission_device(device_id)
    dispatch(db)

    assert not exists(db, device_id)
    assert fleet.device(device_id).present == set()


def test_a_device_with_no_records_is_deleted_at_once(db, fleet):
    device_id = add_device(db)
    engine = RulesEngine(db)
    engine.process_block([IP], "tester")  # queued, never sent

    engine.decommission_device(device_id)

    assert not exists(db, device_id)
    assert fleet.device(device_id).calls == []


def test_e02_a_remaining_record_keeps_the_device(db, fleet):
    device_id = blocked_device(db, fleet)
    fleet.device(device_id).fail_ips = {IP: "rejected"}
    RulesEngine(db).decommission_device(device_id)
    dispatch(db)
    run(db, "DELETE FROM operation_queue")  # the row is gone, the record is not

    PushOrchestrator(db)._maybe_delete_device_after_cleanup(device_id, {"id": device_id})

    assert exists(db, device_id)
    assert query(db, "SELECT ip FROM device_records") == [{"ip": IP}]


def test_cleanup_removes_an_ip_whose_earlier_removal_is_listed_again(db, fleet):
    device_id = blocked_device(db, fleet)
    fleet.device(device_id).fail_ips = {IP: "rejected"}
    engine = RulesEngine(db)
    engine.process_unblock([IP], "tester")
    dispatch(db)
    engine.process_block([IP], "tester")
    fleet.device(device_id).fail_ips = {}

    engine.decommission_device(device_id)
    dispatch(db)

    assert not exists(db, device_id)
    assert fleet.device(device_id).present == set()
