"""The Pending_Work sweep (task 26.1; E-12; Requirements 8.6, 13.4, 13.9)."""

import logging

import pytest

from clients.errors import DeviceError
from database import get_db
from services import connectivity, device_records
from services.queue_processor import QueueProcessor
from services.reconciliation_engine import ReconciliationEngine
from services.rules_engine import RulesEngine
from tests.engine_fakes import FakeFleet, add_device, make_db, query

A, B = "203.0.113.1/32", "203.0.113.2/32"


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = make_db(tmp_path, monkeypatch)
    with get_db(path) as conn:
        conn.execute("UPDATE app_settings SET max_retry_attempts = 1")
    return path


@pytest.fixture
def fleet(monkeypatch):
    return FakeFleet().install(monkeypatch)


@pytest.fixture
def processor(db):
    processor = QueueProcessor(db)
    yield processor
    processor.orchestrator._pool.shutdown()


def poll(processor):
    processor.poll()
    assert processor.orchestrator.wait_idle(10)


def sweep(db):
    return ReconciliationEngine(db).run_reconciliation()


def run(db, sql, params=()):
    with get_db(db) as conn:
        conn.execute(sql, params)


def rows(db, status=None):
    found = query(db, "SELECT * FROM operation_queue ORDER BY id")
    return [(r["action"], r["source"]) for r in found if status in (None, r["status"])]


def block(db, *ips):
    RulesEngine(db).process_block(list(ips), "tester")


def unblock(db, *ips):
    RulesEngine(db).process_unblock(list(ips), "tester")


def test_e12_work_whose_attempts_ran_out_is_queued_again_once(db, fleet, processor, caplog):
    device_id = add_device(db, "cisco_ios")
    block(db, A)
    fleet.device(device_id).raise_next(DeviceError("rejected", "no"))
    poll(processor)
    assert rows(db, "failed") == [("add", "api")]

    with caplog.at_level(logging.WARNING):
        results = [sweep(db) for _ in range(3)]

    assert [r["corrective_ops"] for r in results] == [1, 0, 0]
    assert rows(db, "pending") == [("add", "reconciliation")] and len(rows(db)) == 2
    assert not [r for r in caplog.records if "unable to query" in r.getMessage()]
    poll(processor)
    assert fleet.device(device_id).present == {A}
    sweep(db)
    assert len(rows(db)) == 2


@pytest.mark.parametrize("dismissed", [False, True])
def test_e12_a_cancelled_or_dismissed_removal_is_still_retried(db, fleet, processor, dismissed):
    device_id = add_device(db, "cisco_ios")
    block(db, A)
    poll(processor)
    unblock(db, A)
    if dismissed:
        fleet.device(device_id).raise_next(DeviceError("rejected", "no"))
        poll(processor)
        with get_db(db) as conn:
            device_records.dismiss_failures(conn, device_id, "remove", [A])
    else:
        run(db, "UPDATE operation_queue SET status = 'cancelled' WHERE action = 'remove'")

    sweep(db)
    sweep(db)

    assert rows(db, "pending") == [("remove", "reconciliation")]
    poll(processor)
    assert fleet.device(device_id).present == set()
    assert query(db, "SELECT * FROM device_records") == []


@pytest.mark.parametrize("kind", ["auth", "config", "capacity", "cancelled", "dismissed"])
def test_e12_excluded_adds_are_not_queued(db, kind):
    device_id = add_device(db, "cisco_ios")
    block(db, A)
    run(db, "DELETE FROM operation_queue")
    with get_db(db) as conn:
        device_records.record_failures(
            conn, device_id, "add", [A], "rejected" if kind == "dismissed" else kind)
        if kind == "dismissed":
            device_records.dismiss_failures(conn, device_id, "add", [A])

    sweep(db)

    assert rows(db) == []


@pytest.mark.parametrize("state", [{"status": "offline"}, {"recovery_pending": 1}])
def test_e12_offline_and_recovering_devices_are_left_alone(db, state):
    add_device(db, "cisco_ios", **state)
    block(db, A)

    assert sweep(db)["devices_checked"] == 0
    assert rows(db) == []


def test_e12_a_failed_read_does_not_hold_back_pending_work(db, monkeypatch):
    add_device(db, "linux")
    block(db, A)
    run(db, "DELETE FROM operation_queue")

    def refuse(self, device):
        raise DeviceError("rejected", "cannot list routes")

    monkeypatch.setattr(ReconciliationEngine, "get_actual_state", refuse)
    sweep(db)
    sweep(db)

    assert rows(db) == [("add", "reconciliation")]


def test_e12_an_untagged_device_is_not_read_but_gets_its_pending_work(db, monkeypatch):
    device_id = add_device(db, "linux")
    block(db, A)
    run(db, "DELETE FROM operation_queue")
    run(db, "INSERT INTO linux_tag_backlog (device_id, ip_address) VALUES (?, ?)",
        (device_id, B))
    monkeypatch.setattr(ReconciliationEngine, "get_actual_state",
                        lambda self, device: pytest.fail("read an untagged device"))

    sweep(db)

    assert rows(db) == [("add", "reconciliation")]


def test_e12_sweep_deletes_a_cleaned_up_device(db):
    device_id = add_device(db, "cisco_ios", decommissioning=1)

    sweep(db)

    assert query(db, "SELECT * FROM managed_devices WHERE id = ?", (device_id,)) == []


def test_e12_sweep_queues_the_cleanup_of_a_decommissioning_device_once(db):
    device_id = add_device(db, "cisco_ios", decommissioning=1)
    block(db, A)
    with get_db(db) as conn:
        device_records.add_unconfirmed(conn, device_id, [A])

    sweep(db)
    sweep(db)

    assert rows(db) == [("remove", "decommission")]
    assert query(db, "SELECT id FROM managed_devices") == [{"id": device_id}]


def test_e12_connectivity_loss_during_a_sweep_queues_nothing(db, monkeypatch):
    device_id = add_device(db, "linux")
    block(db, A)
    run(db, "DELETE FROM operation_queue")

    def go_offline(self, device):
        connectivity.record_unreachable(device_id)
        raise DeviceError("unreachable", "refused")

    monkeypatch.setattr(ReconciliationEngine, "get_actual_state", go_offline)
    sweep(db)

    assert rows(db) == []
