"""The periodic full re-push (task 26.2; Requirements 13.13, 17.6)."""

import pytest

from database import get_db
from services import connectivity, device_records, recovery
from services.queue_processor import QueueProcessor
from services.rules_engine import RulesEngine
from tests.clock_fake import FakeClock
from tests.engine_fakes import FakeFleet, add_device, make_db, query

A, B = "203.0.113.1/32", "203.0.113.2/32"
HOUR = 3600


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


@pytest.fixture
def fleet(monkeypatch):
    return FakeFleet().install(monkeypatch)


@pytest.fixture
def clock(monkeypatch):
    return FakeClock().install(monkeypatch)


@pytest.fixture
def processor(db):
    processor = QueueProcessor(db)
    yield processor
    processor.orchestrator._pool.shutdown()


def poll(processor):
    processor.poll()
    assert processor.orchestrator.wait_idle(10)


def run(db, sql, params=()):
    with get_db(db) as conn:
        conn.execute(sql, params)


def block(db, *ips):
    RulesEngine(db).process_block(list(ips), "tester")


def rows(db, status=None):
    found = query(db, "SELECT * FROM operation_queue ORDER BY id")
    return [(r["action"], r["source"]) for r in found if status in (None, r["status"])]


def device(db):
    return query(db, "SELECT * FROM managed_devices")[0]


def applied(db, processor, device_type="cisco_ios"):
    """A device with A applied and its re-push clock started."""
    device_id = add_device(db, device_type)
    block(db, A)
    poll(processor)
    assert device(db)["last_full_push_at"] is not None
    return device_id


def test_a_device_without_a_push_time_is_stamped_and_not_pushed(db, clock):
    device_id = add_device(db, "cisco_ios")
    with get_db(db) as conn:
        device_records.add_unconfirmed(conn, device_id, [A])
        device_records.confirm(conn, device_id, [A])

    recovery.run(db)

    assert device(db)["last_full_push_at"] == clock.now().strftime("%Y-%m-%d %H:%M:%S")
    assert rows(db) == []
    assert query(db, "SELECT confirmed FROM device_records") == [{"confirmed": 1}]


def test_a_rebooted_device_gets_its_rules_back_when_the_push_falls_due(
        db, fleet, clock, processor):
    device_id = applied(db, processor)
    fleet.device(device_id).present.clear()

    clock.advance(24 * HOUR - 1)
    recovery.run(db)
    assert rows(db, "pending") == []

    clock.advance(1)
    recovery.run(db)
    assert rows(db, "pending") == [("add", "repush")]
    assert query(db, "SELECT status FROM push_statuses") == [{"status": "success"}]
    assert query(db, "SELECT confirmed FROM device_records") == [{"confirmed": 0}]

    clock.advance(24 * HOUR)
    recovery.run(db)  # still queued: no second row
    assert len(rows(db)) == 2

    poll(processor)
    assert fleet.device(device_id).present == {A}
    assert query(db, "SELECT confirmed FROM device_records") == [{"confirmed": 1}]


def test_a_changed_interval_applies_at_once_and_zero_disables(db, fleet, clock, processor):
    applied(db, processor)
    run(db, "UPDATE app_settings SET full_resync_interval_hours = 0")
    clock.advance(1000 * HOUR)
    recovery.run(db)
    assert rows(db, "pending") == []

    run(db, "UPDATE app_settings SET full_resync_interval_hours = 1")
    recovery.run(db)
    assert rows(db, "pending") == [("add", "repush")]


def test_a_push_due_while_offline_follows_recovery(db, fleet, clock, processor):
    run(db, "UPDATE app_settings SET full_resync_after_offline_hours = 0")
    device_id = applied(db, processor)
    fleet.device(device_id).present.clear()
    connectivity.record_unreachable(device_id)
    stamped = device(db)["last_full_push_at"]
    clock.advance(25 * HOUR)
    run(db, "UPDATE managed_devices SET last_attempt_at = ?",
        (clock.now().strftime("%Y-%m-%d %H:%M:%S"),))  # no forced attempt

    recovery.run(db)
    assert device(db)["last_full_push_at"] == stamped and rows(db, "pending") == []

    connectivity.record_reached(device_id, by_call=False)
    poll(processor)
    assert fleet.device(device_id).present == {A}
    assert device(db)["last_full_push_at"] != stamped


def test_excluded_work_is_not_pushed_and_unlisted_records_are_removed(db, clock):
    device_id = add_device(db, "cisco_ios")
    block(db, A)
    run(db, "DELETE FROM operation_queue")
    with get_db(db) as conn:
        device_records.add_unconfirmed(conn, device_id, [B])
        device_records.record_failures(conn, device_id, "add", [A], "capacity")
    run(db, "UPDATE managed_devices SET last_full_push_at = '2000-01-01 00:00:00'")

    recovery.run(db)

    assert rows(db) == [("remove", "repush")]


def test_a_decommissioning_device_is_not_pushed(db, clock):
    add_device(db, "cisco_ios", decommissioning=1, last_full_push_at="2000-01-01 00:00:00")
    block(db, A)

    recovery.run(db)

    assert rows(db) == []
    assert device(db)["last_full_push_at"] == "2000-01-01 00:00:00"
