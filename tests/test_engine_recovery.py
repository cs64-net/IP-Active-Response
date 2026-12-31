"""Recovery, the long-outage resync and forced attempts (task 24.2)."""

import pytest

from clients.errors import DeviceError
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


def block(db, *ips):
    RulesEngine(db).process_block(list(ips), "tester")


def rows(db):
    return query(db, "SELECT * FROM operation_queue ORDER BY id")


def queued(db):
    return [(r["action"], r["source"]) for r in rows(db) if r["status"] == "pending"]


def device(db, device_id):
    return query(db, "SELECT * FROM managed_devices WHERE id = ?", (device_id,))[0]


def record(db, device_id, *ips):
    """Give the device confirmed records of *ips*."""
    with get_db(db) as conn:
        device_records.add_unconfirmed(conn, device_id, ips)
        device_records.confirm(conn, device_id, ips)


def confirmed(db):
    return [r["confirmed"] for r in query(db, "SELECT confirmed FROM device_records")]


def set_column(db, table, column, value):
    with get_db(db) as conn:
        conn.execute(f"UPDATE {table} SET {column} = ?", (value,))


def outage(db, clock, device_id, seconds):
    connectivity.record_unreachable(device_id)
    clock.advance(seconds)
    connectivity.record_reached(device_id, by_call=False)


def test_e39_the_poll_applies_what_changed_while_the_device_was_offline(
        db, fleet, clock, processor):
    device_id = add_device(db, "cisco_ios")
    record(db, device_id, B)
    fleet.device(device_id).present = {B}
    connectivity.record_unreachable(device_id)
    block(db, A)  # B is recorded but no longer listed
    connectivity.record_reached(device_id, by_call=False)

    poll(processor)

    assert fleet.device(device_id).present == {A}
    state = device(db, device_id)
    assert (state["recovery_pending"], state["offline_since"]) == (0, None)
    assert [r["source"] for r in rows(db)] == ["recovery", "recovery"]


def test_recovery_waits_for_the_release_delay(db, clock):
    device_id = add_device(db)
    block(db, A)
    outage(db, clock, device_id, 10)
    outage(db, clock, device_id, 1)  # the queued work failed: wait 30 s

    clock.advance(28)
    recovery.run(db)
    assert queued(db) == [] and device(db, device_id)["recovery_pending"] == 1

    clock.advance(1)
    recovery.run(db)
    assert queued(db) == [("add", "recovery")]
    assert device(db, device_id)["release_not_before"] is not None


def test_nothing_to_queue_clears_the_release_time(db, clock):
    device_id = add_device(db)
    outage(db, clock, device_id, 10)

    recovery.run(db)

    state = device(db, device_id)
    assert (state["recovery_pending"], state["release_not_before"]) == (0, None)


@pytest.mark.parametrize("hours, seconds, resynced", [
    (24, 24 * HOUR - 1, False), (24, 24 * HOUR, True), (0, 1000 * HOUR, False)])
def test_long_outage_boundary(db, clock, hours, seconds, resynced):
    set_column(db, "app_settings", "full_resync_after_offline_hours", hours)
    set_column(db, "app_settings", "full_resync_interval_hours", 0)
    device_id = add_device(db)
    block(db, A)
    set_column(db, "operation_queue", "status", "completed")
    record(db, device_id, A)
    outage(db, clock, device_id, seconds)

    recovery.run(db)

    assert confirmed(db) == [0 if resynced else 1]
    assert queued(db) == ([("add", "recovery")] if resynced else [])
    assert (device(db, device_id)["last_full_push_at"] is not None) == resynced


def test_a_second_outage_during_the_resync_loses_nothing(db, fleet, clock, processor):
    device_id = add_device(db)
    block(db, A)
    poll(processor)
    fleet.device(device_id).present.clear()  # the device lost its rules
    outage(db, clock, device_id, 25 * HOUR)
    fleet.device(device_id).raise_next(DeviceError("unreachable", "reset"))
    poll(processor)
    assert device(db, device_id)["status"] == "offline" and confirmed(db) == [0]

    connectivity.record_reached(device_id, by_call=False)
    clock.advance(30)
    poll(processor)

    assert fleet.device(device_id).present == {A} and confirmed(db) == [1]


def test_decommissioning_device_gets_removals_only(db, clock):
    device_id = add_device(db, "cisco_ios", decommissioning=1)
    block(db, A, B)
    record(db, device_id, A)
    outage(db, clock, device_id, 25 * HOUR)

    recovery.run(db)

    assert queued(db) == [("remove", "decommission")]
    assert confirmed(db) == [1]  # no full resync


def test_forced_attempt_sends_one_chunk_per_interval(db, fleet, clock, processor):
    device_id = add_device(db)
    block(db, *(f"10.0.{i // 250}.{i % 250 + 1}/32" for i in range(501)))
    set_column(db, "operation_queue", "status", "completed")
    connectivity.record_unreachable(device_id)
    fleet.device(device_id).raise_next(DeviceError("unreachable", "refused"))

    clock.advance(HOUR - 1)
    poll(processor)
    assert fleet.device(device_id).calls == []

    clock.advance(1)
    poll(processor)
    poll(processor)
    assert [len(ips) for _, ips in fleet.device(device_id).calls] == [500]
    assert device(db, device_id)["status"] == "offline"

    clock.advance(HOUR)
    poll(processor)  # reaches the device
    poll(processor)  # queues the rest
    assert len(fleet.device(device_id).present) == 501


def test_forced_attempt_is_not_repeated_after_a_call_with_no_answer(
        db, fleet, clock, processor):
    set_column(db, "app_settings", "max_retry_attempts", 1)
    device_id = add_device(db)
    connectivity.record_unreachable(device_id)
    block(db, A)
    fleet.device(device_id).raise_next(RuntimeError("bug"), times=5)
    clock.advance(HOUR)

    poll(processor)
    poll(processor)

    assert len(fleet.device(device_id).calls) == 1


def test_no_forced_attempt_without_pending_work(db, clock):
    device_id = add_device(db)
    connectivity.record_unreachable(device_id)
    clock.advance(HOUR)

    recovery.run(db)

    assert rows(db) == []
