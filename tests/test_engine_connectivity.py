"""Offline state written by ``services.connectivity`` (task 7.1)."""

from datetime import timedelta

import pytest

from database import get_db
from services import clock, connectivity, op_queue
from tests.clock_fake import FakeClock
from tests.engine_fakes import add_device, make_db, query

A, B, C = "203.0.113.1/32", "203.0.113.2/32", "203.0.113.3/32"


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = make_db(tmp_path, monkeypatch)
    with get_db(path) as conn:  # the seeded value depends on the environment
        conn.execute("UPDATE app_settings SET monitor_interval = 300")
    return path


@pytest.fixture
def fake_clock(monkeypatch):
    return FakeClock().install(monkeypatch)


def at(seconds=0):
    """The stored form of the current time plus *seconds*."""
    return (clock.now() + timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S")


def queue(db, device_id, action, ips, **columns):
    with get_db(db) as conn:
        row_id, = op_queue.enqueue(conn, device_id, action, ips, "api", "op")
        for column, value in columns.items():
            conn.execute(f"UPDATE operation_queue SET {column} = ? WHERE id = ?",
                         (value, row_id))
    return row_id


def row(db, row_id):
    return query(db, "SELECT * FROM operation_queue WHERE id = ?", (row_id,))[0]


def device(db, device_id):
    return query(db, "SELECT * FROM managed_devices WHERE id = ?", (device_id,))[0]


def test_going_offline_cancels_every_unfinished_row_of_that_device_only(db, fake_clock):
    target, other = add_device(db), add_device(db)
    running = queue(db, target, "add", [A], status="in_progress", started_at=at())
    retrying = queue(db, target, "add", [B], status="failed", attempt_count=1,
                     next_retry_at=at(30))
    waiting = queue(db, target, "remove", [C])
    terminal = queue(db, target, "add", ["203.0.113.4/32"], status="failed")
    done = queue(db, target, "add", ["203.0.113.5/32"], status="completed")
    elsewhere = queue(db, other, "add", [A])
    untouched = [row(db, r) for r in (terminal, done, elsewhere)]

    connectivity.record_unreachable(target)

    for row_id, attempts in ((running, 0), (retrying, 1), (waiting, 0)):
        gone = row(db, row_id)
        assert (gone["status"], gone["failure_kind"], gone["error_message"],
                gone["attempt_count"]) == ("cancelled", "offline", "device offline", attempts)
        assert gone["next_retry_at"] is None and gone["completed_at"] == at()
    assert query(db, "SELECT * FROM failed_items") == []
    assert [row(db, r) for r in (terminal, done, elsewhere)] == untouched
    state = device(db, target)
    assert (state["status"], state["offline_since"]) == ("offline", at())
    assert (state["check_delay"], state["next_check_at"]) == (300, at(300))
    assert state["release_delay"] == 0 and state["release_not_before"] is None
    assert device(db, other)["status"] == "online"


def test_offline_since_and_state_survive_later_failures(db, fake_clock):
    target = add_device(db)
    connectivity.record_unreachable(target)
    since = at()

    fake_clock.advance(100)
    connectivity.record_unreachable(target, by_call=False)  # manual check

    state = device(db, target)
    assert state["offline_since"] == since
    assert state["next_check_at"] == at(200)  # schedule unchanged


def test_scheduled_checks_double_the_delay_up_to_the_cap(db, fake_clock):
    target = add_device(db, status="offline")  # as left by the previous version
    delays = []
    for _ in range(6):
        connectivity.record_unreachable(target, scheduled_check=True)
        delays.append(device(db, target)["check_delay"])

    assert delays == [300, 600, 1200, 2400, 3600, 3600]
    assert device(db, target)["offline_since"] == at()


def test_recovery_returns_to_the_monitor_schedule(db, fake_clock):
    target = add_device(db)
    queued = queue(db, target, "add", [A])
    connectivity.record_unreachable(target)
    since = at()
    fake_clock.advance(1000)

    connectivity.record_reached(target, by_call=False)

    state = device(db, target)
    assert (state["status"], state["recovery_pending"]) == ("online", 1)
    assert (state["check_delay"], state["next_check_at"]) == (300, at(300))
    assert (state["offline_since"], state["release_not_before"]) == (since, at())
    assert row(db, queued)["status"] == "cancelled"  # recovery queues new rows


def test_release_delay_doubles_until_a_call_reaches_the_device(db, fake_clock):
    target = add_device(db)
    connectivity.record_unreachable(target)

    delays = []
    for _ in range(9):
        connectivity.record_reached(target, by_call=False)
        connectivity.record_unreachable(target)  # the queued work
        state = device(db, target)
        assert state["release_not_before"] == at(state["release_delay"])
        delays.append(state["release_delay"])
    assert delays == [30, 60, 120, 240, 480, 960, 1920, 3600, 3600]

    # An early recovery does not shorten the delay
    due = device(db, target)["release_not_before"]
    connectivity.record_reached(target, by_call=False)
    assert device(db, target)["release_not_before"] == due

    connectivity.record_reached(target, by_call=True)
    state = device(db, target)
    assert state["release_delay"] == 0 and state["release_not_before"] is None


def test_failed_check_does_not_lengthen_the_release_delay(db):
    target = add_device(db)
    connectivity.record_unreachable(target)
    connectivity.record_reached(target, by_call=False)

    connectivity.record_unreachable(target, by_call=False)

    assert device(db, target)["release_delay"] == 0
    assert device(db, target)["recovery_pending"] == 0


def test_reaching_an_online_device_starts_no_recovery(db, fake_clock):
    target = add_device(db, status="unknown")

    connectivity.record_reached(target, by_call=True)

    state = device(db, target)
    assert (state["status"], state["recovery_pending"]) == ("online", 0)
    assert state["next_check_at"] is None and state["last_attempt_at"] == at()


def test_unknown_device_is_ignored(db):
    connectivity.record_unreachable(999)
    connectivity.record_reached(999, by_call=True)


def test_going_offline_is_one_transaction(db, monkeypatch):
    target = add_device(db)
    queued = queue(db, target, "add", [A])
    before = row(db, queued), device(db, target)

    def fail(*args):
        raise RuntimeError("device update failed")

    monkeypatch.setattr(connectivity, "_update", fail)
    with pytest.raises(RuntimeError):
        connectivity.record_unreachable(target)

    assert (row(db, queued), device(db, target)) == before
