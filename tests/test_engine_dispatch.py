"""Selection, claiming and non-blocking dispatch.

Device calls are held and observed with events; every wait has a timeout.

**Validates: Requirements 3.1, 3.5, 3.6, 5.1, 5.2, 5.3, 5.4, 6.9, 12.9**
"""

import sqlite3
import threading
import time

import pytest
from apscheduler.schedulers.background import BackgroundScheduler

from clients.errors import DeviceError
from clock_fake import FakeClock
from database import get_db
from engine_fakes import FakeFleet, add_device, make_db, query
from services import op_queue, push_orchestrator, route_tagging
from services.push_orchestrator import PushOrchestrator
from services.queue_processor import QueueProcessor

WAIT = 5
IP = "203.0.113.5/32"
IP2 = "203.0.113.6/32"
IP3 = "203.0.113.7/32"


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


@pytest.fixture
def fleet(monkeypatch):
    fleet = FakeFleet().install(monkeypatch)
    yield fleet
    for device in list(fleet._devices.values()):
        device.release()  # never leave a worker waiting


def queue(db, device_id, ip=IP, action="add"):
    with get_db(db) as conn:
        conn.execute("INSERT OR IGNORE INTO block_entries (ip_address, added_by) "
                     "VALUES (?, 't')", (ip,))
        [row_id] = op_queue.enqueue(conn, device_id, action, [ip], "api", "op")
    return row_id


def run(db, sql, params=()):
    with get_db(db) as conn:
        conn.execute(sql, params)


def status(db, row_id):
    return query(db, "SELECT status FROM operation_queue WHERE id = ?", (row_id,))[0]["status"]


def idle(orchestrator):
    wait_idle = getattr(orchestrator, "wait_idle", None)
    if wait_idle:
        assert wait_idle(WAIT)


def poll(orchestrator):
    orchestrator.process_pending_operations()
    idle(orchestrator)


def poll_in_background(orchestrator):
    """Poll on another thread, so a poll that blocks cannot hang the test."""
    thread = threading.Thread(target=orchestrator.process_pending_operations, daemon=True)
    thread.start()
    return thread


@pytest.mark.parametrize("retried_first", [False, True])
def test_e01_terminal_failure_is_not_dispatched_again(db, fleet, monkeypatch, retried_first):
    clock = FakeClock().install(monkeypatch)
    device_id = add_device(db)
    device = fleet.device(device_id)
    row_id = queue(db, device_id)
    orchestrator = PushOrchestrator(db)
    if retried_first:  # leaves a retry time on the row before the terminal error
        device.raise_next(RuntimeError("boom"))
        poll(orchestrator)
        clock.advance(3600)
    device.raise_next(DeviceError("auth", "Authentication failed"), times=10)
    poll(orchestrator)
    calls = len(device.calls)

    for _ in range(3):
        clock.advance(86400)
        poll(orchestrator)

    assert len(device.calls) == calls
    [row] = query(db, "SELECT status, next_retry_at FROM operation_queue WHERE id = ?",
                  (row_id,))
    assert row == {"status": "failed", "next_retry_at": None}


def test_e01_terminal_row_does_not_stop_idle_route_tagging(db):
    device_id = add_device(db)
    row_id = queue(db, device_id)
    run(db, "INSERT INTO linux_tag_backlog VALUES (?, ?)", (device_id, IP))
    run(db, "UPDATE operation_queue SET status = 'failed', next_retry_at = NULL "
            "WHERE id = ?", (row_id,))

    assert route_tagging.idle_devices(db) == [device_id]


def test_e05_a_slow_device_does_not_delay_another(db, fleet):
    slow_id, fast_id = add_device(db), add_device(db)
    slow, fast = fleet.device(slow_id), fleet.device(fast_id)
    slow.hold()
    queue(db, slow_id)
    orchestrator = PushOrchestrator(db)
    first = poll_in_background(orchestrator)
    assert slow.entered.wait(WAIT)
    try:
        first.join(WAIT / 2)
        assert not first.is_alive()  # the scheduler runs one poll at a time

        queue(db, fast_id, IP2)
        orchestrator.process_pending_operations()
        assert fast.entered.wait(WAIT)
    finally:
        slow.release()
        first.join(WAIT)
        idle(orchestrator)


def test_e17_concurrent_requests_get_one_lock_per_device(db, monkeypatch):
    orchestrator = PushOrchestrator(db)
    barrier = threading.Barrier(8)
    real_lock = threading.Lock

    def slow_lock():
        time.sleep(0.02)
        return real_lock()

    locks = []

    def request():
        barrier.wait(WAIT)
        locks.append(orchestrator._get_device_lock(1))

    threads = [threading.Thread(target=request) for _ in range(8)]
    monkeypatch.setattr(push_orchestrator.threading, "Lock", slow_lock)
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(WAIT)

    assert len(locks) == 8 and len(set(map(id, locks))) == 1


@pytest.mark.parametrize("outcome", ["success", "error", "partial"])
def test_e21_cancel_during_dispatch_stays_in_effect(db, fleet, outcome):
    device_id = add_device(db)
    device = fleet.device(device_id)
    row_id = queue(db, device_id)
    if outcome == "error":
        device.raise_next(RuntimeError("boom"))
    elif outcome == "partial":
        device.fail_ips[IP] = "rejected"
    device.hold()
    orchestrator = PushOrchestrator(db)
    thread = poll_in_background(orchestrator)
    assert device.entered.wait(WAIT)

    run(db, "UPDATE operation_queue SET status = 'cancelled' WHERE id = ?", (row_id,))
    device.release()
    thread.join(WAIT)
    idle(orchestrator)

    assert status(db, row_id) == "cancelled"


def test_row_cancelled_before_its_turn_is_not_sent(db, fleet):
    device_id = add_device(db)
    device = fleet.device(device_id)
    queue(db, device_id)
    second = queue(db, device_id, IP2)
    device.hold()
    orchestrator = PushOrchestrator(db)
    orchestrator.process_pending_operations()
    assert device.entered.wait(WAIT)

    assert status(db, second) == "pending"  # claimed only when its turn comes
    run(db, "UPDATE operation_queue SET status = 'cancelled' WHERE id = ?", (second,))
    device.release()
    idle(orchestrator)

    assert device.calls == [("add", [IP])]


def test_rows_are_sent_by_created_at_then_id(db, fleet):
    device_id = add_device(db)
    rows = [queue(db, device_id, ip) for ip in (IP, IP2, IP3)]
    run(db, "UPDATE operation_queue SET created_at = '2024-01-02 00:00:00'")
    run(db, "UPDATE operation_queue SET created_at = '2024-01-01 00:00:00' WHERE id = ?",
        (rows[2],))

    poll(PushOrchestrator(db))

    assert [ips for _, ips in fleet.device(device_id).calls] == [[IP3], [IP], [IP2]]


def test_one_worker_per_device_within_the_current_concurrency_limit(db, fleet):
    ids = [add_device(db) for _ in range(3)]
    devices = [fleet.device(i) for i in ids]
    for device_id, device in zip(ids, devices):
        device.hold()
        queue(db, device_id)
    run(db, "UPDATE app_settings SET concurrency_limit = 1")
    orchestrator = PushOrchestrator(db)

    orchestrator.process_pending_operations()
    assert devices[0].entered.wait(WAIT)
    queue(db, ids[0], IP2)
    orchestrator.process_pending_operations()
    assert [len(d.calls) for d in devices] == [1, 0, 0]

    run(db, "UPDATE app_settings SET concurrency_limit = 2")
    orchestrator.process_pending_operations()
    assert devices[1].entered.wait(WAIT)
    assert [len(d.calls) for d in devices] == [1, 1, 0]
    assert not orchestrator.wait_idle(0.05)

    for device in devices:
        device.release()
    idle(orchestrator)


def test_stale_reset_skips_rows_running_in_this_process(db, fleet, monkeypatch):
    clock = FakeClock().install(monkeypatch)
    device_id, other_id = add_device(db), add_device(db)
    device = fleet.device(device_id)
    running = queue(db, device_id)
    device.hold()
    orchestrator = PushOrchestrator(db)
    orchestrator.process_pending_operations()
    assert device.entered.wait(WAIT)
    abandoned = queue(db, other_id, IP2)
    run(db, "UPDATE operation_queue SET status = 'in_progress', "
            "started_at = '2000-01-01 00:00:00' WHERE id = ?", (abandoned,))

    clock.advance(3600)
    orchestrator.process_pending_operations()

    assert fleet.device(other_id).entered.wait(WAIT)
    assert status(db, running) == "in_progress"
    device.release()
    idle(orchestrator)
    assert (status(db, running), status(db, abandoned)) == ("completed", "completed")
    assert len(device.calls) == 1


def test_start_returns_every_in_progress_row_to_pending(db, monkeypatch):
    row_id = queue(db, add_device(db))
    run(db, "UPDATE operation_queue SET status = 'in_progress', "
            "started_at = CURRENT_TIMESTAMP")
    monkeypatch.setattr(BackgroundScheduler, "start", lambda self, *a, **k: None)
    monkeypatch.setattr(BackgroundScheduler, "shutdown", lambda self, *a, **k: None)

    processor = QueueProcessor(db)
    processor.start()
    processor.stop()

    assert status(db, row_id) == "pending"


def test_stop_finishes_the_current_row_and_takes_no_more(db, fleet):
    device_id = add_device(db)
    device = fleet.device(device_id)
    first, second = queue(db, device_id), queue(db, device_id, IP2)
    device.hold()
    processor = QueueProcessor(db)
    processor.poll()
    assert device.entered.wait(WAIT)

    processor.stop()  # returns while the device call is still running
    device.release()
    idle(processor.orchestrator)
    poll(processor.orchestrator)

    assert (status(db, first), status(db, second)) == ("completed", "pending")
    assert len(device.calls) == 1


def test_poll_does_not_load_the_ip_lists_of_rows_that_are_not_ready(db, monkeypatch):
    row_id = queue(db, add_device(db))
    run(db, "UPDATE operation_queue SET status = 'failed', attempt_count = 1, "
            "next_retry_at = '2999-01-01 00:00:00' WHERE id = ?", (row_id,))
    statements = []
    real_connect = sqlite3.connect

    def traced(*args, **kwargs):
        conn = real_connect(*args, **kwargs)
        conn.set_trace_callback(statements.append)
        return conn

    monkeypatch.setattr(sqlite3, "connect", traced)
    poll(PushOrchestrator(db))

    assert statements
    assert not [s for s in statements if "ip_addresses" in s or "SELECT *" in s]


def test_fifty_workers_share_the_database(db, fleet):
    run(db, "UPDATE app_settings SET concurrency_limit = 50")
    ids = [add_device(db) for _ in range(50)]
    for device_id in ids:
        queue(db, device_id)
        queue(db, device_id, IP2)

    orchestrator = PushOrchestrator(db)
    orchestrator.process_pending_operations()
    assert orchestrator.wait_idle(60)

    assert query(db, "SELECT status, COUNT(*) AS n FROM operation_queue GROUP BY status") == [
        {"status": "completed", "n": 100}]
    assert query(db, "SELECT status, COUNT(*) AS n FROM push_statuses GROUP BY status") == [
        {"status": "success", "n": 100}]


def test_poll_during_interpreter_exit_submits_nothing(db, fleet):
    device_id = add_device(db)
    row_id = queue(db, device_id)
    orchestrator = PushOrchestrator(db)
    orchestrator._pool.shutdown()  # submit() now raises as it does at exit

    poll(orchestrator)
    poll(orchestrator)

    assert status(db, row_id) == "pending"
    assert fleet.device(device_id).calls == []
