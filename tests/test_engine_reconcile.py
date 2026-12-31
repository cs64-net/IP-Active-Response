"""The sweep reads devices in a pool and writes on the calling thread (task 13.1).

Requirements 5.7, 8.5.
"""
import logging
import threading

import pytest

from clients.null_routes import RouteTable
from database import get_db
from services.push_orchestrator import device_lock
from services.reconciliation_engine import ReconciliationEngine
from services.rules_engine import RulesEngine
from tests.engine_fakes import add_device, make_db, query

IP = "203.0.113.1/32"


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


def listed_devices(db, count, device_type="linux"):
    """Devices with a listed IP and no queued work."""
    ids = [add_device(db, device_type) for _ in range(count)]
    RulesEngine(db).process_block([IP], "tester")
    with get_db(db) as conn:
        conn.execute("DELETE FROM operation_queue")
    return ids


def set_limit(db, limit):
    with get_db(db) as conn:
        conn.execute("UPDATE app_settings SET concurrency_limit = ?", (limit,))


def test_a_slow_device_does_not_hold_up_the_others(db, monkeypatch):
    slow, fast = listed_devices(db, 2)
    stored = threading.Event()
    writers = set()
    apply_state = ReconciliationEngine._apply_state

    def read(self, device):
        if device["id"] == slow:
            assert stored.wait(5), "the fast device waited for the slow one"
        return RouteTable()

    def record(self, conn, device, *args):
        writers.add(threading.current_thread())
        result = apply_state(self, conn, device, *args)
        if device["id"] == fast:
            stored.set()
        return result

    monkeypatch.setattr(ReconciliationEngine, "get_actual_state", read)
    monkeypatch.setattr(ReconciliationEngine, "_apply_state", record)
    result = ReconciliationEngine(db).run_reconciliation()
    assert result == {"devices_checked": 2, "drift_events": 2, "corrective_ops": 2}
    assert writers == {threading.current_thread()}
    assert not any(device_lock(i).locked() for i in (slow, fast))


def test_reads_are_limited_by_concurrency_limit(db, monkeypatch):
    listed_devices(db, 4)
    set_limit(db, 2)
    guard = threading.Lock()
    together = threading.Barrier(2)
    running, peak = [], []

    def read(self, device):
        with guard:
            running.append(device["id"])
            peak.append(len(running))
        together.wait(5)
        with guard:
            running.remove(device["id"])
        return RouteTable()

    monkeypatch.setattr(ReconciliationEngine, "get_actual_state", read)
    assert ReconciliationEngine(db).run_reconciliation()["devices_checked"] == 4
    assert max(peak) == 2


def test_a_device_is_read_with_its_current_name(db, monkeypatch):
    first, second = listed_devices(db, 2, "pfsense")
    set_limit(db, 1)
    names = {}

    def read(self, device):
        names[device["id"]] = device["group_name"]
        with get_db(db) as conn:  # the other device is renamed while it waits
            conn.execute("UPDATE managed_devices SET group_name = 'renamed' WHERE id = ?",
                         (second,))
        return RouteTable()

    monkeypatch.setattr(ReconciliationEngine, "get_actual_state", read)
    ReconciliationEngine(db).run_reconciliation()
    assert names[second] == "renamed"


def test_a_storage_error_for_one_device_frees_it_and_spares_the_rest(db, monkeypatch):
    bad, good = listed_devices(db, 2)
    apply_state = ReconciliationEngine._apply_state

    def fail_one(self, conn, device, *args):
        if device["id"] == bad:
            raise RuntimeError("disk full")
        return apply_state(self, conn, device, *args)

    monkeypatch.setattr(ReconciliationEngine, "get_actual_state",
                        lambda self, device: RouteTable())
    monkeypatch.setattr(ReconciliationEngine, "_apply_state", fail_one)
    ReconciliationEngine(db).run_reconciliation()
    assert [r["device_id"] for r in query(db, "SELECT * FROM operation_queue")] == [good]
    assert not device_lock(bad).locked()


def test_an_unsupported_type_is_skipped_without_a_warning(db, caplog):
    listed_devices(db, 1, "cisco_ios")
    with caplog.at_level(logging.WARNING):
        ReconciliationEngine(db).run_reconciliation()
    assert not caplog.records
