"""Property 4: Configured retry limit and backoff, for every enqueue path."""

import shutil
import tempfile
from datetime import timedelta
from pathlib import Path

import pytest
from hypothesis import given, settings, strategies as st

from clients.errors import DeviceError
from clock_fake import FakeClock
from database import get_db
from engine_fakes import FakeFleet, add_device, make_db, query
from services.push_orchestrator import PushOrchestrator
from services.reconciliation_engine import ReconciliationEngine
from services.rules_engine import RulesEngine

WAIT = 10
IP = "203.0.113.5/32"
PATHS = ("block", "unblock", "onboard", "decommission", "reconciliation")


@pytest.fixture(scope="module")
def template(tmp_path_factory):
    """An initialised database, copied for each example."""
    with pytest.MonkeyPatch.context() as monkeypatch:
        return make_db(tmp_path_factory.mktemp("template"), monkeypatch)


def enqueue_through(path, db, device_id, monkeypatch):
    """Create the queue rows the way the application's *path* does."""
    if path != "block":
        with get_db(db) as conn:
            conn.execute("INSERT INTO block_entries (ip_address, added_by) "
                         "VALUES (?, 't')", (IP,))
    rules = RulesEngine(db)
    if path == "block":
        assert rules.process_block([IP], "t")["ips_added"] == [IP]
    elif path == "unblock":
        assert rules.process_unblock([IP], "t")["ips_removed"] == [IP]
    elif path == "onboard":
        rules.onboard_device(device_id)
    elif path == "decommission":
        with get_db(db) as conn:
            conn.execute("INSERT INTO device_records (device_id, ip, confirmed) "
                         "VALUES (?, ?, 1)", (device_id, IP))
        rules.decommission_device(device_id, cleanup=True)
    else:
        # The device reports nothing blocked, so the IP is missing
        monkeypatch.setattr(ReconciliationEngine, "get_actual_state",
                            lambda self, device: set())
        assert ReconciliationEngine(db).run_reconciliation()["corrective_ops"] == 1


def fail_with(device, failure):
    """Make every later call of *device* fail in the given way."""
    if failure == "per_ip":
        device.fail_ips[IP] = "command rejected"
    elif failure == "exception":
        device.raise_next(RuntimeError("boom"), times=100)
    else:
        device.raise_next(DeviceError(failure, "device failure"), times=100)


def poll(orchestrator):
    orchestrator.process_pending_operations()
    assert orchestrator.wait_idle(WAIT)


def stamp(moment):
    return moment.strftime("%Y-%m-%d %H:%M:%S")


# Feature: engine-scale-review, Property 4: Configured retry limit and backoff
@settings(max_examples=100, deadline=None)
@given(
    path=st.sampled_from(PATHS),
    failure=st.sampled_from(["rejected", "timeout", "per_ip", "exception"]),
    # The whole allowed ranges, with small limits drawn more often
    max_attempts=st.one_of(st.integers(1, 5), st.integers(1, 20)),
    base=st.one_of(st.integers(5, 60), st.integers(5, 3600)),
)
def test_prop_04_retry_limit_and_backoff(template, path, failure, max_attempts, base):
    """**Validates: Requirements 3.2, 3.4, 12.10, 17.5**"""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, \
            pytest.MonkeyPatch.context() as monkeypatch:
        db = str(Path(tmp) / "engine.db")
        shutil.copy(template, db)
        monkeypatch.setattr("config.Config.DATABASE_PATH", db)
        clock = FakeClock().install(monkeypatch)
        fleet = FakeFleet().install(monkeypatch)
        with get_db(db) as conn:
            conn.execute("UPDATE app_settings SET max_retry_attempts = ?, "
                         "retry_backoff_base = ?", (max_attempts, base))
        device_id = add_device(db)
        enqueue_through(path, db, device_id, monkeypatch)
        device = fleet.device(device_id)
        fail_with(device, failure)
        sql = ("SELECT status, attempt_count, max_attempts, next_retry_at "
               "FROM operation_queue")

        orchestrator = PushOrchestrator(db)
        try:
            for attempt in range(1, max_attempts + 1):
                poll(orchestrator)
                assert len(device.calls) == attempt
                [row] = query(db, sql)
                assert (row["status"], row["attempt_count"],
                        row["max_attempts"]) == ("failed", attempt, max_attempts)
                if attempt == max_attempts:
                    break
                delay = min(base * 2 ** (attempt - 1), 3600)
                assert row["next_retry_at"] == stamp(
                    clock.now() + timedelta(seconds=delay))
                clock.advance(delay - 1)
                poll(orchestrator)
                assert len(device.calls) == attempt  # not due yet
                clock.advance(1)

            assert row["next_retry_at"] is None
            clock.advance(7 * 86400)
            poll(orchestrator)
            assert len(device.calls) == max_attempts
        finally:
            orchestrator._pool.shutdown(wait=False)
