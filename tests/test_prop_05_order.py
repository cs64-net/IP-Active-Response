"""Property 5: Ordering of the Operations of one device."""

import shutil
import tempfile
from datetime import timedelta
from pathlib import Path

import pytest
from hypothesis import given, settings, strategies as st

from clock_fake import FakeClock
from database import get_db
from engine_fakes import FakeFleet, add_device, make_db, query
from services import op_queue
from services.push_orchestrator import PushOrchestrator

WAIT = 10


@pytest.fixture(scope="module")
def template(tmp_path_factory):
    """An initialised database, copied for each example."""
    with pytest.MonkeyPatch.context() as monkeypatch:
        return make_db(tmp_path_factory.mktemp("template"), monkeypatch)


# Few distinct timestamps, so that equal ``created_at`` values are common
operations = st.lists(
    st.tuples(
        st.sampled_from(["add", "remove"]),
        st.integers(0, 3),  # created_at, in seconds after a fixed time
        st.sampled_from(["pending", "due", "not_due"]),
        st.booleans(),  # also queue a row for another device in between
    ),
    min_size=1, max_size=10,
)


# Feature: engine-scale-review, Property 5: Ordering
@settings(max_examples=100, deadline=None)
@given(rows=operations)
def test_prop_05_dispatch_follows_created_at_then_id(template, rows):
    """**Validates: Requirements 3.5**"""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, \
            pytest.MonkeyPatch.context() as monkeypatch:
        db = str(Path(tmp) / "engine.db")
        shutil.copy(template, db)
        monkeypatch.setattr("config.Config.DATABASE_PATH", db)
        clock = FakeClock().install(monkeypatch)
        fleet = FakeFleet().install(monkeypatch)
        device_id, other_id = add_device(db), add_device(db)
        due = (clock.now() - timedelta(seconds=1)).strftime("%Y-%m-%d %H:%M:%S")

        expected = []  # (created_at, row id, call)
        with get_db(db) as conn:
            for n, (action, second, state, interleave) in enumerate(rows):
                # One IP per row, so each device call identifies its row
                ip = f"203.0.113.{n + 1}/32"
                if action == "add":
                    conn.execute("INSERT INTO block_entries (ip_address, added_by) "
                                 "VALUES (?, 't')", (ip,))
                if interleave:
                    op_queue.enqueue(conn, other_id, action, [ip], "api", "other")
                [row_id] = op_queue.enqueue(
                    conn, device_id, action, [ip], "api", f"op{n}")
                created = f"2029-01-01 00:00:0{second}"
                conn.execute("UPDATE operation_queue SET created_at = ? WHERE id = ?",
                             (created, row_id))
                if state != "pending":
                    conn.execute(
                        "UPDATE operation_queue SET status = 'failed', "
                        "attempt_count = 1, next_retry_at = ? WHERE id = ?",
                        (due if state == "due" else "2999-01-01 00:00:00", row_id))
                if state != "not_due":
                    expected.append((created, row_id, (action, [ip])))

        orchestrator = PushOrchestrator(db)
        try:
            orchestrator.process_pending_operations()
            assert orchestrator.wait_idle(WAIT)
        finally:
            orchestrator._pool.shutdown(wait=False)

        assert fleet.device(device_id).calls == [call for *_, call in sorted(expected)]
        assert len(query(db, "SELECT 1 FROM operation_queue WHERE device_id = ? "
                             "AND status = 'completed'", (device_id,))) == len(expected)
