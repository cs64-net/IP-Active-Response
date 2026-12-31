"""Property 6: Chunking does not change the final device and database state."""

import json
import shutil
import tempfile
from pathlib import Path

import pytest
from hypothesis import given, settings, strategies as st

from database import get_db
from engine_fakes import FakeFleet, add_device, make_db, query
from services import op_queue
from services.push_orchestrator import PushOrchestrator
from services.rules_engine import RulesEngine

WAIT = 10
UNCHUNKED = 10_000  # larger than any generated list


@pytest.fixture(scope="module")
def template(tmp_path_factory):
    """An initialised database, copied for each example."""
    with pytest.MonkeyPatch.context() as monkeypatch:
        return make_db(tmp_path_factory.mktemp("template"), monkeypatch)


def address(n):
    """IPv4 and IPv6 hosts as ``block_entries`` stores them."""
    return f"2001:db8::{n:x}/128" if n % 4 == 0 else f"203.0.113.{n}/32"


@st.composite
def cases(draw):
    ips = [address(n) for n in draw(st.lists(
        st.integers(1, 200), min_size=1, max_size=25, unique=True))]
    subset = st.sets(st.sampled_from(ips))
    return {
        "ips": ips,
        "present": draw(subset),   # already on the device before the block
        "failing": draw(subset),   # rejected by the device, in both actions
        "removed": draw(subset),   # unblocked afterwards
        "queue_size": draw(st.integers(1, len(ips))),
        # Send size differs from the row size for rows queued before a change
        "send_size": draw(st.integers(1, len(ips))),
    }


def state(db, device):
    """Everything chunking must not affect. Row count and ids may differ."""
    unfinished, errors = set(), set()
    for row in query(db, "SELECT action, status, pending_ips, ip_addresses, "
                         "remaining_count, ip_errors FROM operation_queue"):
        stored = row["pending_ips"]
        left = json.loads(row["ip_addresses"] if stored is None else stored)
        assert row["remaining_count"] == len(left)
        assert row["status"] == ("failed" if left else "completed")
        unfinished.update((row["action"], ip) for ip in left)
        errors.update((row["action"], ip, text) for ip, text in
                      json.loads(row["ip_errors"] or "{}").items())
    return {
        "device": set(device.present),
        "blocklist": {r["ip_address"] for r in
                      query(db, "SELECT ip_address FROM block_entries")},
        "statuses": {(r["ip_address"], r["status"], r["error_message"]) for r in query(
            db, "SELECT be.ip_address, ps.status, ps.error_message FROM push_statuses ps "
                "LEFT JOIN block_entries be ON be.id = ps.block_entry_id")},
        "unfinished": unfinished,
        "ip_errors": errors,
    }


def run(template, case, queue_size, send_size):
    """Block, dispatch, unblock and dispatch again. Returns both states."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, \
            pytest.MonkeyPatch.context() as monkeypatch:
        db = str(Path(tmp) / "engine.db")
        shutil.copy(template, db)
        monkeypatch.setattr("config.Config.DATABASE_PATH", db)
        fleet = FakeFleet().install(monkeypatch)
        device_id = add_device(db)
        device = fleet.device(device_id)
        device.present.update(case["present"])
        device.fail_ips.update(dict.fromkeys(case["failing"], "command rejected"))
        rules = RulesEngine(db)
        orchestrator = PushOrchestrator(db)

        def dispatch():
            orchestrator.process_pending_operations()
            assert orchestrator.wait_idle(WAIT)

        try:
            monkeypatch.setattr(op_queue, "CHUNK_SIZE", queue_size)
            added = rules.process_block(case["ips"], "t")["ips_added"]
            assert set(added) == set(case["ips"])
            monkeypatch.setattr(op_queue, "CHUNK_SIZE", send_size)
            dispatch()
            blocked = state(db, device)

            removed = sorted(case["removed"])
            if removed:
                monkeypatch.setattr(op_queue, "CHUNK_SIZE", queue_size)
                assert set(rules.process_unblock(removed, "t")["ips_removed"]) \
                    == case["removed"]
                monkeypatch.setattr(op_queue, "CHUNK_SIZE", send_size)
                dispatch()
            unblocked = state(db, device)
        finally:
            orchestrator._pool.shutdown(wait=False)

        # The chunk sizes did take effect
        assert all(len(ips) <= min(queue_size, send_size) for _, ips in device.calls)
        return blocked, unblocked


# Feature: engine-scale-review, Property 6: Chunking does not change the result
@settings(max_examples=100, deadline=None)
@given(case=cases())
def test_prop_06_chunking_does_not_change_the_result(template, case):
    """**Validates: Requirements 7.4, 11.6**"""
    chunked = run(template, case, case["queue_size"], case["send_size"])
    whole = run(template, case, UNCHUNKED, UNCHUNKED)
    assert chunked == whole
