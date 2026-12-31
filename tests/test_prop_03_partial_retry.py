"""Property 3: Retry carries only failed IPs.

The row is written as the previous version wrote it: all IPs in one row and no
checkpoint. So one row spans several chunks, and some IPs can stay unsent.

**Validates: Requirements 3.3, 2.8**
"""

import json

from hypothesis import given, settings
from hypothesis import strategies as st

from clients.base_client import BaseDeviceClient
from clients.errors import DeviceError
from clock_fake import FakeClock
from database import get_db
from engine_fakes import add_device, query
from engine_model import WAIT, temp_db
from services import push_orchestrator
from services.op_queue import CHUNK_SIZE
from services.push_orchestrator import PushOrchestrator


class _Died(BaseException):
    """The process stops in the middle of a call."""


class _Scripted(BaseDeviceClient):
    """Answers each call as the next step of the script, then succeeds.

    A step is ``(how, fail, skip)``: *how* is ``answer``, ``die`` or a failure
    kind; every *fail*-th IP fails and every *skip*-th IP is already in place.
    """

    def __init__(self):
        self.script = []
        self.sent = []       # IP lists, one per call
        self.confirmed = set()

    def _call(self, ips):
        self.sent.append(list(ips))
        how, fail, skip = self.script.pop(0) if self.script else ("answer", 0, 0)
        if how == "die":
            raise _Died
        failed = ips[::fail] if fail else []
        rest = [ip for ip in ips if ip not in set(failed)]
        skipped = rest[::skip] if skip else []
        success = [ip for ip in rest if ip not in set(skipped)]
        self.confirmed.update(success, skipped)
        if how != "answer":
            raise DeviceError(how, "why", success=success, skipped=skipped)
        return {"success": success, "skipped": skipped,
                "failed": [{"ip": ip, "error": "rejected by device"} for ip in failed]}

    def add_rules_bulk(self, ip_addresses):
        return self._call(ip_addresses)

    def remove_rules_bulk(self, ip_addresses):
        return self._call(ip_addresses)

    def check_health(self):
        return True


# 1 fails every IP, 0 fails none
every = st.sampled_from((0, 0, 1, 2, 3, 7, 499))
call = st.tuples(st.sampled_from(("answer", "answer", "answer", "timeout",
                                  "rejected", "die")), every, every)
# Sizes around the chunk boundaries, and anything in between
sizes = st.one_of(
    st.integers(1, 12),
    st.sampled_from((CHUNK_SIZE, CHUNK_SIZE + 1, 2 * CHUNK_SIZE + 1)),
    st.integers(1, 3 * CHUNK_SIZE))


# Feature: engine-scale-review, Property 3: Retry carries only failed IPs
@settings(max_examples=100, deadline=None)
@given(action=st.sampled_from(("add", "remove")), size=sizes,
       attempts=st.lists(st.lists(call, min_size=1, max_size=4),
                         min_size=1, max_size=3))
def test_prop_03_retry_carries_only_failed_ips(action, size, attempts):
    """**Validates: Requirements 3.3, 2.8**"""
    ips = [f"10.{n // 250}.{n % 250}.1/32" for n in range(size)]
    with temp_db() as (db, monkeypatch):
        clock = FakeClock().install(monkeypatch)
        client = _Scripted()
        monkeypatch.setitem(push_orchestrator.CLIENT_REGISTRY, "cisco_ios",
                            lambda device: client)
        device_id = add_device(db, "cisco_ios")
        with get_db(db) as conn:
            if action == "add":
                conn.executemany(
                    "INSERT INTO block_entries (ip_address, added_by) VALUES (?, 't')",
                    [(ip,) for ip in ips])
            conn.execute(
                """INSERT INTO operation_queue
                   (operation_id, device_id, action, ip_addresses, source, max_attempts)
                   VALUES ('op', ?, ?, ?, 'api', 20)""",
                (device_id, action, json.dumps(ips)))
        orchestrators = [PushOrchestrator(db)]

        def attempt(script):
            """Run one dispatch and return the IPs it sent, in order."""
            client.script, client.sent = list(script), []
            clock.advance(3600)
            orchestrators[-1].process_pending_operations()
            assert orchestrators[-1].wait_idle(WAIT)
            assert all(len(chunk) <= CHUNK_SIZE for chunk in client.sent)
            return [ip for chunk in client.sent for ip in chunk]

        try:
            remaining = ips
            for script in [*attempts, []]:  # the last attempt succeeds
                sent = attempt(script)
                # A failed or interrupted call may leave later chunks unsent,
                # but never reorders or adds IPs
                assert sent == remaining[:len(sent)]
                answered = not any(
                    how != "answer" for how, _, _ in script[:len(client.sent)])
                if answered:
                    assert sent == remaining
                remaining = [ip for ip in remaining if ip not in client.confirmed]

                [row] = query(db, "SELECT status FROM operation_queue")
                if row["status"] == "in_progress":  # the process died: restart
                    orchestrators.append(PushOrchestrator(db))
                    orchestrators[-1].reset_in_progress()
                if not remaining:
                    break

            assert remaining == []
            [row] = query(db, "SELECT status, remaining_count FROM operation_queue")
            assert row == {"status": "completed", "remaining_count": 0}
            assert attempt([]) == []
        finally:
            for orchestrator in orchestrators:
                orchestrator._pool.shutdown(wait=False)
