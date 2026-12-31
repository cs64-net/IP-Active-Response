"""Property 25: Initial sync and Sync cover each IP once.

A new device is onboarded and then goes through outages, crashes with restart,
partial failures and Sync requests. The real engine runs; only the device
client and the clock are replaced.

**Validates: Requirements 15.1, 15.3, 15.4, 15.6**
"""

import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import pytest
from hypothesis import HealthCheck, event, given, settings
from hypothesis import strategies as st

from clients.errors import DeviceError
from clock_fake import FakeClock
from database import get_db, init_db
from engine_fakes import FakeDevice, FakeFleet, add_device, make_db, query
from services import connectivity, op_queue, pending_work, recovery
from services.push_orchestrator import PushOrchestrator
from services.rules_engine import RulesEngine

LIMITS = {"linux": 500, "oci_nsg": 50}
RESYNC_HOURS = 24


class Crash(BaseException):
    """The process dies during a device call; no handler catches it."""


class Device(FakeDevice):
    """Can lose the connection or crash the process after some more calls."""

    def __init__(self, check):
        super().__init__()
        self.check = check
        self.down = False
        self.fault = None  # (kind, calls still to succeed, applied first)

    def apply(self, action, ips):
        self.check(action, list(ips))
        if self.fault and self.fault[1] == 0:
            kind, _, applied = self.fault
            self.fault = None
            if applied:
                super().apply(action, ips)
            if kind == "crash":
                raise Crash()
            self.down = True
        if self.down:
            raise DeviceError("unreachable", "connection lost")
        if self.fault:
            self.fault = (self.fault[0], self.fault[1] - 1, self.fault[2])
        return super().apply(action, ips)


def address(n):
    return f"10.{n >> 16}.{(n >> 8) & 255}.{n & 255}/32"


@st.composite
def scenarios(draw):
    device_type = draw(st.sampled_from(("oci_nsg", "oci_nsg", "linux")))
    limit = LIMITS[device_type]
    count = draw(st.one_of(
        st.sampled_from((0, 1, limit, limit + 1, 2 * limit + 1)),
        st.integers(0, 3 * limit)))
    fault = st.tuples(st.sampled_from(("outage", "crash")),
                      st.integers(0, 3), st.booleans())
    events = st.lists(st.one_of(
        st.tuples(st.just("dispatch")),
        st.tuples(st.just("fault"), fault),
        st.tuples(st.just("reject"), st.sets(st.integers(0, max(count - 1, 0)),
                                             max_size=3)),
        st.tuples(st.just("up")),
        st.tuples(st.just("sync")),
        st.tuples(st.just("restart")),
        st.tuples(st.just("advance"), st.sampled_from((31, 3600, 90000))),
        st.tuples(st.just("poll")),
        st.tuples(st.just("long_outage")),
    ), max_size=20)
    return (device_type, count, draw(st.sampled_from((0, RESYNC_HOURS))),
            draw(events))


# Feature: engine-scale-review, Property 25: Initial sync and Sync cover each IP once
@settings(max_examples=100, deadline=None,
          suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large])
@given(scenario=scenarios())
def test_initial_sync_and_sync_cover_each_ip_once(scenario):
    device_type, count, resync_hours, events = scenario
    limit = LIMITS[device_type]
    listed = [address(n) for n in range(count)]

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as directory, \
            pytest.MonkeyPatch.context() as patch:
        db = make_db(Path(directory), patch)
        clock = FakeClock().install(patch)
        fleet = FakeFleet().install(patch)
        with get_db(db) as conn:
            # The periodic re-push is Property 36
            conn.execute("""UPDATE app_settings SET full_resync_after_offline_hours = ?,
                            full_resync_interval_hours = 0""", (resync_hours,))
            conn.executemany(
                "INSERT INTO block_entries (ip_address, added_by) VALUES (?, 't')",
                [(ip,) for ip in listed])
        device_id = add_device(db, device_type)
        acked = set()  # IPs confirmed by a call whose result the engine got

        def confirmed():
            return {r["ip"] for r in query(
                db, "SELECT ip FROM device_records WHERE confirmed = 1")}

        violations = []  # the engine catches errors raised inside a device call

        def check_call(action, ips):
            for broken, holds in (
                    ("not an add", action == "add"),
                    ("chunk size", 0 < len(ips) <= limit),
                    ("repeat in a chunk", len(set(ips)) == len(ips)),
                    ("resent a confirmed IP", not set(ips) & confirmed()),
                    ("resent a completed IP", not set(ips) & acked)):
                if not holds:
                    violations.append(broken)

        device = fleet._devices[device_id] = Device(check_call)

        def unfinished_rows():
            return query(db, f"""SELECT COALESCE(pending_ips, ip_addresses) AS ips,
                                        ip_count FROM operation_queue
                                 WHERE action = 'add' AND {op_queue.UNFINISHED}""")

        def covered():
            ips = [ip for row in unfinished_rows() for ip in json.loads(row["ips"])]
            assert len(ips) == len(set(ips)), "an IP is queued twice"
            return set(ips)

        def check_state():
            assert violations == []
            queued = covered()
            assert all(r["ip_count"] <= limit for r in unfinished_rows())
            [row] = query(db, "SELECT status, recovery_pending FROM managed_devices")
            applied = confirmed() & set(listed)
            unapplied = set(listed) - applied
            waiting = row["status"] == "offline" or row["recovery_pending"]
            # Work of an offline or recovering device waits for it
            remaining = unapplied if waiting else unapplied & queued
            if not unapplied:
                state = None
            elif row["status"] == "offline":
                state = "offline"
            elif queued or row["recovery_pending"]:
                state = "running"
            else:
                state = "failed"
            event(f"state {state}")
            with get_db(db) as conn:
                assert pending_work.sync_status(conn, device_id) == {
                    "applied": len(applied), "remaining": len(remaining),
                    "failed": len(unapplied - remaining), "state": state}

        def dispatch():
            before = len(device.calls)
            try:
                orchestrator.dispatch_batch(device_id)
            finally:
                # A call that crashed or lost the connection returned nothing
                for _, ips in device.calls[before:]:
                    acked.update(set(ips) & confirmed())

        def restart():
            nonlocal orchestrator
            init_db(db)
            orchestrator = PushOrchestrator(db)
            orchestrator.reset_in_progress()

        def full_resync_due():
            [row] = query(db, "SELECT * FROM managed_devices")
            if not (resync_hours and row["status"] == "online"
                    and row["recovery_pending"] and row["offline_since"]):
                return False
            now = clock.now()
            since = datetime.strptime(
                row["offline_since"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
            released = (row["release_not_before"] or "") <= now.strftime(
                "%Y-%m-%d %H:%M:%S")
            return released and (now - since).total_seconds() >= resync_hours * 3600

        def poll():
            if full_resync_due():
                event("full resync")
                acked.clear()
            recovery.run(db)
            dispatch()

        def sync():
            before = covered()
            rows_before = query(db, "SELECT MAX(id) AS id FROM operation_queue")[0]["id"] or 0
            RulesEngine(db).onboard_device(device_id)
            new = [ip for row in query(
                db, "SELECT ip_addresses, ip_count FROM operation_queue WHERE id > ?",
                (rows_before,)) for ip in json.loads(row["ip_addresses"])]
            [row] = query(db, "SELECT status, recovery_pending FROM managed_devices")
            if row["status"] == "offline" or row["recovery_pending"]:
                assert new == []
            else:
                # Exactly what is neither applied nor covered, once
                assert sorted(new) == sorted(set(listed) - confirmed() - before)
            if before:
                event("sync with unfinished adds")

        orchestrator = PushOrchestrator(db)
        sync()  # Initial_Sync
        assert covered() == set(listed)
        assert len(unfinished_rows()) == -(-count // limit)
        check_state()

        for step in events + [("dispatch",)]:
            name = step[0]
            try:
                if name == "dispatch":
                    dispatch()
                elif name == "fault":
                    device.fault = step[1]
                elif name == "reject":
                    device.fail_ips = {address(n): "rejected" for n in step[1] if n < count}
                elif name == "up":
                    device.down = False
                    connectivity.record_reached(device_id, by_call=False, db_path=db)
                elif name == "sync":
                    sync()
                elif name == "restart":
                    restart()
                elif name == "advance":
                    clock.advance(step[1])
                elif name == "long_outage":
                    connectivity.record_unreachable(device_id, db_path=db)
                    clock.advance(90000)
                    device.down = False
                    connectivity.record_reached(device_id, by_call=False, db_path=db)
                    check_state()
                    poll()
                else:
                    poll()
            except Crash:
                event("crash")
                restart()
            check_state()
