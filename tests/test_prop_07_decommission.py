"""Property 7: Decommission deletes only when clean.

The fake device is the judge: once the device row is gone without the user
asking for removal without cleanup, the device must hold no IP.

**Validates: Requirements 4.3, 4.4, 13.6, 13.7, 15.7**
"""

from collections import deque

from hypothesis import HealthCheck, event, given, settings
from hypothesis import strategies as st

from clients.errors import DeviceError
from clock_fake import FakeClock
from database import get_db
from engine_fakes import FakeDevice, FakeFleet, add_device, query
from engine_model import temp_db
from services import connectivity, device_records, pending_work, recovery
from services.push_orchestrator import PushOrchestrator
from services.rules_engine import RulesEngine

POOL = tuple(f"203.0.113.{n}/32" for n in range(1, 7))

# Faults of one device call. "applied_*" change the device before failing.
FAULTS = ("ok", "unreachable", "applied_unreachable", "timeout", "applied_timeout",
          "partial", "auth", "error", "crash", "applied_crash")


class Crash(BaseException):
    """The process dies during a device call."""


class FaultyDevice(FakeDevice):
    def __init__(self):
        super().__init__()
        self.faults = deque()
        self.in_flight = None  # runs once, while a call is in progress

    def apply(self, action, ips):
        ips = list(ips)
        if self.in_flight:
            run, self.in_flight = self.in_flight, None
            run()
        fault = self.faults.popleft() if self.faults else "ok"
        if fault == "partial":
            self.fail_ips = {ip: "rejected" for ip in ips[1::2]}
        if fault in ("ok", "partial"):
            try:
                return super().apply(action, ips)
            finally:
                self.fail_ips = {}
        if fault.startswith("applied_"):
            super().apply(action, ips)
        else:
            self.calls.append((action, ips))
        kind = fault.removeprefix("applied_")
        if kind == "crash":
            raise Crash()
        if kind == "error":
            raise RuntimeError("client bug")
        raise DeviceError(kind, kind)


ips = st.lists(st.sampled_from(POOL), min_size=1, max_size=4, unique=True)
events = st.one_of(
    st.tuples(st.just("block"), ips),
    st.tuples(st.just("unblock"), ips),
    st.tuples(st.just("faults"), st.lists(st.sampled_from(FAULTS), min_size=1, max_size=3)),
    st.tuples(st.just("poll"), st.sampled_from((0, 30, 3600, 90000))),
    st.tuples(st.just("poll"), st.sampled_from((0, 30, 3600))),
    st.tuples(st.sampled_from(("check_ok", "check_fail", "sync", "restart")), st.none()),
)


# Feature: engine-scale-review, Property 7: Decommission deletes only when clean
@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(initial=ips,
       before=st.lists(events, max_size=6),
       during_call=st.booleans(),
       after=st.lists(events, max_size=10),
       forced_removal=st.sampled_from((False, False, False, True)))
def test_prop_07_decommission_deletes_only_when_clean(
        initial, before, during_call, after, forced_removal):
    """**Validates: Requirements 4.3, 4.4, 13.6, 13.7, 15.7**"""
    with temp_db() as (db, monkeypatch):
        clock = FakeClock().install(monkeypatch)
        fleet = FakeFleet().install(monkeypatch)
        device_id = add_device(db, "cisco_ios")
        device = fleet._devices[device_id] = FaultyDevice()
        engine = RulesEngine(db)
        orchestrators = [PushOrchestrator(db)]
        decommissioned_at = []  # number of device calls when cleanup started

        def exists():
            return bool(query(db, "SELECT 1 FROM managed_devices WHERE id = ?",
                              (device_id,)))

        def decommission():
            decommissioned_at.append(len(device.calls))
            engine.decommission_device(device_id)

        def restart():
            orchestrators.append(PushOrchestrator(db))
            orchestrators[-1].reset_in_progress()

        def poll(advance):
            clock.advance(advance)
            recovery.run(db)
            try:
                orchestrators[-1].dispatch_batch(device_id)
            except Crash:
                event("crash during a call")
                restart()

        def check_clean():
            if not exists():
                assert device.present == set(), "deleted while it still held rules"
                return
            if decommissioned_at:
                # 15.7: no add is left to send
                assert query(db, """SELECT 1 FROM operation_queue WHERE action = 'add'
                    AND status IN ('pending', 'in_progress')""") == []
            records = {r["ip"] for r in query(db, "SELECT ip FROM device_records")}
            assert device.present <= records

        def apply(name, value):
            if name == "block":
                engine.process_block(value, "t", skip_invalid=True)
            elif name == "unblock":
                engine.process_unblock(value, "t")
            elif name == "faults":
                device.faults.extend(value)
            elif name == "poll":
                poll(value)
            elif name == "restart":
                restart()
            elif not exists():
                return
            elif name == "check_ok":
                connectivity.record_reached(device_id, by_call=False, db_path=db)
            elif name == "check_fail":
                connectivity.record_unreachable(device_id, by_call=False, db_path=db)
            elif name == "sync":
                engine.onboard_device(device_id)

        engine.process_block(initial, "t")
        for name, value in before:
            apply(name, value)
            check_clean()

        if during_call:
            # Cleanup is requested while a call, such as an initial sync, is running
            def cleanup_in_flight():
                event("decommission during a call")
                decommission()

            device.in_flight = cleanup_in_flight
            poll(3600)
            device.in_flight = None
        if not decommissioned_at:
            decommission()
        check_clean()

        for name, value in after:
            apply(name, value)
            check_clean()

        # No add is sent once the cleanup has started (the running call is earlier)
        assert all(action == "remove"
                   for action, _ in device.calls[decommissioned_at[0] + during_call:])

        if forced_removal and exists():
            event("removed without cleanup")
            engine.decommission_device(device_id, cleanup=False)  # 13.7
            assert not exists()
            for table in ("operation_queue", "device_records", "failed_items"):
                assert query(db, f"SELECT 1 FROM {table}") == []
            return

        # 4.4: the faults end, and the user retries whatever stopped for good
        device.faults.clear()
        for _ in range(6):
            if not exists():
                break
            connectivity.record_reached(device_id, by_call=False, db_path=db)
            with get_db(db) as conn:
                device_records.delete_failures(conn, device_id)
            poll(3600)
            if exists():
                engine.decommission_device(device_id)
                poll(3600)
            check_clean()
        if exists():
            with get_db(db) as conn:
                left = pending_work.pending_removes(conn, device_id)
            raise AssertionError(f"never deleted; pending removes: {left}")
        assert device.present == set()
