"""Property 48: Failure threshold.

A model of the consecutive failed check count and the device status is compared
with the device row after every check and device call, under generated
thresholds. Checks run through ``StatusMonitor`` and calls through the queue;
only the SSH TCP connect and the device client are faked.

**Validates: Requirements 14.9, 14.10, 14.11**
"""

import socket

from hypothesis import HealthCheck, event, given, settings
from hypothesis import strategies as st

from clients.errors import DeviceError
from clock_fake import FakeClock
from database import get_db
from engine_fakes import FakeFleet, add_device, query
from engine_model import temp_db
from services import op_queue
from services.queue_processor import QueueProcessor
from services.rules_engine import RulesEngine
from services.status_monitor import StatusMonitor

WAIT = 10
# Longer than any release delay and the forced attempt interval (3600 s default)
PAST_EVERY_DELAY = 3600

CONNECT_FAILURES = (ConnectionRefusedError("refused"), socket.timeout("timed out"),
                    socket.gaierror("name not known"))
# How the device answers a bulk call. "rejected", "auth" and "timeout" reach it;
# an unclassified exception ("crash") says nothing about that.
CALL_RESULTS = ("ok", "rejected", "auth", "timeout", "unreachable", "crash")

events = st.one_of(
    # (event, scheduled check or not)
    st.tuples(st.just("check_fail"), st.booleans()),
    st.tuples(st.just("check_fail"), st.booleans()),  # weighted, to reach high thresholds
    st.tuples(st.just("check_ok"), st.booleans()),
    st.tuples(st.just("block"), st.none()),
    st.tuples(st.just("call"), st.sampled_from(CALL_RESULTS)),
)


# Feature: engine-scale-review, Property 48: Failure threshold
@settings(max_examples=200, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(threshold=st.integers(1, 10),
       initial=st.sampled_from(("online", "unknown")),
       sequence=st.lists(events, min_size=1, max_size=25),
       failure=st.sampled_from(CONNECT_FAILURES))
def test_prop_48_failure_threshold(threshold, initial, sequence, failure):
    """**Validates: Requirements 14.9, 14.10, 14.11**"""
    with temp_db() as (db, monkeypatch):
        clock = FakeClock().install(monkeypatch)
        fleet = FakeFleet().install(monkeypatch)
        reachable = [True]

        def connects(hostname, port, timeout):
            if reachable[0]:
                return True
            raise failure

        monkeypatch.setattr(StatusMonitor, "_connects", staticmethod(connects))
        with get_db(db) as conn:
            conn.execute(
                """UPDATE app_settings SET offline_failure_threshold = ?,
                   full_resync_after_offline_hours = 0, full_resync_interval_hours = 0""",
                (threshold,))
        device_id = add_device(db, "cisco_ios", status=initial)
        device = fleet.device(device_id)
        monitor = StatusMonitor(db)
        processor = QueueProcessor(db)
        engine = RulesEngine(db)
        blocked = []
        # The model
        status, failed = initial, 0

        def block():
            ip = f"10.0.0.{len(blocked) + 1}/32"
            blocked.append(ip)
            engine.process_block([ip], "t")

        def row():
            return query(db, "SELECT * FROM managed_devices WHERE id = ?", (device_id,))[0]

        def operations():
            return query(db, "SELECT * FROM operation_queue ORDER BY id")

        def unfinished():
            return query(db, f"SELECT 1 FROM operation_queue WHERE {op_queue.UNFINISHED}")

        try:
            block()  # there is unfinished work from the start
            for name, value in sequence:
                if name == "block":
                    block()
                elif name in ("check_fail", "check_ok"):
                    reachable[0] = name == "check_ok"
                    before, work = row()["status"], operations()
                    monitor.check_and_record(row(), scheduled=value)
                    if reachable[0]:  # 14.11
                        status, failed = "online", 0
                    else:
                        failed += 1
                        if status != "offline" and failed >= threshold:  # 14.9
                            status = "offline"
                            assert unfinished() == []
                            event("offline at the threshold")
                        elif status != "offline":  # 14.10
                            assert (row()["status"], operations()) == (before, work)
                            event("below the threshold" + (" with work" if work else ""))
                else:
                    # A new IP gives the call something to send. The wait passes
                    # any recovery delay, and forces an attempt on an offline device
                    block()
                    clock.advance(PAST_EVERY_DELAY)
                    if value != "ok":
                        error = (RuntimeError("unexpected") if value == "crash"
                                 else DeviceError(value, "injected"))
                        device.raise_next(error, times=1000)  # every call of this poll
                    calls = len(device.calls)
                    processor.poll()
                    assert processor.orchestrator.wait_idle(WAIT)
                    device._errors.clear()
                    assert len(device.calls) > calls, "no call reached the fake device"
                    if value == "unreachable":
                        status = "offline"  # at once, whatever the count
                    elif value != "crash":  # 14.11
                        event("call reached" + (" offline device" if status == "offline"
                                                else " after failed checks" if failed
                                                else ""))
                        status, failed = "online", 0
                state = row()
                assert (state["status"], state["failed_checks"]) == (status, failed)
        finally:
            processor.orchestrator._pool.shutdown(wait=False)
