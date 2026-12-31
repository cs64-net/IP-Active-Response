"""Property 19: Outages use no attempts and queue nothing.

One device is unreachable for a generated time while requests, polls, checks
and restarts happen. A second device stays healthy with ``concurrency_limit``
1, so it is delayed if the unreachable device takes a dispatch slot.

**Validates: Requirements 12.1, 12.2, 12.3, 12.4, 12.8, 12.9, 18.2**
"""

from datetime import timedelta

from hypothesis import HealthCheck, event, given, settings
from hypothesis import strategies as st

from clients.errors import DeviceError
from clock_fake import FakeClock
from database import get_db
from engine_fakes import FakeDevice, FakeFleet, add_device, query
from engine_model import temp_db
from services import connectivity, pending_work, settings as engine_settings
from services.queue_processor import QueueProcessor
from services.rules_engine import _UNFINISHED, RulesEngine

WAIT = 10
INTERVAL = engine_settings.SETTINGS["offline_max_check_interval"].default
POOL = tuple(f"203.0.113.{n}/32" for n in range(1, 7))


class Crash(BaseException):
    """The process dies during a device call."""


class Device(FakeDevice):
    down = False
    crash = False

    def apply(self, action, ips):
        if not (self.down or self.crash):
            return super().apply(action, ips)
        self.calls.append((action, list(ips)))
        if self.crash:
            self.crash = False
            raise Crash()
        raise DeviceError("unreachable", "connection refused")


ips = st.lists(st.sampled_from(POOL), min_size=1, max_size=4, unique=True)
durations = st.one_of(
    st.sampled_from((0, 30, INTERVAL - 1, INTERVAL, 25 * 3600, 10 ** 8)),
    st.integers(0, 10 ** 6))
events = st.one_of(
    st.tuples(st.just("block"), ips),
    st.tuples(st.just("unblock"), ips),
    st.tuples(st.just("poll"), durations),
    st.tuples(st.just("poll"), durations),
    st.tuples(st.sampled_from(("sync", "check_fail", "restart", "crash")), st.none()),
)


# Feature: engine-scale-review, Property 19: Outages use no attempts and queue nothing
@settings(max_examples=120, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(synced=ips,
       queued_block=ips,
       queued_unblock=ips,
       crash_first=st.booleans(),
       detected_by=st.sampled_from(("dispatch", "check")),
       outage=st.lists(events, max_size=12))
def test_prop_19_outages_use_no_attempts_and_queue_nothing(
        synced, queued_block, queued_unblock, crash_first, detected_by, outage):
    """**Validates: Requirements 12.1, 12.2, 12.3, 12.4, 12.8, 12.9, 18.2**"""
    with temp_db() as (db, monkeypatch):
        clock = FakeClock().install(monkeypatch)
        fleet = FakeFleet().install(monkeypatch)
        with get_db(db) as conn:
            conn.execute("UPDATE app_settings SET concurrency_limit = 1")
        device_id = add_device(db, "cisco_ios")
        healthy_id = add_device(db, "cisco_ios")
        device = fleet._devices[device_id] = Device()
        healthy = fleet.device(healthy_id)
        engine = RulesEngine(db)
        processors = [QueueProcessor(db)]
        listed = set()

        def block(values):
            listed.update(engine.process_block(values, "t", skip_invalid=True)["ips_added"])

        def unblock(values):
            listed.difference_update(engine.process_unblock(values, "t")["ips_removed"])

        def poll():
            processors[-1].poll()
            assert processors[-1].orchestrator.wait_idle(WAIT)

        def restart():
            processors[-1].orchestrator._pool.shutdown(wait=False)
            processors.append(QueueProcessor(db))
            processors[-1].orchestrator.reset_in_progress()

        def unfinished():
            return query(db, f"SELECT * FROM operation_queue WHERE device_id = ? "
                             f"AND {_UNFINISHED}", (device_id,))

        def state():
            return query(db, "SELECT status, offline_since FROM managed_devices "
                             "WHERE id = ?", (device_id,))[0]

        def pending():
            with get_db(db) as conn:
                return (set(pending_work.pending_adds(conn, device_id)),
                        set(pending_work.pending_removes(conn, device_id)))

        try:
            block(synced)
            poll()
            poll()
            block(queued_block)
            unblock(queued_unblock)

            if crash_first and unfinished():
                event("crash before the outage")
                device.crash = True
                poll()
                poll()  # the healthy device may have had the only slot
                if not device.crash:
                    restart()
                    assert {r["status"] for r in unfinished()} <= {"pending", "failed"}
                device.crash = False

            device.down = True
            if detected_by == "dispatch" and unfinished():
                poll()
                poll()
            if state()["status"] != "offline":
                connectivity.record_unreachable(device_id, by_call=False, db_path=db)

            # What the device may hold, from the records left when it went offline
            rows = query(db, "SELECT ip, confirmed FROM device_records WHERE device_id = ?",
                         (device_id,))
            recorded = {r["ip"] for r in rows}
            confirmed = {r["ip"] for r in rows if r["confirmed"]}
            assert device.present <= recorded
            since = state()["offline_since"]
            last_call = query(db, "SELECT last_attempt_at FROM managed_devices "
                                  "WHERE id = ?", (device_id,))[0]["last_attempt_at"]

            def stamp(offset=0):
                return (clock.now() - timedelta(seconds=offset)).strftime("%Y-%m-%d %H:%M:%S")

            def check():
                assert state() == {"status": "offline", "offline_since": since}
                assert unfinished() == []
                assert query(db, "SELECT 1 FROM operation_queue "
                                 "WHERE attempt_count != 0") == []
                assert query(db, "SELECT 1 FROM failed_items") == []
                assert pending() == (listed - confirmed, recorded - listed)

            def offline_call():
                """Apply the model's view of the one call just made."""
                nonlocal last_call
                action, sent = device.calls[-1]
                (recorded.update if action == "add" else confirmed.difference_update)(sent)
                last_call = stamp()

            check()
            for name, value in outage:
                before = len(device.calls)
                if name == "block":
                    block(value)
                elif name == "unblock":
                    unblock(value)
                elif name == "sync":
                    engine.onboard_device(device_id)
                elif name == "check_fail":
                    connectivity.record_unreachable(
                        device_id, scheduled_check=True, db_path=db)
                elif name == "restart":
                    kept = (state(), pending())
                    restart()
                    assert (state(), pending()) == kept
                elif name == "poll":
                    clock.advance(value)
                    due = any(pending()) and (last_call or since) <= stamp(INTERVAL)
                    poll()
                    if not due:  # no slot is taken, so one poll serves the healthy device
                        assert healthy.present == listed
                    poll()
                    assert len(device.calls) - before == int(due)
                    if due:
                        event("forced attempt")
                        offline_call()
                elif name == "crash":
                    # The process dies during a forced attempt, then starts again
                    clock.advance(INTERVAL)
                    if any(pending()):
                        event("crash during a forced attempt")
                        device.crash = True
                        poll()
                        poll()
                        assert len(device.calls) == before + 1
                        offline_call()
                        assert [r["status"] for r in unfinished()] == ["in_progress"]
                        restart()
                        assert [r["status"] for r in unfinished()] == ["pending"]
                        poll()
                        poll()
                        offline_call()
                if name not in ("poll", "crash"):
                    assert len(device.calls) == before
                check()

            # The device returns: nothing that was waiting has been lost
            device.down = False
            connectivity.record_reached(device_id, by_call=False, db_path=db)
            for _ in range(4):
                clock.advance(INTERVAL)
                poll()
            assert device.present == listed
            assert healthy.present == listed
            assert pending() == (set(), set())
        finally:
            processors[-1].orchestrator._pool.shutdown(wait=False)
