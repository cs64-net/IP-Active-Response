"""Property 22: Recovery backoff and forced attempt.

A model of the release delay and the attempt times is compared with the device
row after every check result, request and poll, under generated settings.

**Validates: Requirements 12.5, 12.6, 12.7**
"""

from datetime import timedelta

from hypothesis import HealthCheck, event, example, given, settings
from hypothesis import strategies as st

from clients.errors import DeviceError
from clock_fake import FakeClock
from database import get_db
from engine_fakes import FakeDevice, FakeFleet, add_device, query
from engine_model import temp_db
from services import connectivity, pending_work
from services.queue_processor import QueueProcessor
from services.rules_engine import _UNFINISHED, RulesEngine

WAIT = 10


class Device(FakeDevice):
    down = False

    def apply(self, action, ips):
        if not self.down:
            return super().apply(action, ips)
        self.calls.append((action, list(ips)))
        raise DeviceError("unreachable", "connection refused")


# Times are given in units of the generated settings, to land on both sides of them
waits = st.tuples(st.sampled_from(("seconds", "base", "cap", "release")),
                  st.sampled_from((-1, 0, 1)))
events = st.one_of(
    st.tuples(st.just("block"), st.none()),
    st.tuples(st.just("poll"), waits),
    st.tuples(st.just("check_ok"), st.booleans()),
    st.tuples(st.just("check_fail"), st.booleans()),
    st.tuples(st.just("reachable"), st.booleans()),
    # A check sees the device, then the queued work cannot reach it
    st.tuples(st.just("failed_recovery"), st.none()),
)


# Feature: engine-scale-review, Property 22: Recovery backoff and forced attempt
@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(base=st.one_of(st.sampled_from((5, 30, 3600)), st.integers(5, 3600)),
       cap=st.one_of(st.sampled_from((60, 3600, 86400)), st.integers(60, 86400)),
       sequence=st.lists(events, min_size=1, max_size=20))
@example(base=5, cap=86400,  # a day passes: the default periodic re-push would be due
         sequence=[("poll", ("seconds", -1)), ("poll", ("cap", 0))])
def test_prop_22_recovery_backoff_and_forced_attempt(base, cap, sequence):
    """**Validates: Requirements 12.5, 12.6, 12.7**"""
    with temp_db() as (db, monkeypatch):
        clock = FakeClock().install(monkeypatch)
        fleet = FakeFleet().install(monkeypatch)
        with get_db(db) as conn:
            # Both full re-sends off: they add calls of their own (Properties 20 and 36)
            conn.execute(
                """UPDATE app_settings SET retry_backoff_base = ?,
                   offline_max_check_interval = ?, full_resync_after_offline_hours = 0,
                   full_resync_interval_hours = 0""",
                (base, cap))
        device_id = add_device(db, "cisco_ios")
        device = fleet._devices[device_id] = Device()
        engine = RulesEngine(db)
        processor = QueueProcessor(db)
        blocked = []
        # The model; times are datetimes of the fake clock
        m = {"offline": False, "recovering": False, "since": None,
             "release": None, "delay": 0, "attempt": None}

        def stamp(value):
            return value and value.strftime("%Y-%m-%d %H:%M:%S")

        def block():
            ip = f"10.0.0.{len(blocked) + 1}/32"
            blocked.append(ip)
            engine.process_block([ip], "t")

        def rows():
            return query(db, f"SELECT 1 FROM operation_queue WHERE {_UNFINISHED}")

        def pending():
            with get_db(db) as conn:
                return pending_work.pending_adds(conn, device_id)

        def go_offline():
            m["since"] = m["since"] or clock.now()
            m["offline"], m["recovering"] = True, False

        def check_ok(scheduled):
            connectivity.record_reached(
                device_id, by_call=False, scheduled_check=scheduled, db_path=db)
            if m["offline"]:
                m["offline"], m["recovering"] = False, True
                m["release"] = m["release"] or clock.now()

        def check_fail(scheduled):
            connectivity.record_unreachable(
                device_id, by_call=False, scheduled_check=scheduled, db_path=db)
            go_offline()

        def poll():
            now = clock.now()
            releasing = (not m["offline"] and m["recovering"]
                         and (m["release"] is None or m["release"] <= now))
            tried = m["attempt"] or m["since"]
            forced = (m["offline"] and not rows() and bool(pending())
                      and tried <= now - timedelta(seconds=cap))
            # 12.5: recovered work is sent in the first poll after the delay
            expected = forced or bool(rows()) or (releasing and bool(pending()))
            if releasing:
                m["recovering"], m["since"] = False, None
                if not pending():
                    m["release"] = None

            before = len(device.calls)
            processor.poll()
            assert processor.orchestrator.wait_idle(WAIT)

            assert (len(device.calls) > before) == expected
            if forced:
                event("forced attempt")
                assert len(device.calls) == before + 1
                m["attempt"] = now  # 12.7
            if not expected:
                return
            if not device.down:  # 12.6: a call that reaches the device resets
                m["release"], m["delay"], m["attempt"] = None, 0, now
                if m["offline"]:
                    m["offline"], m["recovering"] = False, True
                    m["release"] = None
                return
            assert len(device.calls) == before + 1
            m["attempt"] = now
            if not m["offline"] and m["release"] is not None:  # a failed recovery
                m["delay"] = min(m["delay"] * 2 or base, cap)
                m["release"] = now + timedelta(seconds=m["delay"])
                event("delay at cap" if m["delay"] == cap else
                      "delay doubled" if m["delay"] > base else "first delay")
            go_offline()

        def check_state():
            row = query(db, "SELECT * FROM managed_devices WHERE id = ?", (device_id,))[0]
            assert (row["status"] == "offline", bool(row["recovery_pending"]),
                    row["release_not_before"], row["release_delay"] or 0,
                    row["last_attempt_at"]) == (
                m["offline"], m["recovering"], stamp(m["release"]), m["delay"],
                stamp(m["attempt"]))
            if m["offline"] or m["recovering"]:
                assert rows() == []

        try:
            block()
            for name, value in sequence:
                if name == "block":
                    block()
                elif name == "reachable":
                    device.down = not value
                elif name == "check_ok":
                    check_ok(value)
                elif name == "check_fail":
                    check_fail(value)
                elif name == "failed_recovery":
                    device.down = True
                    check_fail(False)
                    block()
                    check_ok(False)
                    check_state()
                    if m["release"] > clock.now():
                        poll()  # still waiting: nothing is sent
                        clock.advance((m["release"] - clock.now()).total_seconds())
                    poll()
                else:
                    unit, offset = value
                    left = (m["release"] - clock.now()).total_seconds() if m["release"] else 0
                    seconds = {"seconds": 1, "base": base, "cap": cap,
                               "release": left}[unit]
                    clock.advance(max(0, seconds + offset))
                    poll()
                check_state()

            # 12.7: whatever the checks said, waiting work is attempted within the cap
            device.down = False
            if m["offline"] and pending():
                before = len(device.calls)
                clock.advance(cap)
                poll()
                assert len(device.calls) == before + 1
        finally:
            processor.orchestrator._pool.shutdown(wait=False)
