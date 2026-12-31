"""Property 23: Check schedule.

Random sequences of monitor ticks, manual tests, dispatch results and setting
changes run against the real ``StatusMonitor``; only the TCP connect and the
clock are replaced. A model of the schedule is compared after every step.

**Validates: Requirements 14.1, 14.2, 14.3, 14.4, 14.5, 17.4, 17.6**
"""

import socket
import tempfile
from concurrent.futures import wait
from datetime import timedelta
from pathlib import Path

import pytest
from hypothesis import HealthCheck, event, given, settings
from hypothesis import strategies as st

from clock_fake import FakeClock
from database import get_db
from engine_fakes import add_device, make_db, query
from services import connectivity
from services.settings import read_setting
from services.status_monitor import StatusMonitor

# Stored values, including ones outside the range that read_setting clamps
MONITOR = (1, 30, 45, 300, 900, 5000, 100000)
CAP = (1, 60, 100, 600, 3600, 7200, 100000)


def stamp(moment, seconds=0):
    return (moment + timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S")


class Model:
    def __init__(self, status):
        self.status = status
        self.delay = None
        self.base = None          # time the next check was scheduled from
        self.offline_since = None

    def schedule(self, delay, now):
        self.delay, self.base = delay, now

    def due(self, now):
        return self.base is None or self.base + timedelta(seconds=self.delay) <= now

    def reschedule(self, monitor, cap):
        if self.base is None:
            return
        if self.status == "offline":
            self.delay = min(max(self.delay, monitor), cap)
        else:
            self.delay = monitor

    def result(self, up, kind, now, monitor, cap):
        """*kind* is ``scheduled``, ``manual`` or ``call``."""
        was_offline = self.status == "offline"
        if up:
            if was_offline or kind == "scheduled":
                self.schedule(monitor, now)
            self.status = "online"
            return
        if not was_offline or self.delay is None:
            self.schedule(monitor, now)
        elif kind == "scheduled":
            self.schedule(min(self.delay * 2, cap), now)
        self.status = "offline"
        self.offline_since = self.offline_since or now


steps = st.lists(st.one_of(
    st.tuples(st.just("tick"), st.booleans()),
    st.tuples(st.just("tick"), st.just(False)),  # long outages
    st.tuples(st.just("manual"), st.booleans()),
    st.tuples(st.just("call"), st.booleans()),
    st.tuples(st.just("monitor_interval"), st.sampled_from(MONITOR)),
    st.tuples(st.just("offline_max_check_interval"), st.sampled_from(CAP)),
    st.tuples(st.just("advance"), st.integers(0, 8000)),
    # Land just before, on, or just after the next check
    st.tuples(st.just("to_due"), st.sampled_from((-1, 0, 1))),
), min_size=1, max_size=30)


# Feature: engine-scale-review, Property 23: Check schedule
@settings(max_examples=100, deadline=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(initial=st.sampled_from(("unknown", "online", "offline")),
       monitor_value=st.sampled_from(MONITOR), cap_value=st.sampled_from(CAP),
       sequence=steps)
def test_check_schedule(initial, monitor_value, cap_value, sequence):
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as directory, \
            pytest.MonkeyPatch.context() as patch:
        db = make_db(Path(directory), patch)
        clock = FakeClock().install(patch)
        network = {"up": True}

        def connect(address, timeout=None):
            if not network["up"]:
                raise ConnectionRefusedError()
            return socket.socket()

        patch.setattr(socket, "create_connection", connect)

        def store(name, value):
            with get_db(db) as conn:
                conn.execute(f"UPDATE app_settings SET {name} = ?", (value,))

        def read():
            with get_db(db) as conn:
                monitor = read_setting(conn, "monitor_interval")
                cap = read_setting(conn, "offline_max_check_interval")
            return monitor, max(monitor, cap)

        store("monitor_interval", monitor_value)
        store("offline_max_check_interval", cap_value)
        # An upgraded offline device has no offline-since or check time
        device_id = add_device(db, status=initial)
        model = Model(initial)
        status_monitor = StatusMonitor(db)
        try:
            for name, value in sequence:
                if name == "advance":
                    clock.advance(value)
                elif name == "to_due":
                    if model.base is not None:
                        due = model.base + timedelta(seconds=model.delay + value)
                        clock.advance(max(0, (due - clock.now()).total_seconds()))
                elif name in ("tick", "manual", "call"):
                    network["up"] = value
                    monitor, cap = read()
                    now = clock.now()
                    if name == "tick":
                        model.reschedule(monitor, cap)
                        due = model.due(now)
                        checks = status_monitor.check_due_devices()
                        assert not wait(checks, 10).not_done
                        assert len(checks) == due
                        if due:
                            event(f"scheduled check, up={value}")
                            if not value and model.delay == cap:
                                event("failed check at the cap")
                            model.result(value, "scheduled", now, monitor, cap)
                    elif name == "manual":
                        [row] = query(db, "SELECT * FROM managed_devices")
                        status = status_monitor.check_and_record(row)
                        assert status == ("online" if value else "offline")
                        model.result(value, "manual", now, monitor, cap)
                    else:
                        record = (connectivity.record_reached if value
                                  else connectivity.record_unreachable)
                        record(device_id, by_call=True, db_path=db)
                        model.result(value, "call", now, monitor, cap)
                else:
                    store(name, value)

                [row] = query(db, "SELECT * FROM managed_devices")
                assert row["status"] == model.status
                assert row["offline_since"] == (
                    model.offline_since and stamp(model.offline_since))
                if model.base is None:
                    assert row["next_check_at"] is None
                elif name == "tick" or name in ("manual", "call"):
                    assert (row["check_delay"], row["next_check_at"]) == (
                        model.delay, stamp(model.base, model.delay))
        finally:
            status_monitor.stop()
