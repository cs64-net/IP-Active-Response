"""Property 36: Periodic full re-push.

**Validates: Requirements 13.13, 17.6**

The model tracks when each device was last pushed and what has been delivered
to it, and predicts exactly which IPs every poll sends. Blocklist changes are
dispatched at once, so a poll sends only recovery and re-push work. The full
resync after a long outage is disabled, so only the re-push repeats IPs.
"""

from datetime import timedelta

from hypothesis import example, given, settings
from hypothesis import strategies as st

from clients.errors import DeviceError
from clock_fake import FakeClock
from database import get_db
from engine_fakes import FakeDevice, FakeFleet, add_device
from engine_model import temp_db
from services import connectivity, device_records
from services.queue_processor import QueueProcessor
from services.rules_engine import RulesEngine

WAIT = 10
HOUR = 3600
POOL = tuple(f"203.0.113.{n}/32" for n in range(1, 6))
DEVICES = 2


class Device(FakeDevice):
    down = False

    def __init__(self):
        super().__init__()
        self.added = []     # IPs of the add calls that reached the device
        self.tried = set()  # IPs of the removals attempted while it was down

    def apply(self, action, ips):
        if self.down:
            if action == "remove":
                self.tried.update(ips)
            raise DeviceError("unreachable", "connection refused")
        if action == "add":
            self.added.extend(ips)
        return super().apply(action, ips)


ips = st.lists(st.sampled_from(POOL), min_size=1, max_size=3, unique=True)
intervals = st.sampled_from((0, 1, 2, 24, 720))
device = st.integers(0, DEVICES - 1)
advances = st.one_of(
    st.sampled_from((0, HOUR - 1, HOUR, 2 * HOUR, 24 * HOUR - 1, 24 * HOUR, 720 * HOUR)),
    st.integers(0, 100 * HOUR))
event = st.one_of(
    st.tuples(st.just("poll"), advances),
    st.tuples(st.just("poll"), advances),
    st.tuples(st.sampled_from(("block", "unblock")), ips),
    st.tuples(st.sampled_from(("outage", "recover", "reboot")), device),
    st.tuples(st.just("exclude"), st.tuples(device, st.sampled_from(POOL))),
    st.tuples(st.just("interval"), intervals),
    st.tuples(st.just("restart"), st.none()),
)


# Feature: engine-scale-review, Property 36: Periodic full re-push
@settings(max_examples=150, deadline=None)
@given(interval=intervals, first=ips, sequence=st.lists(event, min_size=1, max_size=16))
@example(interval=0, first=["203.0.113.2/32"],  # blocked before Recovery has run
         sequence=[("outage", 0), ("recover", 0), ("block", ["203.0.113.1/32"])])
@example(interval=2, first=["203.0.113.3/32"],  # forced removal tried while down
         sequence=[("outage", 0), ("unblock", ["203.0.113.3/32"]), ("poll", 3600),
                   ("block", ["203.0.113.1/32", "203.0.113.2/32", "203.0.113.3/32"])])
@example(interval=1, first=["203.0.113.3/32"],  # re-push while the IP is excluded
         sequence=[("exclude", (0, "203.0.113.3/32")), ("poll", 3600), ("outage", 0),
                   ("unblock", ["203.0.113.3/32"]), ("block", ["203.0.113.3/32"]),
                   ("recover", 0)])
def test_prop_36_periodic_full_repush(interval, first, sequence):
    """**Validates: Requirements 13.13, 17.6**"""
    with temp_db() as (db, monkeypatch):
        clock = FakeClock().install(monkeypatch)
        fleet = FakeFleet().install(monkeypatch)
        with get_db(db) as conn:
            conn.execute("UPDATE app_settings SET full_resync_after_offline_hours = 0, "
                         "full_resync_interval_hours = ?", (interval,))
        ids = [add_device(db, "cisco_ios") for _ in range(DEVICES)]
        leaving = add_device(db, "cisco_ios", decommissioning=1)
        devices = [fleet._devices.setdefault(i, Device()) for i in ids]
        fleet._devices[leaving] = Device()
        engine = RulesEngine(db)
        processors = [QueueProcessor(db)]

        listed = set()
        last = [None] * DEVICES                        # time of the last full push
        delivered = [set() for _ in range(DEVICES)]    # confirmed records
        excluded = [set() for _ in range(DEVICES)]
        recovering = set()  # reachable again, but sent nothing until Recovery runs

        def drain():
            """Send what a request queued, without recovery or the re-push."""
            orchestrator = processors[-1].orchestrator
            orchestrator.process_pending_operations()
            assert orchestrator.wait_idle(WAIT)

        def request(kind, values):
            if kind == "block":
                new = engine.process_block(values, "t", skip_invalid=True)["ips_added"]
                listed.update(new)
                for n, d in enumerate(devices):
                    excluded[n].difference_update(new)  # a block ends an exclusion
                    if not d.down and n not in recovering:
                        delivered[n].update(new)
            else:
                gone = engine.process_unblock(values, "t")["ips_removed"]
                listed.difference_update(gone)
                for n, d in enumerate(devices):
                    excluded[n].difference_update(gone)
                    if not d.down and n not in recovering:
                        delivered[n].difference_update(gone)
            drain()

        def poll():
            now = clock.now()
            expected = []
            for n, d in enumerate(devices):
                if d.down:
                    expected.append(None)
                    continue
                recovering.discard(n)
                delivered[n] &= listed      # recovery removes unlisted IPs
                wanted = listed - excluded[n] - delivered[n]
                if interval and last[n] is None:
                    last[n] = now           # only starts the interval
                elif interval and now - last[n] >= timedelta(hours=interval):
                    wanted = listed - excluded[n]
                    delivered[n].clear()    # every record is unconfirmed (13.13)
                    last[n] = now
                delivered[n] |= wanted
                expected.append(sorted(wanted))
            for d in devices:
                d.added.clear()

            processors[-1].poll()
            assert processors[-1].orchestrator.wait_idle(WAIT)

            for n, (d, wanted) in enumerate(zip(devices, expected)):
                if wanted is not None:
                    assert sorted(d.added) == wanted
                # A forced attempt: sending a removal unconfirms the record (13.10)
                assert not d.tried & listed
                delivered[n] -= d.tried
                d.tried.clear()
            assert fleet.device(leaving).added == []

        try:
            request("block", first)
            for kind, value in [("poll", 0), *sequence, ("poll", 0)]:
                if kind == "poll":
                    clock.advance(value)
                    poll()
                elif kind in ("block", "unblock"):
                    request(kind, value)
                elif kind == "outage":
                    devices[value].down = True
                    connectivity.record_unreachable(ids[value], by_call=False, db_path=db)
                elif kind == "recover" and devices[value].down:
                    devices[value].down = False
                    connectivity.record_reached(ids[value], by_call=False, db_path=db)
                    recovering.add(value)
                elif kind == "reboot":
                    devices[value].present.clear()
                elif kind == "exclude":
                    n, ip = value
                    if ip in listed:
                        with get_db(db) as conn:
                            device_records.record_failures(
                                conn, ids[n], "add", [ip], "capacity")
                        excluded[n].add(ip)
                elif kind == "interval":
                    interval = value
                    with get_db(db) as conn:
                        conn.execute(
                            "UPDATE app_settings SET full_resync_interval_hours = ?",
                            (value,))
                elif kind == "restart":
                    processors[-1].orchestrator._pool.shutdown(wait=False)
                    processors.append(QueueProcessor(db))
                    processors[-1].orchestrator.reset_in_progress()

            # A rebooted device has everything again once its push falls due
            if interval:
                for value, d in enumerate(devices):
                    if d.down:
                        d.down = False
                        connectivity.record_reached(ids[value], by_call=False, db_path=db)
                poll()
                for d in devices:
                    d.present.clear()
                clock.advance(interval * HOUR)
                poll()
                for n, d in enumerate(devices):
                    assert d.present == listed - excluded[n]
        finally:
            processors[-1].orchestrator._pool.shutdown(wait=False)
