"""Property 8: Device isolation.

Slow devices are held on an event rather than delayed by time, so the test can
tell what reaches the other devices while they are stuck.

**Validates: Requirements 5.1, 5.2, 5.3, 5.4, 5.5**
"""

import shutil
import tempfile
import threading
import time
from pathlib import Path

import pytest
from hypothesis import HealthCheck, event, given, settings
from hypothesis import strategies as st

from clients.errors import DeviceError
from clock_fake import FakeClock
from database import get_db, init_db
from engine_fakes import FakeDevice, FakeFleet, add_device, query
from services import op_queue
from services.push_orchestrator import PushOrchestrator

WAIT = 5
POOL = tuple(f"203.0.113.{n}/32" for n in range(1, 7))
LATE_IP = "198.51.100.1/32"   # queued for a healthy device while others are stuck
EXTRA_IP = "198.51.100.2/32"  # queued behind a running dispatch

ERRORS = {
    "timeout": lambda: DeviceError("timeout", "timed out"),
    "unreachable": lambda: DeviceError("unreachable", "refused"),
    "rejected": lambda: DeviceError("rejected", "rejected"),
    "auth": lambda: DeviceError("auth", "login refused"),
    "crash": lambda: RuntimeError("boom"),
}


class Meter:
    """Counts device calls in progress, overall and per device."""

    def __init__(self):
        self.lock = threading.Lock()
        self.active = {}
        self.max_total = 0
        self.max_per_device = 0

    def enter(self, key):
        with self.lock:
            self.active[key] = self.active.get(key, 0) + 1
            self.max_per_device = max(self.max_per_device, self.active[key])
            self.max_total = max(self.max_total, sum(self.active.values()))

    def leave(self, key):
        with self.lock:
            self.active[key] -= 1


class MeteredDevice(FakeDevice):
    def __init__(self, meter, delay):
        super().__init__()
        self.meter, self.delay = meter, delay

    def apply(self, action, ips):
        self.meter.enter(id(self))
        try:
            time.sleep(self.delay)  # a few milliseconds, so that calls overlap
            return super().apply(action, ips)
        finally:
            self.meter.leave(id(self))


device_plans = st.fixed_dictionaries({
    "behaviour": st.sampled_from(("ok", "ok", "ok", "partial", *ERRORS)),
    "slow": st.booleans(),
    "delay": st.sampled_from((0.0, 0.001, 0.004)),
    "rows": st.lists(st.lists(st.sampled_from(POOL), min_size=1, max_size=3, unique=True),
                     min_size=1, max_size=2),
})


@pytest.fixture(scope="module")
def template(tmp_path_factory):
    """An initialised database, copied for each example."""
    path = tmp_path_factory.mktemp("prop08") / "template.db"
    init_db(str(path))
    return path


def queue(db, device_id, ips):
    with get_db(db) as conn:
        conn.executemany("INSERT OR IGNORE INTO block_entries (ip_address, added_by) "
                         "VALUES (?, 't')", [(ip,) for ip in ips])
        op_queue.enqueue(conn, device_id, "add", ips, "api", "op")


def wait_for_only(orchestrator, held):
    """Wait until no worker is running except those of held devices."""
    with orchestrator._state:
        assert orchestrator._state.wait_for(
            lambda: orchestrator._running_devices <= held, WAIT), "a worker did not finish"


# Feature: engine-scale-review, Property 8: Device isolation
@settings(max_examples=120, deadline=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(plans=st.lists(device_plans, min_size=2, max_size=6), limit=st.integers(1, 4))
def test_prop_08_device_isolation(template, plans, limit):
    """**Validates: Requirements 5.1, 5.2, 5.3, 5.4, 5.5**"""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, \
            pytest.MonkeyPatch.context() as monkeypatch:
        db = str(Path(tmp) / "engine.db")
        shutil.copy(template, db)
        clock = FakeClock().install(monkeypatch)
        fleet = FakeFleet().install(monkeypatch)
        meter = Meter()
        with get_db(db) as conn:
            conn.execute("UPDATE app_settings SET concurrency_limit = ?", (limit,))

        devices, plan_of, wanted = {}, {}, {}
        for plan in plans:
            device_id = add_device(db)
            device = fleet._devices[device_id] = MeteredDevice(meter, plan["delay"])
            devices[device_id], plan_of[device_id] = device, plan
            wanted[device_id] = set()
            for ips in plan["rows"]:
                queue(db, device_id, ips)
                wanted[device_id].update(ips)
            if plan["behaviour"] in ERRORS:
                device.raise_next(ERRORS[plan["behaviour"]](), times=1000)
            elif plan["behaviour"] == "partial":
                device.fail_ips[plan["rows"][0][0]] = "rejected"
            if plan["slow"]:
                device.hold()
        held = {i for i, plan in plan_of.items() if plan["slow"]}
        healthy = {i for i, plan in plan_of.items()
                   if plan["behaviour"] in ("ok", "partial")}

        orchestrator = PushOrchestrator(db)

        def poll():
            orchestrator.process_pending_operations()
            with orchestrator._state:
                assert len(orchestrator._running_devices) <= limit

        try:
            for _ in range(len(devices) + 1):
                poll()
                wait_for_only(orchestrator, held)

            if len(held) < limit:
                event("a slot stays free")
                for device_id, device in devices.items():
                    assert device.entered.wait(WAIT), f"device {device_id} got no work"
                free_healthy = sorted(healthy - held)
                if free_healthy:  # one poll is enough for new work (5.1)
                    target = free_healthy[0]
                    queue(db, target, [LATE_IP])
                    wanted[target].add(LATE_IP)
                    poll()
                    wait_for_only(orchestrator, held)
                    assert LATE_IP in devices[target].present
            else:
                event("held devices fill every slot")

            with orchestrator._state:
                stuck = set(orchestrator._running_devices)
            assert stuck <= held
            if len(held) >= limit:
                assert len(stuck) == limit

            # More work and a long wait must not start a second dispatch (5.2, 5.4)
            for device_id in stuck:
                assert devices[device_id].entered.wait(WAIT)
                queue(db, device_id, [EXTRA_IP])
                wanted[device_id].add(EXTRA_IP)
            clock.advance(3600)
            for _ in range(2):
                poll()
                wait_for_only(orchestrator, held)
            for device_id in stuck:
                assert len(devices[device_id].calls) == 1
                assert query(db, "SELECT COUNT(*) AS n FROM operation_queue WHERE "
                                 "device_id = ? AND status = 'in_progress'",
                             (device_id,)) == [{"n": 1}]

            for device in devices.values():
                device.release()
            for _ in range(3 * len(devices) + 5):
                assert orchestrator.wait_idle(WAIT)
                poll()
            assert orchestrator.wait_idle(WAIT)
        finally:
            for device in devices.values():
                device.release()
            orchestrator.stop()
            orchestrator.wait_idle(WAIT)
            orchestrator._pool.shutdown(wait=False)

        assert meter.max_per_device <= 1
        assert meter.max_total <= limit
        for device_id, device in devices.items():
            statuses = [r["status"] for r in query(
                db, "SELECT status FROM operation_queue WHERE device_id = ?", (device_id,))]
            assert "in_progress" not in statuses
            bad = set(device.fail_ips)
            if device_id in healthy:
                assert device.present == wanted[device_id] - bad
                if not bad:
                    assert set(statuses) == {"completed"}
            else:
                assert device.present == set()
                assert "completed" not in statuses
