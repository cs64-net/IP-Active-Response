"""The state is read before the sweep or Recovery queues removals (E-59)."""

import threading

import pytest

from clients.errors import DeviceError
from database import get_db
from services import push_orchestrator, recovery
from services.queue_processor import QueueProcessor
from services.reconciliation_engine import ReconciliationEngine
from services.rules_engine import RulesEngine
from tests.clock_fake import FakeClock
from tests.engine_fakes import add_device, make_db, query
from tests.fake_routes import FakeLinux, Route

WAIT = 10
GONE, THERE, ADD = "203.0.113.1/32", "203.0.113.2/32", "203.0.113.3/32"
PAST = "2000-01-01 00:00:00"


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


@pytest.fixture
def clock(monkeypatch):
    return FakeClock().install(monkeypatch)


@pytest.fixture
def linux(monkeypatch):
    """A Linux host holding THERE; the app has records for GONE and THERE."""
    device = FakeLinux(Route(THERE, proto="201"))
    client = device.install(monkeypatch)
    monkeypatch.setitem(push_orchestrator.CLIENT_REGISTRY, "linux", lambda d: client)
    monkeypatch.setattr(ReconciliationEngine, "get_actual_state",
                        lambda self, d: client.get_route_table())
    device.client = client
    return device


def setup(db, records=(GONE, THERE), listed=(ADD,), **columns):
    device_id = add_device(db, **columns)
    with get_db(db) as conn:
        conn.executemany("INSERT INTO block_entries (ip_address, added_by) VALUES (?, 't')",
                         [(i,) for i in listed])
        conn.executemany(
            "INSERT INTO device_records (device_id, ip, confirmed) VALUES (?, ?, 1)",
            [(device_id, i) for i in records])
    return device_id


def queued(db):
    return [(r["action"], r["ip_addresses"]) for r in
            query(db, "SELECT * FROM operation_queue ORDER BY id")]


def recorded(db):
    return {r["ip"] for r in query(db, "SELECT ip FROM device_records")}


def row(action, ip):
    return (action, f'["{ip}"]')


def sweep(db):
    ReconciliationEngine(db).run_reconciliation()


# Each path that queues removals from records, as device columns
PATHS = {
    "sweep": {},
    "recovery": {"recovery_pending": 1},
    "repush": {"last_full_push_at": PAST},
}


def take(db, path):
    sweep(db) if path == "sweep" else recovery.run(db)


@pytest.mark.parametrize("path", PATHS)
def test_e59_absent_ips_are_settled_before_removals_are_queued(db, clock, linux, path):
    setup(db, **PATHS[path])

    take(db, path)

    assert queued(db) == [row("remove", THERE), row("add", ADD)]
    assert GONE not in recorded(db) and THERE in recorded(db)


@pytest.mark.parametrize("path", PATHS)
def test_e59_failed_read_queues_adds_only_and_keeps_records(db, clock, linux, monkeypatch, path):
    setup(db, **PATHS[path])

    def refuse():
        raise DeviceError("rejected", "cannot list routes")

    with monkeypatch.context() as patch:
        patch.setattr(linux.client, "get_route_table", refuse)
        take(db, path)

    assert queued(db) == [row("add", ADD)]
    assert {GONE, THERE} <= recorded(db)

    clock.advance(1)
    sweep(db)  # next time

    assert queued(db) == [row("add", ADD), row("remove", THERE)]
    assert GONE not in recorded(db)


def test_e59_unreachable_recovery_read_takes_the_device_offline(db, clock, linux, monkeypatch):
    setup(db, recovery_pending=1)

    def refuse():
        raise DeviceError("unreachable", "refused")

    monkeypatch.setattr(linux.client, "get_route_table", refuse)
    recovery.run(db)

    assert queued(db) == [] and {GONE, THERE} <= recorded(db)
    assert query(db, "SELECT status FROM managed_devices") == [{"status": "offline"}]


@pytest.mark.parametrize("answers", [True, False])
def test_e59_forced_attempt_reads_before_it_removes(db, clock, linux, monkeypatch, answers):
    setup(db, listed=(), status="offline", offline_since=PAST)
    reads = []
    read = linux.client.get_route_table

    def get_route_table():
        reads.append(1)
        if not answers:
            raise DeviceError("auth", "login refused")
        return read()

    monkeypatch.setattr(linux.client, "get_route_table", get_route_table)

    recovery.run(db)
    recovery.run(db)

    assert len(reads) == (2 if answers else 1)  # answered: forced read, then Recovery
    assert queued(db) == ([row("remove", THERE)] if answers else [])
    assert (GONE in recorded(db)) is not answers


def test_e59_sweep_does_not_read_for_removals_while_the_device_is_in_use(db, linux):
    device_id = setup(db)

    with push_orchestrator.PushOrchestrator(db)._get_device_lock(device_id):
        sweep(db)

    assert queued(db) == [row("add", ADD)]
    assert {GONE, THERE} <= recorded(db)


@pytest.mark.parametrize("records", [(GONE, THERE), ()])
def test_e59_sweep_never_reads_a_device_in_use(db, linux, monkeypatch, records):
    device_id = setup(db, records=records)
    reads = []
    monkeypatch.setattr(linux.client, "get_route_table", lambda: reads.append(1))

    with push_orchestrator.PushOrchestrator(db)._get_device_lock(device_id):
        sweep(db)

    assert reads == []
    assert queued(db) == [row("add", ADD)]


def test_e59_device_worker_waits_while_the_sweep_reads(db, linux, monkeypatch):
    device_id = setup(db)
    lock = push_orchestrator.device_lock(device_id)
    held = []
    read = linux.client.get_route_table

    def get_route_table():
        held.append(lock.locked())
        return read()

    monkeypatch.setattr(linux.client, "get_route_table", get_route_table)

    sweep(db)

    assert held and all(held)
    assert not lock.locked()


def test_e59_recovery_read_runs_on_a_device_worker(db, clock, linux, monkeypatch):
    setup(db, recovery_pending=1)
    release = threading.Event()
    read = linux.client.get_route_table

    def slow():
        assert release.wait(WAIT)
        return read()

    monkeypatch.setattr(linux.client, "get_route_table", slow)
    processor = QueueProcessor(db)

    processor.poll()  # returns while the read is held
    assert queued(db) == []
    release.set()
    assert processor.orchestrator.wait_idle(WAIT)

    assert queued(db) == [row("remove", THERE), row("add", ADD)]


def test_e59_normal_unblock_queues_its_removal_without_a_read(db, linux):
    setup(db, listed=(GONE,), records=(GONE,))

    RulesEngine(db).process_unblock([GONE], "tester")

    assert queued(db) == [row("remove", GONE)]
    assert linux.commands == []
