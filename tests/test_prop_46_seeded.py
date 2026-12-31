"""Property 46: Seeded removals match the device.

**Validates: Requirements 28.1, 28.2, 28.3, 28.4, 28.5, 28.6, 28.7**
"""
import json
import tempfile
from contextlib import contextmanager
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from clients.errors import DeviceError
from database import get_db
from services import pending_work, push_orchestrator
from services.queue_processor import QueueProcessor
from tests.engine_fakes import FakeFleet, add_device, make_db, query
from tests.fake_routes import FakeLinux, PfRoute, Route
from tests.test_client_pfsense import alias
from tests.test_client_pfsense_state import FakeBoth

IPS = ("203.0.113.1/32", "203.0.113.2/32", "198.51.100.0/24", "2001:db8::1/128",
       "2001:db8:5::/48")
ROUTES = ("absent", "ours", "manual")
# The operation left from before the upgrade that names the IP
OLD = (None, "pending", "failed")
ITEMS = st.dictionaries(
    st.sampled_from(IPS),
    st.tuples(st.sampled_from(ROUTES), st.booleans(), st.sampled_from(OLD)),
    min_size=1)
SETTINGS = settings(max_examples=100, deadline=None,
                    suppress_health_check=[HealthCheck.too_slow])


@contextmanager
def fresh_db():
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder, \
            pytest.MonkeyPatch.context() as monkeypatch:
        yield make_db(Path(folder), monkeypatch), monkeypatch


def seed(db, device_type, items):
    """Seeded records of unlisted IPs, with the older rows and failed items."""
    device_id = add_device(db, device_type)
    with get_db(db) as conn:
        for ip, (_, _, old) in items.items():
            conn.execute(
                "INSERT INTO device_records (device_id, ip, seeded) VALUES (?, ?, 1)",
                (device_id, ip))
            if old:
                conn.execute(
                    """INSERT INTO operation_queue (operation_id, device_id, action,
                           ip_addresses, status, ip_count, remaining_count)
                       VALUES ('old', ?, 'remove', ?, ?, 1, 1)""",
                    (device_id, json.dumps([ip]), old))
            if old == "failed":
                conn.execute(
                    """INSERT INTO failed_items (device_id, ip, action, kind)
                       VALUES (?, ?, 'remove', 'rejected')""", (device_id, ip))
    return device_id


def records(db):
    return {r["ip"]: r for r in query(db, "SELECT * FROM device_records")}


def poll(db):
    processor = QueueProcessor(db)
    try:
        processor.poll()
        assert processor.orchestrator.wait_idle(10)
    finally:
        processor.orchestrator._pool.shutdown()


def assert_settled(db, items, absent):
    """Absent IPs left their rows and failed items without a removal (28.2, 28.3)."""
    assert not set(records(db)) & absent
    for row in query(db, "SELECT * FROM operation_queue WHERE operation_id = 'old'"):
        if set(json.loads(row["ip_addresses"])) <= absent:
            assert row["status"] == "completed" and row["remaining_count"] == 0
    for item in query(db, "SELECT * FROM failed_items"):
        if item["ip"] in absent:
            assert item["resolved_at"]


# Feature: engine-scale-review, Property 46: Seeded removals match the device
@SETTINGS
@given(items=ITEMS, readable_first=st.booleans(), busybox=st.booleans())
def test_property_46_linux(items, readable_first, busybox):
    with fresh_db() as (db, monkeypatch):
        device = FakeLinux(*[Route(ip, proto="201" if state == "ours" else "boot")
                             for ip, (state, _, _) in items.items() if state != "absent"],
                           busybox=busybox)
        client = device.install(monkeypatch)
        monkeypatch.setitem(push_orchestrator.CLIENT_REGISTRY, "linux", lambda d: client)
        removed = []
        remove = client.remove_rules_bulk
        monkeypatch.setattr(client, "remove_rules_bulk",
                            lambda ips: (removed.extend(ips), remove(ips))[1])
        device_id = seed(db, "linux", items)
        # A limited `ip` cannot tell who added a blackhole route, so any counts
        present = {ip for ip, (state, _, _) in items.items()
                   if state == "ours" or (busybox and state == "manual")}
        absent = set(items) - present

        if not readable_first:  # 28.5: keep everything, send nothing
            with monkeypatch.context() as broken:
                def fail():
                    raise DeviceError("rejected", "cannot list routes")
                broken.setattr(client, "get_route_table", fail)
                poll(db)
                assert set(records(db)) == set(items)
                assert all(r["seeded"] for r in records(db).values())
                assert removed == [] and device.changes() == []

        poll(db)
        assert_settled(db, items, absent)
        with get_db(db) as conn:  # as the sweep does
            pending_work.queue_pending(conn, device_id, "reconciliation")
        poll(db)

        assert records(db) == {}
        assert set(removed) == present  # 28.1, 28.2, 28.4
        for ip, (state, _, _) in items.items():  # 28.6: manual routes stay
            assert len(device.find(ip)) == int(state == "manual")


# Feature: engine-scale-review, Property 46: Seeded removals match the device
@SETTINGS
@given(items=ITEMS, broken=st.sampled_from((None, "truncated", "unapplied")))
def test_property_46_pfsense(items, broken):
    with fresh_db() as (db, monkeypatch):
        routes = [PfRoute(ip, descr="SOC IP Blocker - blocked x" if state == "ours" else "admin")
                  for ip, (state, _, _) in items.items() if state != "absent"]
        device = FakeBoth(alias(*[ip for ip, (_, aliased, _) in items.items() if aliased]),
                          routes=routes)
        client = device.install(monkeypatch)
        monkeypatch.setitem(push_orchestrator.CLIENT_REGISTRY, "pfsense", lambda d: client)
        seed(db, "pfsense", items)
        row = query(db, "SELECT * FROM managed_devices")[0]
        if broken == "truncated":
            device.router.routes_page = "<html>cut off"
        elif broken == "unapplied":
            device.dirty = True

        failure = push_orchestrator.read_before_removals(db, row)

        assert device.posts == [] and device.router.posts == []
        if broken:  # 28.5
            assert failure is not None
            assert set(records(db)) == set(items)
            assert all(r["seeded"] for r in records(db).values())
            assert query(db, "SELECT * FROM failed_items WHERE resolved_at IS NOT NULL") == []
            return
        assert failure is None
        methods = {ip: [name for name, there in (("null_route", state == "ours"),
                                                 ("floating_rule", aliased)) if there]
                   for ip, (state, aliased, _) in items.items()}
        absent = {ip for ip, found in methods.items() if not found}
        assert_settled(db, items, absent)
        left = records(db)
        assert set(left) == set(items) - absent
        for ip, record in left.items():  # 28.4, 28.6: normal work, naming every place
            assert not record["seeded"]
            assert sorted(json.loads(record["methods"])) == sorted(methods[ip])
        with get_db(db) as conn:
            assert set(pending_work.pending_removes(conn, row["id"])) <= set(left)


# Feature: engine-scale-review, Property 46: Seeded removals match the device
@SETTINGS
@given(items=ITEMS)
def test_property_46_unreadable_device(items):
    """28.7: every seeded removal is normal Pending_Work."""
    with fresh_db() as (db, monkeypatch):
        fleet = FakeFleet().install(monkeypatch)
        device_id = seed(db, "cisco_ios", items)
        device = fleet.device(device_id)
        device.present = {ip for ip, (state, _, _) in items.items() if state != "absent"}
        with get_db(db) as conn:
            pending_work.queue_pending(conn, device_id, "reconciliation")
        poll(db)
        assert {ip for action, ips in device.calls for ip in ips} == set(items)
        assert all(action == "remove" for action, _ in device.calls)
        assert records(db) == {} and device.present == set()
