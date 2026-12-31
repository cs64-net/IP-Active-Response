"""Decommission of offline devices (task 24.5).

The real LinuxClient runs against ``FakeLinux``; only the SSH transport is faked.

**Validates: Requirements 13.6, 13.7, 19.2, 19.8**
"""

import pytest

from clients.linux_client import LinuxClient
from database import get_db
from services import connectivity, device_records
from services.queue_processor import QueueProcessor
from services.rules_engine import RulesEngine
from tests.engine_fakes import add_device, make_db, query
from tests.fake_routes import FakeLinux, Route

IP = "203.0.113.5/32"


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


def offline_device(db, monkeypatch, *routes, backlog=()):
    """An offline Linux device with a confirmed record of the listed IP."""
    fake = FakeLinux(*routes)
    fake.install(monkeypatch)
    device_id = add_device(db, ssh_username="root")
    with get_db(db) as conn:
        conn.execute("INSERT INTO block_entries (ip_address, added_by) VALUES (?, 't')", (IP,))
        device_records.add_unconfirmed(conn, device_id, [IP], None)
        conn.execute("UPDATE device_records SET confirmed = 1")
        conn.executemany("INSERT INTO linux_tag_backlog VALUES (?, ?)",
                         [(device_id, ip) for ip in backlog])
    connectivity.record_unreachable(device_id, by_call=False, db_path=db)
    return fake, device_id


def come_back(db, device_id):
    """A check reaches the device; one queue poll then recovers and dispatches."""
    connectivity.record_reached(device_id, by_call=False, db_path=db)
    processor = QueueProcessor(db)
    processor.poll()
    assert processor.orchestrator.wait_idle(10)


def left(db):
    """Row counts of everything that belongs to a device."""
    return {table: query(db, f"SELECT COUNT(*) AS n FROM {table}")[0]["n"]
            for table in ("managed_devices", "operation_queue", "push_statuses",
                          "device_records", "failed_items", "linux_tag_backlog")}


def test_e23_offline_device_is_cleaned_up_on_recovery(db, monkeypatch):
    fake, device_id = offline_device(db, monkeypatch, Route(IP, proto="201"))

    RulesEngine(db).decommission_device(device_id)

    assert left(db)["managed_devices"] == left(db)["device_records"] == 1
    assert left(db)["operation_queue"] == 0 and fake.commands == []

    come_back(db, device_id)

    assert fake.find(IP) == []
    assert left(db)["managed_devices"] == 0


def test_e52_tagging_runs_before_the_cleanup_of_an_offline_device(db, monkeypatch):
    fake, device_id = offline_device(db, monkeypatch, Route(IP), backlog=[IP])
    RulesEngine(db).decommission_device(device_id)
    connect = LinuxClient._get_ssh_client

    def refuse(client):
        raise ConnectionRefusedError("connection refused")

    monkeypatch.setattr(LinuxClient, "_get_ssh_client", refuse)
    come_back(db, device_id)  # tagging cannot reach it: nothing is removed

    assert left(db)["managed_devices"] == left(db)["linux_tag_backlog"] == 1
    assert len(fake.find(IP)) == 1

    monkeypatch.setattr(LinuxClient, "_get_ssh_client", connect)
    with get_db(db) as conn:  # skip the release delay
        conn.execute("UPDATE managed_devices SET release_not_before = NULL")
    come_back(db, device_id)

    assert fake.find(IP) == []  # an untagged route would have been left as manual
    assert left(db)["managed_devices"] == 0


@pytest.mark.parametrize("routes", [
    [Route(IP)],
    [Route("203.0.113.0/24"), Route(IP, proto="201")],
], ids=["only-manual", "manual-covers-owned"])
def test_e52_manual_route_does_not_keep_the_device(db, monkeypatch, routes):
    fake, device_id = offline_device(db, monkeypatch, *routes)
    manual = [r.key() for r in fake.routes if r.proto != "201"]
    RulesEngine(db).decommission_device(device_id)

    come_back(db, device_id)

    assert [r.key() for r in fake.routes] == manual
    assert left(db)["managed_devices"] == 0


@pytest.mark.parametrize("unfinished_cleanup", [False, True])
def test_e02_removal_without_cleanup_deletes_everything(db, monkeypatch, unfinished_cleanup):
    fake, device_id = offline_device(db, monkeypatch, Route(IP), backlog=[IP])
    with get_db(db) as conn:
        device_records.record_failures(
            conn, device_id, "add", [IP], "auth", "refused", "op")
        conn.execute("INSERT INTO push_statuses (block_entry_id, device_id, status) "
                     "SELECT id, ?, 'success' FROM block_entries", (device_id,))
    engine = RulesEngine(db)
    if unfinished_cleanup:
        engine.decommission_device(device_id)
    assert left(db)["failed_items"] == left(db)["linux_tag_backlog"] == 1

    engine.decommission_device(device_id, cleanup=False)

    assert set(left(db).values()) == {0}
    assert fake.commands == []
