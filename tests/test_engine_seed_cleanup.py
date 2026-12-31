"""Seeded removals are settled from the device state (E-59)."""

import pytest

from clients.errors import DeviceError
from database import get_db
from services import pending_work, push_orchestrator, seed_cleanup
from services.push_orchestrator import PushOrchestrator
from services.queue_processor import QueueProcessor
from tests.engine_fakes import FakeFleet, add_device, make_db, query
from tests.fake_routes import FakeLinux, FakePfSense, PfRoute, Route

WAIT = 10


def ip(n):
    return f"10.{n // 65536}.{n // 256 % 256}.{n % 256}/32"


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


def seed(db, device_id, ips, methods=None):
    with get_db(db) as conn:
        conn.executemany(
            "INSERT INTO device_records (device_id, ip, methods, seeded) VALUES (?, ?, ?, 1)",
            [(device_id, i, methods) for i in ips])


def queue_row(db, device_id, ips, status="pending", action="remove"):
    import json
    with get_db(db) as conn:
        return conn.execute(
            """INSERT INTO operation_queue (operation_id, device_id, action, ip_addresses,
                   status, ip_count, remaining_count) VALUES ('old', ?, ?, ?, ?, ?, ?)""",
            (device_id, action, json.dumps(ips), status, len(ips), len(ips))).lastrowid


def records(db):
    return {r["ip"]: r["seeded"] for r in query(db, "SELECT * FROM device_records")}


def use(monkeypatch, device_type, client):
    monkeypatch.setitem(push_orchestrator.CLIENT_REGISTRY, device_type, lambda device: client)


def poll(db):
    processor = QueueProcessor(db)
    processor.poll()
    assert processor.orchestrator.wait_idle(WAIT)
    return processor


def test_e59_ten_thousand_absent_ips_need_no_operation_or_removal(db, monkeypatch):
    device = FakeLinux()
    client = device.install(monkeypatch)
    use(monkeypatch, "linux", client)
    device_id = add_device(db)
    seed(db, device_id, [ip(n) for n in range(10000)])

    with get_db(db) as conn:
        assert pending_work.queue_pending(conn, device_id, "recovery") == []
    poll(db)

    assert records(db) == {}
    assert device.changes() == []
    for table in ("operation_queue", "push_statuses", "failed_items"):
        assert query(db, f"SELECT * FROM {table}") == []
    audit = query(db, "SELECT * FROM audit_log WHERE action = 'absent removals settled'")
    assert len(audit) == 1 and '"ip_count": 10000' in audit[0]["details"]


def test_e59_linux_present_is_removed_and_absent_or_manual_is_settled(db, monkeypatch):
    device = FakeLinux(Route(ip(1), proto="201"), Route(ip(2)))  # ours, manual
    use(monkeypatch, "linux", device.install(monkeypatch))
    device_id = add_device(db)
    seed(db, device_id, [ip(1), ip(2), ip(3)])
    old = queue_row(db, device_id, [ip(1), ip(3)])
    failed = queue_row(db, device_id, [ip(2)], status="failed")
    with get_db(db) as conn:
        conn.execute(
            "INSERT INTO failed_items (device_id, ip, action, kind) VALUES (?, ?, 'remove', 'auth')",
            (device_id, ip(2)))

    poll(db)

    assert records(db) == {}
    assert device.find(ip(1)) == [] and len(device.find(ip(2))) == 1
    assert not any(ip(2) in c or ip(3) in c for c in device.changes())
    rows = {r["id"]: r for r in query(db, "SELECT * FROM operation_queue")}
    assert set(rows) == {old, failed}
    assert rows[old]["status"] == rows[failed]["status"] == "completed"
    assert query(db, "SELECT * FROM failed_items")[0]["resolved_at"]


def test_e59_pfsense_is_read_for_both_methods(db, monkeypatch):
    device_id = add_device(db, "pfsense")
    pfsense = FakePfSense(PfRoute(ip(1), descr="SOC IP Blocker - blocked x"))
    client = pfsense.install(monkeypatch)
    # The routes are real; the alias pages are covered by the client's own tests
    monkeypatch.setattr(client, "_find_alias", lambda name: ("0", False))
    monkeypatch.setattr(client, "_read_alias", lambda name, alias_id: ([(ip(2), "")], ""))
    seed(db, device_id, [ip(1), ip(2), ip(3)])

    present = seed_cleanup.settle(db, dict(query(db, "SELECT * FROM managed_devices")[0]),
                                  lambda device: client)

    assert sorted(present) == [ip(1), ip(2)]
    assert records(db) == {ip(1): 0, ip(2): 0}
    assert pfsense.posts == []


@pytest.mark.parametrize("page", ["<html>cut off", None])
def test_e59_failed_or_truncated_read_changes_nothing(db, monkeypatch, page):
    device_id = add_device(db, "pfsense")
    pfsense = FakePfSense()
    client = pfsense.install(monkeypatch)
    if page:
        pfsense.routes_page = page
    else:  # the routes read works, the alias read does not
        def broken(name):
            raise DeviceError("timeout", "no answer")
        monkeypatch.setattr(client, "_find_alias", broken)
    use(monkeypatch, "pfsense", client)
    seed(db, device_id, [ip(1)])
    held = queue_row(db, device_id, [ip(1)])
    other = queue_row(db, device_id, [ip(9)])

    processor = poll(db)

    assert records(db) == {ip(1): 1}
    status = {r["id"]: r["status"] for r in query(db, "SELECT * FROM operation_queue")}
    assert status[held] == "pending"
    assert status[other] != "pending"  # other work proceeds
    assert processor.orchestrator._waiting(device_id)


def test_e59_unreadable_type_clears_seeded_and_removes(db, monkeypatch):
    fleet = FakeFleet().install(monkeypatch)
    device_id = add_device(db, "cisco_ios", block_method="alias_only")
    fleet.device(device_id).present.add(ip(1))
    seed(db, device_id, [ip(1)])
    queue_row(db, device_id, [ip(1)])

    poll(db)

    assert fleet.device(device_id).calls == [("remove", [ip(1)])]
    assert records(db) == {}


def test_e59_keeps_records_in_progress_changed_or_blocked_during_the_read(db, monkeypatch):
    device_id = add_device(db)
    seed(db, device_id, [ip(1), ip(2), ip(3), ip(4)])
    queue_row(db, device_id, [ip(1)], status="in_progress")
    device = FakeLinux()
    client = device.install(monkeypatch)
    read = client.get_route_table

    def read_while_others_write():
        from services import device_records
        with get_db(db) as conn:
            device_records.unconfirm(conn, device_id, [ip(2)])
            conn.execute("INSERT INTO block_entries (ip_address, added_by) VALUES (?, 't')",
                         (ip(3),))
        return read()

    monkeypatch.setattr(client, "get_route_table", read_while_others_write)

    seed_cleanup.settle(db, query(db, "SELECT * FROM managed_devices")[0], lambda d: client)

    assert set(records(db)) == {ip(1), ip(2), ip(3)}


def test_e59_settles_after_linux_tagging(db, monkeypatch):
    device = FakeLinux(Route(ip(1)))  # untagged route of the previous version
    use(monkeypatch, "linux", device.install(monkeypatch))
    device_id = add_device(db)
    seed(db, device_id, [ip(1)])
    with get_db(db) as conn:
        conn.execute("INSERT INTO linux_tag_backlog VALUES (?, ?)", (device_id, ip(1)))

    poll(db)

    assert records(db) == {ip(1): 0}  # tagged first, so it is found present
    with get_db(db) as conn:  # as the sweep does
        assert pending_work.queue_pending(conn, device_id, "reconciliation")
    poll(db)

    assert device.find(ip(1)) == []
    assert records(db) == {}


def test_e59_unapplied_pfsense_changes_settle_nothing(db, monkeypatch):
    device_id = add_device(db, "pfsense")
    pfsense = FakePfSense()
    pfsense.dirty = True
    client = pfsense.install(monkeypatch)
    monkeypatch.setattr(client, "_find_alias", lambda name: (None, False))
    seed(db, device_id, [ip(1)])

    with pytest.raises(DeviceError):
        seed_cleanup.settle(db, query(db, "SELECT * FROM managed_devices")[0],
                            lambda device: client)

    assert records(db) == {ip(1): 1}


def test_e59_decommission_removes_what_the_read_finds(db, monkeypatch):
    device = FakeLinux(Route(ip(1), proto="201"))
    use(monkeypatch, "linux", device.install(monkeypatch))
    device_id = add_device(db, decommissioning=1)
    seed(db, device_id, [ip(1), ip(2)])

    PushOrchestrator(db).dispatch_batch(device_id)

    assert device.find(ip(1)) == []
    assert query(db, "SELECT * FROM managed_devices") == []


def test_e59_decommission_with_only_absent_ips_deletes_the_device(db, monkeypatch):
    use(monkeypatch, "linux", FakeLinux().install(monkeypatch))
    device_id = add_device(db, decommissioning=1)
    seed(db, device_id, [ip(1)])

    PushOrchestrator(db).dispatch_batch(device_id)

    assert query(db, "SELECT * FROM managed_devices") == []
