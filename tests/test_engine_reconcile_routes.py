"""Reconciliation compares owned null routes only (E-11, E-52; Requirements 8 and 19)."""

import json

import pytest

from config import Config
from engine_fakes import set_web_password
from database import get_db, init_db
from services.ip_validation import canonical_ip
from services.reconciliation_engine import ReconciliationEngine
from tests.fake_routes import FakeLinux, FakePfSense, PfRoute, Route

TAG = "SOC IP Blocker - blocked"


@pytest.fixture
def db_path(tmp_path, monkeypatch):
    path = str(tmp_path / "reconcile.db")
    init_db(path)
    # Device security options are read from the configured database
    monkeypatch.setattr(Config, "DATABASE_PATH", path)
    return path


def add_device(db_path, device_type):
    with get_db(db_path) as conn:
        device_id = conn.execute(
            "INSERT INTO managed_devices (hostname, device_type, block_method, status, "
            "ssh_username) VALUES ('device.test', ?, 'null_route', 'online', 'root')",
            (device_type,),
        ).lastrowid
    set_web_password(db_path, "placeholder", device_id)
    return device_id


def block(db_path, *ips):
    with get_db(db_path) as conn:
        conn.executemany(
            "INSERT INTO block_entries (ip_address, added_by) VALUES (?, 'analyst')",
            [(canonical_ip(ip),) for ip in ips],
        )


def queued(db_path):
    with get_db(db_path) as conn:
        rows = conn.execute("SELECT action, ip_addresses FROM operation_queue ORDER BY id").fetchall()
    return [(r["action"], json.loads(r["ip_addresses"])) for r in rows]


def reconcile(db_path):
    return ReconciliationEngine(db_path).run_reconciliation()


def owned(*destinations):
    return [Route(d, proto="201") for d in destinations]


def test_e52_linux_removes_only_owned_extraneous_routes_ipv4_and_ipv6(db_path, monkeypatch):
    add_device(db_path, "linux")
    block(db_path, "1.2.3.4/32", "2001:DB8::0001")
    host = FakeLinux(
        *owned("1.2.3.4/32", "2001:db8::1/128", "5.5.5.5/32", "2001:db8:5::/48"),
        Route("192.0.2.1/32"),
        Route("2001:db8:9::/48", proto="static"),
    )
    host.install(monkeypatch)
    before = host.snapshot()

    reconcile(db_path)

    assert queued(db_path) == [("remove", ["2001:db8:5::/48", "5.5.5.5/32"])]
    assert host.snapshot() == before and host.changes() == []


def test_e52_linux_manual_route_covering_a_listed_ip_counts_as_present(db_path, monkeypatch):
    add_device(db_path, "linux")
    block(db_path, "10.1.2.3/32", "10.1.0.0/16", "2001:db8::7/128", "9.9.9.9/32")
    FakeLinux(Route("10.0.0.0/8"), Route("2001:db8::/32", proto="static")).install(monkeypatch)

    reconcile(db_path)

    assert queued(db_path) == [("add", ["9.9.9.9/32"])]


def test_e52_owned_broader_route_does_not_cover_a_listed_ip(db_path, monkeypatch):
    add_device(db_path, "linux")
    block(db_path, "10.0.0.5/32")
    FakeLinux(*owned("10.0.0.0/24")).install(monkeypatch)

    reconcile(db_path)

    assert queued(db_path) == [("remove", ["10.0.0.0/24"]), ("add", ["10.0.0.5/32"])]


def test_e52_device_awaiting_tagging_is_not_read_and_nothing_is_removed(db_path, monkeypatch):
    device_id = add_device(db_path, "linux")
    block(db_path, "1.2.3.4/32")
    with get_db(db_path) as conn:
        conn.execute("INSERT INTO linux_tag_backlog (device_id, ip_address) VALUES (?, '1.2.3.4/32')",
                     (device_id,))
    host = FakeLinux(*owned("5.5.5.5/32"))
    host.install(monkeypatch)

    result = reconcile(db_path)

    assert result == {"devices_checked": 1, "drift_events": 0, "corrective_ops": 1}
    # The sweep still queues Pending_Work; the worker tags before sending it
    assert queued(db_path) == [("add", ["1.2.3.4/32"])] and host.commands == []


def test_e52_limited_linux_device_is_add_only(db_path, monkeypatch):
    add_device(db_path, "linux")
    block(db_path, "1.2.3.4/32", "9.9.9.9/32", "2001:db8::1/128")
    FakeLinux(*owned("1.2.3.4/32", "5.5.5.5/32", "2001:db8:5::/48"), busybox=True).install(monkeypatch)

    reconcile(db_path)

    (action, ips), = queued(db_path)
    assert action == "add" and sorted(ips) == ["2001:db8::1/128", "9.9.9.9/32"]


def test_e52_pfsense_removes_only_owned_routes_ipv4_and_ipv6(db_path, monkeypatch):
    add_device(db_path, "pfsense")
    block(db_path, "1.2.3.4", "2001:db8::1/128", "10.1.2.3/32", "7.7.7.7/32", "8.8.8.8/32")
    device = FakePfSense(
        PfRoute("1.2.3.4/32", descr=f"{TAG} 1.2.3.4/32"),
        PfRoute("2001:db8::1/128", descr=f"{TAG} 2001:db8::1/128"),
        PfRoute("5.5.5.5/32", descr=f"{TAG} 5.5.5.5/32"),
        PfRoute("2001:db8:5::/48", descr=f"{TAG} 2001:db8:5::/48"),
        PfRoute("6.6.6.6/32", descr=f"{TAG} 6.6.6.6/32", disabled=True),
        PfRoute("8.8.8.8/32", descr=f"{TAG} 8.8.8.8/32", disabled=True),
        PfRoute("10.0.0.0/8", descr="lab"),
        PfRoute("7.7.7.7/32", descr="manual", disabled=True),
        PfRoute("192.0.2.1/32", descr="manual"),
    )
    device.install(monkeypatch)

    reconcile(db_path)

    remove, add = queued(db_path)
    assert add[0] == "add" and sorted(add[1]) == ["7.7.7.7/32", "8.8.8.8/32"]
    assert remove == ("remove", ["2001:db8:5::/48", "5.5.5.5/32", "6.6.6.6/32"])
    assert device.posts == []


def test_e52_unreadable_route_table_queues_no_removal(db_path, monkeypatch):
    add_device(db_path, "linux")
    block(db_path, "1.2.3.4/32")
    host = FakeLinux(*owned("5.5.5.5/32"))
    host.fail["ip -6 route show table main"] = (1, "", "Operation not permitted")
    host.install(monkeypatch)

    assert reconcile(db_path)["drift_events"] == 0
    # Only the listed IP with no record; nothing is taken from the unread table
    assert queued(db_path) == [("add", ["1.2.3.4/32"])]


def test_e11_ip_blocked_while_the_device_is_read_is_not_removed(db_path, monkeypatch):
    add_device(db_path, "linux")
    host = FakeLinux(*owned("1.2.3.4/32"))
    host.install(monkeypatch)
    read = ReconciliationEngine.get_actual_state

    def block_then_read(engine, device):
        block(db_path, "1.2.3.4/32")
        return read(engine, device)

    monkeypatch.setattr(ReconciliationEngine, "get_actual_state", block_then_read)

    reconcile(db_path)

    assert queued(db_path) == []
