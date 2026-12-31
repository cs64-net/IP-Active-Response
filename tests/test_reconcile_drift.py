"""The drift check must not unblock listed IPs, or remove null routes added by hand."""

import json

import pytest

from clients.null_routes import Route, RouteTable, parse_destination
from database import get_db, init_db
from services.reconciliation_engine import ReconciliationEngine


def routes(*destinations, owned):
    """A route table as the Linux and pfSense readers return it for null routes."""
    return RouteTable(Route(parse_destination(d), True, owned, d) for d in destinations)


def run(tmp_path, monkeypatch, block_method, listed, on_device, failed=()):
    db_path = str(tmp_path / "drift.db")
    init_db(db_path)
    with get_db(db_path) as conn:
        conn.execute(
            "INSERT INTO managed_devices (hostname, device_type, block_method, status) "
            "VALUES ('device.test', 'linux', ?, 'online')", (block_method,))
        conn.executemany(
            "INSERT INTO block_entries (ip_address, added_by) VALUES (?, 'analyst')",
            [(ip,) for ip in listed])
        conn.executemany(
            "INSERT INTO failed_items (device_id, ip, action, kind) VALUES (1, ?, 'add', ?)",
            failed)
    monkeypatch.setattr(ReconciliationEngine, "get_actual_state",
                        lambda self, device: on_device)
    ReconciliationEngine(db_path).run_reconciliation()
    with get_db(db_path) as conn:
        rows = conn.execute("SELECT action, ip_addresses FROM operation_queue ORDER BY id")
        return [(r["action"], json.loads(r["ip_addresses"])) for r in rows]


def test_host_route_without_prefix_matches_the_listed_ip(tmp_path, monkeypatch):
    assert run(tmp_path, monkeypatch, "null_route", ["1.2.3.4/32"],
               routes("1.2.3.4", owned=True)) == []


def test_manual_null_routes_are_left_alone(tmp_path, monkeypatch):
    queued = run(tmp_path, monkeypatch, "null_route", ["9.9.9.9/32"],
                 routes("192.0.2.1", owned=False))
    assert queued == [("add", ["9.9.9.9/32"])]


def test_other_block_methods_still_remove_extraneous_entries(tmp_path, monkeypatch):
    queued = run(tmp_path, monkeypatch, "floating_rule", ["1.2.3.4"],
                 {"1.2.3.4/32", "192.0.2.1/32"})
    assert queued == [("remove", ["192.0.2.1/32"])]


@pytest.mark.parametrize("failed", [
    (), (("1.2.3.4/32", "auth"),), (("1.2.3.4/32", "cancelled"),), (("1.2.3.4/32", "rejected"),),
], ids=["no-record", "auth", "cancelled", "rejected"])
@pytest.mark.parametrize("block_method, on_device", [
    ("null_route", routes("1.2.3.4/32", "192.0.2.1/32", owned=True)),
    ("floating_rule", {"1.2.3.4/32", "192.0.2.1/32"}),
], ids=["null_route", "floating_rule"])
def test_listed_ip_on_the_device_is_never_removed(
        tmp_path, monkeypatch, block_method, on_device, failed):
    queued = run(tmp_path, monkeypatch, block_method, ["1.2.3.4/32"], on_device, failed)
    assert queued == [("remove", ["192.0.2.1/32"])]