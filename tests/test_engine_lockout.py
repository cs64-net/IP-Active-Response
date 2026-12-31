"""Adds that cover a protected address are skipped on every path (task 22.2).

**Validates: Requirements 21.2, 22.1, 22.2, 22.4, 22.5, 22.7**
"""
import json

import pytest

from clients.base_client import ProbeResult
from clients.errors import DeviceError
from conftest import login
from database import get_db
from engine_fakes import FakeFleet, add_device, make_db, query
from services import lockout, pending_work
from services.push_orchestrator import PushOrchestrator
from services.reconciliation_engine import ReconciliationEngine
from services.rules_engine import RulesEngine

WAIT = 10
GATEWAY = "192.0.2.1"
COVERING, OTHER = "192.0.2.0/24", "203.0.113.5/32"
PROTECTED = json.dumps([{"kind": "gateway", "address": GATEWAY}])


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


@pytest.fixture
def fleet(monkeypatch):
    return FakeFleet().install(monkeypatch)


@pytest.fixture
def web(client, tmp_path, monkeypatch):
    client.csrf = login(client)  # in the app's database, before the test one replaces it
    client.db = make_db(tmp_path, monkeypatch)
    return client


def protected_device(db, device_type="cisco_ios", **columns):
    return add_device(db, device_type, protected_addresses=PROTECTED, **columns)


def dispatch(db):
    orchestrator = PushOrchestrator(db)
    orchestrator.process_pending_operations()
    assert orchestrator.wait_idle(WAIT)


def sent(fleet, device_id, action="add"):
    return [ip for verb, ips in fleet.device(device_id).calls if verb == action for ip in ips]


def skips(db):
    return [(r["ip"], r["address"]) for r in query(db, "SELECT * FROM lockout_skips")]


def assert_settled(db, device_id):
    with get_db(db) as conn:
        assert pending_work.pending_adds(conn, device_id) == []
        assert pending_work.pending_counts(conn)[device_id] == 0
        status = pending_work.sync_status(conn, device_id)
    assert (status["remaining"], status["failed"], status["state"]) == (0, 0, None)


def test_block_skips_the_covering_entry_and_still_removes_it(db, fleet):
    device_id = protected_device(db)
    RulesEngine(db).process_block([COVERING, OTHER], "u")
    dispatch(db)

    assert sent(fleet, device_id) == [OTHER]
    assert skips(db) == [(COVERING, GATEWAY)]
    assert [r["ip"] for r in query(db, "SELECT ip FROM device_records")] == [OTHER]
    [row] = query(db, "SELECT status, remaining_count FROM operation_queue")
    assert (row["status"], row["remaining_count"]) == ("completed", 0)
    notes = query(db, "SELECT note FROM push_statuses WHERE note IS NOT NULL")
    assert [n["note"] for n in notes] == [f"skipped: covers gateway {GATEWAY}"]
    assert_settled(db, device_id)

    # A record of it, from before the address was protected, is still removed
    with get_db(db) as conn:
        conn.execute("INSERT INTO device_records (device_id, ip, confirmed) VALUES (?, ?, 1)",
                     (device_id, COVERING))
    RulesEngine(db).process_unblock([COVERING], "u")
    dispatch(db)
    assert sent(fleet, device_id, "remove") == [COVERING]
    assert skips(db) == []


def test_initial_sync_skips_the_covering_entry(db, fleet):
    RulesEngine(db).process_block([COVERING, OTHER], "u")
    device_id = protected_device(db)
    RulesEngine(db).onboard_device(device_id)
    dispatch(db)

    assert sent(fleet, device_id) == [OTHER]
    assert_settled(db, device_id)


def test_retry_skips_the_entry_without_resolving_its_failure(db, fleet):
    device_id = add_device(db, "cisco_ios")
    fleet.device(device_id).fail_ips = {COVERING: "rejected"}
    RulesEngine(db).process_block([COVERING], "u")
    dispatch(db)

    with get_db(db) as conn:
        conn.execute("UPDATE managed_devices SET protected_addresses = ?", (PROTECTED,))
        conn.execute("UPDATE operation_queue SET next_retry_at = '2000-01-01 00:00:00'")
    fleet.device(device_id).calls.clear()
    dispatch(db)

    assert sent(fleet, device_id) == []
    assert skips(db) == [(COVERING, GATEWAY)]
    [item] = query(db, "SELECT resolved_at FROM failed_items")
    assert item["resolved_at"] is None


def test_unsent_chunks_skip_rather_than_fail(db, fleet, monkeypatch):
    monkeypatch.setitem(
        __import__("services.push_orchestrator").push_orchestrator.DEVICE_BATCH_SIZE,
        "cisco_ios", 1)
    device_id = protected_device(db)
    fleet.device(device_id).raise_next(DeviceError("auth", "refused"))
    RulesEngine(db).process_block([OTHER, COVERING], "u")
    dispatch(db)

    assert [r["ip"] for r in query(db, "SELECT ip FROM failed_items")] == [OTHER]
    assert skips(db) == [(COVERING, GATEWAY)]


def test_sweep_leaves_skips_alone_until_the_addresses_change(db, fleet, monkeypatch):
    device_id = protected_device(db)
    RulesEngine(db).process_block([COVERING], "u")
    dispatch(db)

    assert ReconciliationEngine(db).run_reconciliation()["corrective_ops"] == 0

    # The gateway is read again and is gone
    monkeypatch.setattr(
        ReconciliationEngine, "_read_state", lambda self, device: None)

    class Reader:
        def default_gateway(self):
            return []

    monkeypatch.setattr(lockout, "CLIENT_READERS", ("cisco_ios",))
    monkeypatch.setitem(
        __import__("services.reconciliation_engine").reconciliation_engine.CLIENT_REGISTRY,
        "cisco_ios", lambda device: Reader())
    assert ReconciliationEngine(db).run_reconciliation()["corrective_ops"] == 1
    assert skips(db) == []
    [push] = query(db, "SELECT status, note FROM push_statuses")
    assert (push["status"], push["note"]) == ("pending", None)

    monkeypatch.setattr(lockout, "CLIENT_READERS", ())
    fleet.install(monkeypatch)
    dispatch(db)
    assert sent(fleet, device_id) == [COVERING]


@pytest.mark.parametrize("path, method, body", [
    ("floating-rule", "floating_rule", None),
    ("setup-device", "floating_rule", {"create_floating_rules": True}),
    ("switch-block-method", "null_route", {"new_method": "floating_rule"}),
])
def test_whole_alias_writes_leave_the_entry_out(
        web, monkeypatch, path, method, body):
    client, db = web, web.db
    from routes import settings_routes
    from services.status_monitor import StatusMonitor

    written = []

    class Client:
        def __init__(self, **kwargs):
            pass

        def ensure_alias_exists(self, name, ips):
            written.append(sorted(ips))

        def probe(self):
            return ProbeResult(True, None, "")

        def remove_null_routes_bulk(self, ips):
            return {"success": list(ips), "skipped": [], "failed": []}

        def __getattr__(self, name):
            return lambda *args, **kwargs: True

    monkeypatch.setattr(settings_routes, "PfSenseClient", Client)
    monkeypatch.setattr(settings_routes, "apply_security", lambda client, device: client)
    monkeypatch.setattr(StatusMonitor, "check_and_record", lambda self, device: "online")
    RulesEngine(db).process_block([COVERING, OTHER], "u")
    device_id = protected_device(db, "pfsense", block_method=method)
    response = client.post(f"/settings/{path}/{device_id}", json=body,
                           headers={"X-CSRF-Token": web.csrf})

    assert response.status_code == 200
    assert written == [[OTHER]]
    assert [r["ip"] for r in query(db, "SELECT ip FROM device_records")] == [OTHER]
    assert skips(db) == [(COVERING, GATEWAY)]


@pytest.mark.parametrize("stored, host", [
    ("http://10.0.2.252/", "10.0.2.252"),
    ("https://fw.example:8443/index.php", "fw.example"),
    ("fw.example:8443", "fw.example"),
    ("https://[2001:db8::1]:443/", "2001:db8::1"),
    ("2001:db8::1", "2001:db8::1"),
    ("10.0.2.40", "10.0.2.40"),
])
def test_the_management_host_is_taken_from_however_it_is_stored(stored, host):
    assert lockout._host(stored) == host


def test_the_management_address_of_a_url_hostname_is_protected(db):
    device_id = add_device(db, "pfsense", hostname="http://192.0.2.252/")
    [device] = query(db, "SELECT * FROM managed_devices WHERE id = ?", (device_id,))
    lockout.refresh(db, dict(device), None)
    [row] = query(db, "SELECT protected_addresses FROM managed_devices WHERE id = ?", (device_id,))
    assert {"kind": "management", "address": "192.0.2.252"} in json.loads(row["protected_addresses"])
