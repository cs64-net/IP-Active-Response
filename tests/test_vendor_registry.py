"""The vendor plug-in layer, exercised with the reference vendor.

**Validates: Requirements 1.2, 1.4, 1.5, 2.6, 2.7**
"""

import json
import sqlite3

import pytest

import reference_vendor
from clients import vendors
from config import Config
from conftest import login
from database import get_db, init_db
from services import device_limits, object_names, stored_secrets, vendor_devices
from services.device_manager import DeviceManager
from services.push_orchestrator import CLIENT_REGISTRY, PushOrchestrator, client_factory
from services.reconciliation_engine import ReconciliationEngine
from services.rules_engine import RulesEngine
from vendor_conformance import VendorConformance

TOKEN = "sim-token-123"


@pytest.fixture
def registered():
    vendors.register(reference_vendor.SPEC)
    yield reference_vendor.SPEC
    vendors.unregister("reference_vendor")


class TestReferenceVendor(VendorConformance):
    device_type = "reference_vendor"
    settings = {"username": "api"}
    secrets = {"token": TOKEN}

    @pytest.fixture
    def vendor_registered(self, registered):
        pass

    def make_device(self, spec, block_method):
        return reference_vendor.ReferenceDevice()


def test_every_shipped_vendor_module_loads():
    assert vendors.LOAD_ERRORS == {}


@pytest.mark.parametrize("change", [
    {"fields": (vendors.Field("hostname", "Reserved"),)},
    {"fields": (vendors.Field("key", "Key", "password"),)},
    {"doc_sources": ()},
])
def test_an_inconsistent_spec_is_refused(change):
    from dataclasses import replace
    with pytest.raises(ValueError):
        vendors.register(replace(reference_vendor.SPEC, **change))
    assert vendors.get("reference_vendor") is None


def test_an_existing_database_is_widened_without_losing_rows(tmp_path, monkeypatch):
    path = str(tmp_path / "old.db")
    monkeypatch.setattr(Config, "DATABASE_PATH", path)
    init_db(path)
    insert = "INSERT INTO managed_devices (hostname, device_type) VALUES (?, ?)"
    with get_db(path) as conn:
        conn.execute(insert, ("a.invalid", "linux"))
        conn.execute(insert, ("b.invalid", "linux"))
        conn.execute("DELETE FROM managed_devices WHERE hostname = 'b.invalid'")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(insert, ("c.invalid", "reference_vendor"))

    vendors.register(reference_vendor.SPEC)
    try:
        init_db(path)
        init_db(path)
        with get_db(path) as conn:
            assert conn.execute(insert, ("c.invalid", "reference_vendor")).lastrowid == 3
            assert [r[0] for r in conn.execute(
                "SELECT hostname FROM managed_devices ORDER BY id")] == ["a.invalid", "c.invalid"]
    finally:
        vendors.unregister("reference_vendor")


def test_a_module_cannot_take_over_a_built_in_type():
    from dataclasses import replace
    assert vendors.BUILTIN_TYPES == set(CLIENT_REGISTRY)
    for device_type in CLIENT_REGISTRY:
        with pytest.raises(ValueError):
            vendors.register(replace(reference_vendor.SPEC, device_type=device_type))
        assert vendors.get(device_type) is None


def _dump(path):
    """Every row of every table, the ID counters and the schema of indexes and triggers."""
    with get_db(path) as conn:
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")]
        rows = {t: sorted(repr(tuple(r)) for r in conn.execute(f'SELECT * FROM "{t}"'))
                for t in tables}
        schema = sorted(tuple(r) for r in conn.execute(
            "SELECT type, name, sql FROM sqlite_master WHERE type <> 'table' "
            "AND sql IS NOT NULL"))
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    return rows, schema


def test_widening_keeps_the_rows_that_refer_to_devices(tmp_path, monkeypatch):
    """Dropping the old table must not cascade, and an absent module removes nothing."""
    path = str(tmp_path / "used.db")
    monkeypatch.setattr(Config, "DATABASE_PATH", path)
    init_db(path)
    with get_db(path) as conn:
        conn.execute("INSERT INTO managed_devices (hostname, device_type, block_method, "
                     "web_password) VALUES ('a.invalid', 'pfsense', 'floating_rule', 'v1:x')")
        conn.execute("INSERT INTO block_entries (ip_address, added_by) VALUES ('192.0.2.1', 'a')")
        conn.execute("INSERT INTO push_statuses (block_entry_id, device_id, status) "
                     "VALUES (1, 1, 'success')")
        conn.execute("INSERT INTO operation_queue (operation_id, device_id, action, "
                     "ip_addresses, source, status) VALUES ('o', 1, 'add', '[]', 's', 'pending')")
        conn.execute("INSERT INTO device_records (device_id, ip) VALUES (1, '192.0.2.1')")
        conn.execute("INSERT INTO lockout_skips (device_id, ip, address) "
                     "VALUES (1, '192.0.2.2', '192.0.2.2')")
        conn.execute("INSERT INTO failed_items (device_id, ip, action, kind) "
                     "VALUES (1, '192.0.2.3', 'add', 'auth')")
        conn.execute("INSERT INTO audit_log (event_type, action, device_id) VALUES ('e', 'a', 1)")
    init_db(path)  # the ordinary start-up changes: encryption and such
    before = _dump(path)
    vendors.register(reference_vendor.SPEC)
    try:
        init_db(path)
        assert _dump(path) == before
        with get_db(path) as conn:
            conn.execute("INSERT INTO managed_devices (hostname, device_type, block_method) "
                         "VALUES ('v.invalid', 'reference_vendor', 'address_group')")
    finally:
        vendors.unregister("reference_vendor")
    used = _dump(path)
    init_db(path)  # the module is gone; its device and constraint values stay
    assert _dump(path) == used
    with get_db(path) as conn:
        conn.execute("UPDATE managed_devices SET status = 'online' WHERE hostname = 'v.invalid'")


@pytest.fixture
def site(app, client, registered, tmp_path, monkeypatch):
    """The web application on a database of its own, with a simulated device."""
    # Sign-in and the session check use the session's database, page data this one
    client.environ_base["HTTP_X_CSRF_TOKEN"] = login(client)
    path = str(tmp_path / "site.db")
    monkeypatch.setattr(Config, "DATABASE_PATH", path)
    init_db(path)
    device = reference_vendor.ReferenceDevice()
    device.install(monkeypatch)
    return client, path, device


def _add(client, **overrides):
    data = {"device_type": "reference_vendor", "hostname": "ref.invalid",
            "friendly_name": "Ref", "username": "api", "token": TOKEN, **overrides}
    return client.post("/devices/add-json", json=data)


def _row(path):
    with get_db(path) as conn:
        return dict(conn.execute("SELECT * FROM managed_devices").fetchone())


def test_add_validate_edit_and_show(site):
    client, path, device = site
    check = client.post("/devices/validate-credentials", json={
        "device_type": "reference_vendor", "hostname": "ref.invalid",
        "username": "api", "token": TOKEN})
    assert check.get_json()["success"], check.get_json()
    refused = client.post("/devices/validate-credentials", json={
        "device_type": "reference_vendor", "hostname": "ref.invalid",
        "username": "api", "token": "wrong"})
    assert "refused the credentials" in refused.get_json()["message"]
    assert "required" in _add(client, token="").get_json()["message"]
    assert _add(client, hostname="http://ref.invalid").status_code == 400

    assert _add(client).get_json()["success"]
    row = _row(path)
    assert row["cloud_credentials"].startswith("v1:") and TOKEN not in json.dumps(row)
    assert json.loads(row["vendor_settings"]) == {
        "auto_deploy": False, "username": "api", "vdom": "root"}
    assert (row["group_name"], row["verify_identity"], row["block_method"]) == (
        "SOC_BLOCKLIST", 1, "address_group")
    assert json.loads(stored_secrets.reveal(row, path)["cloud_credentials"]) == {"token": TOKEN}
    assert _add(client).status_code == 400  # already registered

    for url in ("/devices", "/dashboard", "/settings/api/docs", "/api/dashboard"):
        page = client.get(url).get_data(as_text=True)
        assert TOKEN not in page and row["cloud_credentials"] not in page
    page = client.get("/devices").get_data(as_text=True)
    assert "Reference Vendor" in page and "Alpha" in page and 'id="wiz-reference_vendor-token"' in page

    edit = {"friendly_name": "Renamed", "username": "other", "token": "", "vdom": "root",
            "group_name": "SOC_BLOCKLIST", "verify_identity_present": "1"}
    reply = client.post(f"/devices/edit/{row['id']}", data=edit,
                        headers={"X-Requested-With": "fetch"})
    assert reply.get_json()["success"], reply.get_json()
    edited = _row(path)
    assert edited["cloud_credentials"] == row["cloud_credentials"]  # blank keeps it
    assert (edited["friendly_name"], edited["verify_identity"]) == ("Renamed", 0)
    assert json.loads(edited["vendor_settings"])["username"] == "other"


def test_a_block_is_staged_reconciled_and_locked_in(site):
    client, path, device = site
    assert _add(client).get_json()["success"]
    device_id = _row(path)["id"]
    RulesEngine(db_path=path).process_block(["203.0.113.50"], "analyst")
    orchestrator = PushOrchestrator(path)
    orchestrator.dispatch_batch(device_id)
    with get_db(path) as conn:
        status, note = conn.execute("SELECT status, note FROM push_statuses").fetchone()
    assert status == "success" and note.startswith("staged: ")
    assert device.staged() == {"203.0.113.50/32"} and device.managed() == set()
    counted = client.get("/api/dashboard").get_json()["devices"][0]
    assert counted["synced_count"] == 0  # staged is not in force

    reply = client.post(f"/devices/edit/{device_id}",
                        data={"group_name": "OTHER", "verify_identity_present": "1"},
                        headers={"X-Requested-With": "fetch"})
    assert reply.status_code == 400 and "cannot be changed" in reply.get_json()["message"]

    device.candidate["groups"]["SOC_BLOCKLIST"][1].clear()
    row = _row(path)
    assert ReconciliationEngine(path).get_actual_state(row) == set()
    assert client_factory("reference_vendor", path)(row).probe().reachable


def test_naming_and_limits_come_from_the_spec(registered):
    assert "reference_vendor" not in object_names.RULES
    assert object_names.validate("reference_vendor", "a" * 33)
    assert object_names.validate("reference_vendor", "SOC_BLOCKLIST") is None
    devices = [{"id": 1, "hostname": "h", "friendly_name": "", "device_type": "reference_vendor",
                "block_method": "address_group"}]
    assert device_limits.configured_limits(devices) == [{
        "device_type": "reference_vendor", "label": "Reference Vendor (Alpha)", "limit": 1000}]
    assert device_limits.devices_over(devices, 1001)[0]["limit"] == 1000


def test_a_second_entry_for_the_same_target_is_refused(site):
    client, path, _ = site
    assert _add(client).get_json()["success"]
    assert _add(client, username="other", friendly_name="B").status_code == 400
    assert _add(client, group_name="OTHER").get_json()["success"]


@pytest.mark.parametrize("device_type, first, second, clash", [
    ("meraki", {"organization_id": "1", "api_key": "k", "friendly_name": "a"},
     {"organization_id": "1", "api_key": "k", "friendly_name": "b"}, True),
    ("cisco_nexus", {"hostname": "n", "username": "u", "password": "p"},
     {"hostname": "n", "username": "u", "password": "p", "route_tag": "7"}, True),
    ("cisco_nexus", {"hostname": "n", "username": "u", "password": "p",
                     "group_name": "BL"},
     {"hostname": "n", "username": "u", "password": "p", "group_name": "BL_v6"}, True),
    ("cisco_nexus", {"hostname": "n", "username": "u", "password": "p",
                     "block_method": "null_route"},
     {"hostname": "n", "username": "u", "password": "p"}, False),
    ("aws_vpc", {"friendly_name": "a", "region": "eu-west-1", "access_key_id": "k",
                 "secret_access_key": "s", "route_table_ids": "rtb-11111111, rtb-22222222",
                 "network_interface_id": "eni-11111111"},
     {"friendly_name": "b", "region": "eu-west-1", "access_key_id": "k",
      "secret_access_key": "s", "route_table_ids": "rtb-22222222",
      "network_interface_id": "eni-11111111"}, True),
])
def test_entries_may_not_share_a_target(tmp_path, monkeypatch, device_type, first, second,
                                        clash):
    path = str(tmp_path / "two.db")
    monkeypatch.setattr(Config, "DATABASE_PATH", path)
    init_db(path)
    manager, spec = DeviceManager(db_path=path), vendors.get(device_type)
    manager.add_vendor(spec, first)
    if clash:
        with pytest.raises(ValueError):
            manager.add_vendor(spec, second)
    else:
        manager.add_vendor(spec, second)


def test_reconciliation_does_not_confirm_what_was_never_deployed(site):
    """**Validates: Requirements 1.4, 2.3**"""
    client, path, device = site
    assert _add(client, auto_deploy=True).get_json()["success"]
    device_id = _row(path)["id"]
    RulesEngine(db_path=path).process_block(["203.0.113.50"], "analyst")
    device.fail("rejected", "deploy")
    PushOrchestrator(path).dispatch_batch(device_id)
    assert device.staged() == {"203.0.113.50/32"} and device.managed() == set()
    with get_db(path) as conn:
        conn.execute("UPDATE managed_devices SET status = 'online', recovery_pending = 0")
    ReconciliationEngine(path).run_reconciliation()
    with get_db(path) as conn:
        assert not conn.execute(
            "SELECT 1 FROM device_records WHERE confirmed = 1").fetchone()
        assert conn.execute("SELECT status FROM push_statuses").fetchone()[0] != "success"


def test_a_failed_call_confirms_nothing_while_deploy_is_off(registered, monkeypatch):
    """**Validates: Requirements 1.5**"""
    from clients.errors import DeviceError

    def fail(ips):
        raise DeviceError("timeout", "no reply", success=ips[:1], skipped=ips[1:])

    class Client:
        add_rules_bulk = remove_rules_bulk = staticmethod(fail)

    client = Client()
    vendor_devices._report_staged(client, "Commit")
    for call in (client.add_rules_bulk, client.remove_rules_bulk):
        with pytest.raises(DeviceError) as caught:
            call(["192.0.2.1", "192.0.2.2"])
        assert not caught.value.success and not caught.value.skipped


def test_an_echoed_secret_is_masked(monkeypatch):
    import requests
    from clients.errors import DeviceError
    from clients.vendors._client import Connection, VendorClient
    class Bare(VendorClient):
        add_rules_bulk = remove_rules_bulk = None

    client = Bare(Connection("h.invalid", secrets={"token": TOKEN}))
    reply = requests.Response()
    reply.status_code, reply._content = 400, f"bad token {TOKEN}".encode()
    monkeypatch.setattr(client.session, "request", lambda *a, **k: reply)
    with pytest.raises(DeviceError) as caught:
        client.request("GET", "/x")
    assert TOKEN not in str(caught.value)
