"""Property 42: Protected addresses are never blocked.

**Validates: Requirements 22.1, 22.2, 22.4, 22.5, 22.6, 22.7**

The management address comes from the device's hostname (a literal address, or
a name that resolves to nothing), the gateway from a fake client or the cache.
Coverage is recomputed here with ``ipaddress``, independently of
``lockout.split``. No packet is sent and no device is contacted.
"""

import ipaddress
import json

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from clients.base_client import ProbeResult
from clients.errors import DeviceError
from conftest import app_password_hash
from database import get_db
from engine_fakes import FakeDeviceClient, FakeFleet, add_device
from engine_model import temp_db
from routes import settings_routes
from security import password_fingerprint
from services import lockout, manual_retry, pending_work, push_orchestrator
from services.device_manager import DeviceManager
from services.push_orchestrator import PushOrchestrator
from services.reconciliation_engine import ReconciliationEngine
from services.rules_engine import RulesEngine
from services.status_monitor import StatusMonitor

WAIT = 10
NOWHERE = "device.invalid"  # its management address cannot be determined
MANAGEMENT = (None, "198.51.100.7", "2001:db8::7")
GATEWAY = (None, "203.0.113.1", "2001:db8:1::1")
POOL = (
    "198.51.100.7/32", "198.51.100.0/24", "198.51.100.8/32",
    "203.0.113.1/32", "203.0.113.0/30", "203.0.113.200/32",
    "2001:db8::7/128", "2001:db8::/64", "2001:db8:1::1/128", "2001:db8:2::5/128",
    "192.0.2.10/32",
)
blocklists = st.lists(st.sampled_from(POOL), min_size=1, max_size=6, unique=True)


def covered(ip, addresses):
    network = ipaddress.ip_network(ip)
    return [a for a in addresses if a and ipaddress.ip_address(a) in network]


def records(management, gateway):
    return json.dumps(
        ([{"kind": "management", "address": management}] if management else [])
        + ([{"kind": "gateway", "address": gateway}] if gateway else []))


class Reader(FakeDeviceClient):
    def __init__(self, device, state):
        super().__init__(device)
        self.state = state

    def default_gateway(self):
        return [self.state["gateway"]] if self.state["gateway"] else []


def skips(db):
    with get_db(db) as conn:
        return {r["ip"]: r["address"] for r in conn.execute("SELECT * FROM lockout_skips")}


def pending_adds(db, device_id):
    with get_db(db) as conn:
        return pending_work.pending_adds(conn, device_id)


def dispatch(db):
    orchestrator = PushOrchestrator(db)
    orchestrator.process_pending_operations()
    assert orchestrator.wait_idle(WAIT)
    orchestrator._pool.shutdown(wait=False)


def assert_skipped(db, device_id, listed, addresses):
    """Exactly the covering entries are skipped, each naming an address it covers."""
    expected = {ip for ip in listed if covered(ip, addresses)}
    found = skips(db)
    assert set(found) == expected
    for ip, address in found.items():
        assert address in covered(ip, addresses)
    assert pending_adds(db, device_id) == []


# Feature: engine-scale-review, Property 42: Protected addresses are never blocked
@settings(max_examples=100, deadline=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(path=st.sampled_from(("block", "onboard", "retry", "sweep", "manual_retry")),
       listed=blocklists,
       management=st.sampled_from(MANAGEMENT), gateway=st.sampled_from(GATEWAY),
       new_management=st.sampled_from(MANAGEMENT), new_gateway=st.sampled_from(GATEWAY))
def test_prop_42_queued_adds(path, listed, management, gateway,
                             new_management, new_gateway):
    """**Validates: Requirements 22.1, 22.2, 22.4, 22.5, 22.7**"""
    with temp_db() as (db, monkeypatch):
        fleet = FakeFleet().install(monkeypatch)
        state = {"gateway": gateway}
        monkeypatch.setattr(lockout, "CLIENT_READERS", ("cisco_ios",))
        monkeypatch.setitem(push_orchestrator.CLIENT_REGISTRY, "cisco_ios",
                            lambda row: Reader(fleet.device(row["id"]), state))
        engine = RulesEngine(db)
        addresses = (management, gateway)

        def add():
            return add_device(db, "cisco_ios", hostname=management or NOWHERE,
                              protected_addresses=records(management, gateway))

        if path == "onboard":
            engine.process_block(listed, "u")
            device_id = add()
            engine.onboard_device(device_id)
            dispatch(db)
        elif path == "sweep":  # listed with no queued row
            engine.process_block(listed, "u")
            device_id = add()
            ReconciliationEngine(db).run_reconciliation()
            dispatch(db)
        elif path in ("retry", "manual_retry"):
            # Everything was rejected while no address was known
            device_id = add_device(db, "cisco_ios", hostname=NOWHERE)
            state["gateway"] = None
            fake = fleet.device(device_id)
            fake.fail_ips = dict.fromkeys(listed, "rejected")
            engine.process_block(listed, "u")
            dispatch(db)
            fake.fail_ips = {}
            fake.calls.clear()
            state["gateway"] = gateway
            with get_db(db) as conn:
                conn.execute(
                    "UPDATE managed_devices SET hostname = ?, protected_addresses = ?",
                    (management or NOWHERE, records(management, gateway)))
                conn.execute("UPDATE operation_queue SET next_retry_at = "
                             "'2000-01-01 00:00:00'")
                if path == "manual_retry":
                    conn.execute("UPDATE operation_queue SET status = 'cancelled'")
            if path == "manual_retry":
                manual_retry.retry(db, "u", "all")
            dispatch(db)
        else:
            device_id = add()
            engine.process_block(listed, "u")
            dispatch(db)

        fake = fleet.device(device_id)
        sent = {ip for verb, chunk in fake.calls if verb == "add" for ip in chunk}
        assert sent == {ip for ip in listed if not covered(ip, addresses)}
        assert_skipped(db, device_id, listed, addresses)

        # 22.7: the next synchronization after a change evaluates the skips again
        state["gateway"] = new_gateway
        with get_db(db) as conn:
            conn.execute("UPDATE managed_devices SET hostname = ?",
                         (new_management or NOWHERE,))
        had_skips = bool(skips(db))
        ReconciliationEngine(db).run_reconciliation()
        fake.calls.clear()
        dispatch(db)
        later = (new_management, new_gateway)
        resent = {ip for verb, chunk in fake.calls if verb == "add" for ip in chunk}
        assert not any(covered(ip, later) for ip in resent)
        if had_skips:
            assert {ip for ip in listed if not covered(ip, later)} <= fake.present

        # 22.5: removals are sent whatever is protected. An entry applied before
        # its address became protected has a record like this one
        with get_db(db) as conn:
            conn.executemany(
                "INSERT OR IGNORE INTO device_records (device_id, ip, confirmed) "
                "VALUES (?, ?, 1)", [(device_id, ip) for ip in listed])
        fake.present.update(listed)
        fake.calls.clear()
        engine.process_unblock(listed, "u")
        dispatch(db)
        removed = {ip for verb, chunk in fake.calls if verb == "remove" for ip in chunk}
        assert removed == set(listed) and fake.present == set()
        assert skips(db) == {}


class Objects:
    """Records every entry written to a named object."""

    written = []

    def __init__(self, *args, **kwargs):
        self.alias_name = self.object_group_name = "SOC_BLOCKLIST"

    def ensure_alias_exists(self, name, ips):
        self.written.extend(ips)

    def add_rules_bulk(self, ips):
        self.written.extend(ips)
        return {"success": list(ips), "failed": []}

    def remove_null_routes_bulk(self, ips):
        return {"success": list(ips), "skipped": [], "failed": []}

    def probe(self):
        return ProbeResult(True, None, "")

    def object_exists(self):
        # The new object exists only once something was written to it
        return bool(self.written)

    def __getattr__(self, name):
        return lambda *args, **kwargs: None if name == "get_route_table" else True


# path: (block method beforehand, request body)
WHOLE = {
    "floating-rule": ("floating_rule", None),
    "setup-device": ("floating_rule", {"create_floating_rules": True}),
    "switch-block-method": ("null_route", {"new_method": "floating_rule",
                                           "cleanup_old": False}),
    "rename": ("floating_rule", None),
}


# Feature: engine-scale-review, Property 42: Protected addresses are never blocked
@settings(max_examples=100, deadline=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(path=st.sampled_from(sorted(WHOLE)), listed=blocklists,
       management=st.sampled_from(MANAGEMENT), gateway=st.sampled_from(GATEWAY))
def test_prop_42_whole_object_writes(app, path, listed, management, gateway):
    """**Validates: Requirements 22.1, 22.2, 22.4**"""
    with temp_db() as (db, monkeypatch):
        Objects.written = []
        monkeypatch.setattr(settings_routes, "PfSenseClient", Objects)
        monkeypatch.setattr(settings_routes, "apply_security", lambda client, row: client)
        monkeypatch.setattr(StatusMonitor, "check_and_record", lambda self, row: "online")
        monkeypatch.setitem(push_orchestrator.CLIENT_REGISTRY, "pfsense", Objects)
        method, body = WHOLE[path]
        RulesEngine(db).process_block(listed, "u")
        device_id = add_device(db, "pfsense", hostname=management or NOWHERE,
                               block_method=method, group_name="SOC_BLOCKLIST",
                               protected_addresses=records(management, gateway))

        if path == "rename":
            updated = DeviceManager(db).update_device(device_id, group_name="renamed")
            assert updated["rename_notice"][0], updated["rename_notice"]
        else:
            client = app.test_client()
            with client.session_transaction() as session:
                session["user"], session["_csrf"] = "analyst", "token"
                session["pwf"] = password_fingerprint(app_password_hash())
            response = client.post(f"/settings/{path}/{device_id}", json=body,
                                   headers={"X-CSRF-Token": "token"})
            assert response.status_code == 200 and response.get_json()["success"]

        addresses = (management, gateway)
        assert set(Objects.written) == {ip for ip in listed if not covered(ip, addresses)}
        expected = {ip for ip in listed if covered(ip, addresses)}
        assert set(skips(db)) == expected
        with get_db(db) as conn:
            recorded = {r["ip"] for r in conn.execute("SELECT ip FROM device_records")}
        assert not recorded & expected


# Each kind is read ("ok"), read as absent ("none") or cannot be read ("fails")
outcome = st.sampled_from(("ok", "none", "fails"))


# Feature: engine-scale-review, Property 42: Protected addresses are never blocked
@settings(max_examples=100, deadline=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(management=st.sampled_from(MANAGEMENT), source=outcome, gateway=outcome,
       listed=blocklists)
def test_prop_42_whatever_can_be_determined_is_protected(
        management, source, gateway, listed):
    """**Validates: Requirements 22.6**"""
    found = {"source": "192.0.2.10", "gateway": "203.0.113.1"}
    outcomes = {"source": source, "gateway": gateway}

    class Client:
        def read(self, kind):
            if outcomes[kind] == "fails":
                raise DeviceError("rejected", "command failed")
            return [found[kind]] if outcomes[kind] == "ok" else []

        def source_addresses(self):
            return self.read("source")

        def default_gateway(self):
            return self.read("gateway")

    with temp_db() as (db, _):
        device_id = add_device(db, "linux", hostname=management or NOWHERE)
        with get_db(db) as conn:
            row = dict(conn.execute("SELECT * FROM managed_devices").fetchone())
        lockout.refresh(db, row, lambda device: Client())
        determined = [management] if management else []
        determined += [found[k] for k in ("source", "gateway") if outcomes[k] == "ok"]
        with get_db(db) as conn:
            allowed, skipped = lockout.skip_covering(conn, row, listed)

        cached = [r["address"] for r in lockout.cached(row)]
        # Every address that was read is protected, plus the management address
        assert set(determined) <= set(cached)
        assert set(cached) <= {management, *found.values()}
        assert skipped == [ip for ip in listed if covered(ip, cached)]
        assert allowed == [ip for ip in listed if not covered(ip, cached)]
