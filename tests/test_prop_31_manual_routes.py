"""Property 31: Manual routes are never changed.

The real engine drives the real Linux and pfSense clients against fake devices
holding IPv4 and IPv6 manual routes.

**Validates: Requirements 19.2, 19.3, 19.11**
"""
import ipaddress

from flask import Flask
from hypothesis import HealthCheck, event, given, settings
from hypothesis import strategies as st

import clients.pfsense_client as pfsense
from clock_fake import FakeClock
from database import get_db
from engine_fakes import add_device, query
from engine_model import temp_db
from fake_routes import FakeLinux, FakePfSense, PfRoute, Route
from routes import settings_routes
from services import lockout
from services.push_orchestrator import PushOrchestrator
from services.reconciliation_engine import ReconciliationEngine
from services.rules_engine import RulesEngine
from test_client_pfsense import FakeAliases

# Outside the documentation prefixes, which a limited `ip` uses for its self-test
POOL = ["10.1.0.1/32", "10.1.0.2/32", "10.1.0.0/24", "10.2.0.0/16",
        "fd00::1/128", "fd00::2/128", "fd00::/64", "fd01::/48"]
APP = "201"

addresses = st.sampled_from(POOL)
some = st.lists(addresses, unique=True, min_size=1, max_size=4)
engine_events = [
    st.tuples(st.just("block"), some),
    st.tuples(st.just("unblock"), some),
    st.tuples(st.just("reconcile"), st.none()),
    st.tuples(st.just("dispatch"), st.none()),
    st.tuples(st.just("decommission"), st.none()),
]


def run_engine(monkeypatch, db, events, device_id, switch=None):
    """Apply *events*, sending the queued work after each."""
    clock = FakeClock().install(monkeypatch)
    engine = RulesEngine(db)
    orchestrator = PushOrchestrator(db)

    def exists():
        return bool(query(db, "SELECT 1 FROM managed_devices WHERE id = ?", (device_id,)))

    def dispatch():
        clock.advance(3600)  # past any retry delay
        orchestrator.process_pending_operations()
        assert orchestrator.wait_idle(10)

    for name, value in events:
        event(name)
        if name == "block":
            engine.process_block(value, "analyst")
        elif name == "unblock":
            engine.process_unblock(value, "analyst")
        elif name == "reconcile":
            ReconciliationEngine(db).run_reconciliation()
        elif not exists():
            continue
        elif name == "decommission":
            engine.decommission_device(device_id)
        elif name == "switch":
            switch()
        dispatch()
    dispatch()
    orchestrator._pool.shutdown()


# --- Linux ---


@st.composite
def linux_cases(draw):
    # IPs the previous version applied: untagged routes to tag once
    legacy = draw(st.lists(addresses, unique=True, max_size=3))
    manual, used = [], {(ip, None, "main") for ip in legacy}
    for ip, kind, proto, metric, table in draw(st.lists(st.tuples(
            addresses, st.sampled_from(("blackhole", "blackhole", "unicast", "unreachable")),
            st.sampled_from(("boot", "static")), st.sampled_from((None, 100)),
            st.sampled_from(("main", "main", "100"))), max_size=5)):
        # Untagged next to a legacy route of one destination cannot be told apart
        if (ip, metric, table) in used or (ip in legacy and proto == "boot"):
            continue
        used.add((ip, metric, table))
        manual.append((ip, kind, proto, metric, table))
    events = draw(st.lists(st.one_of(*engine_events), max_size=8))
    return legacy, manual, events, draw(st.booleans())


def make_route(ip, kind, proto, metric, table):
    return Route(ip, type=kind, proto=proto, metric=metric, table=table,
                 extra="via 192.0.2.1 dev eth0" if kind == "unicast" else "")


def identical(route):
    return (str(route.net), route.type, route.proto, route.metric, route.extra, route.table)


# Feature: engine-scale-review, Property 31: Manual routes are never changed
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(linux_cases())
def test_prop_31_linux_manual_routes_are_never_changed(case):
    """**Validates: Requirements 19.2, 19.3, 19.11**"""
    legacy, specs, events, busybox = case
    manual = [make_route(*spec) for spec in specs]
    before = sorted(map(identical, manual), key=str)
    with temp_db() as (db, monkeypatch):
        monkeypatch.setattr(lockout, "refresh", lambda *args: None)
        host = FakeLinux(*manual, *[Route(ip) for ip in legacy], busybox=busybox)
        host.install(monkeypatch)
        engine = RulesEngine(db)
        if legacy:
            engine.process_block(legacy, "analyst")
        device_id = add_device(db, "linux", ssh_username="root")
        with get_db(db) as conn:
            conn.executemany("INSERT INTO linux_tag_backlog VALUES (?, ?)",
                             [(device_id, ip) for ip in legacy])

        run_engine(monkeypatch, db, events, device_id)

        # Routes the application made or tagged carry its protocol; a legacy
        # route may still await tagging if nothing reached the device
        legacy_keys = {(str(ipaddress.ip_network(ip)), "blackhole", "boot", None, "", "main")
                       for ip in legacy}
        after = [identical(r) for r in host.routes
                 if r.proto != APP and identical(r) not in legacy_keys]
        assert sorted(after, key=str) == before, host.commands


# --- pfSense ---


@st.composite
def pfsense_cases(draw):
    owned = draw(st.lists(addresses, unique=True, max_size=3))
    specs = draw(st.lists(
        st.tuples(addresses, st.sampled_from(("null", "gateway")),
                  st.sampled_from(("", "lab sinkhole", f"was {pfsense.ROUTE_TAG}")),
                  st.booleans()),
        max_size=5, unique_by=lambda s: s[0]))  # pfSense: one route per destination
    manual = [s for s in specs if s[0] not in owned]
    events = draw(st.lists(
        st.one_of(*engine_events, st.tuples(st.just("switch"), st.none()),
                  st.tuples(st.just("switch"), st.none())),
        max_size=8))
    return owned, manual, events


class PfSenseBoth(FakePfSense):
    """The route pages of FakePfSense and the alias pages of FakeAliases."""

    def __init__(self, *routes):
        super().__init__(*routes)
        self.aliases = FakeAliases()

    def get(self, path):
        if path.startswith(("firewall_aliases", "firewall_rules")):
            return self.aliases.get(path).text
        return super().get(path)

    def post(self, path, data):
        if path.startswith(("firewall_aliases", "firewall_rules")):
            return self.aliases.post(path, data).text
        return super().post(path, data)


def manual_of(device):
    return sorted((r.network, r.gateway, r.descr, r.disabled) for r in device.routes
                  if not (r.gateway.startswith("Null")
                          and r.descr.startswith(pfsense.ROUTE_TAG)))


def switch_method(db, device_id):
    """Switch the device to its other block method, as the settings route does."""
    [device] = query(db, "SELECT * FROM managed_devices WHERE id = ?", (device_id,))
    if device["decommissioning"]:
        return
    new = "floating_rule" if device["block_method"] == "null_route" else "null_route"
    client = pfsense.PfSenseClient(device["hostname"], "admin", FakePfSense.password,
                                   alias_name=device["group_name"])
    with Flask(__name__).app_context():
        response = settings_routes._switch_method(db, device, client, new, True)
    body = response[0] if isinstance(response, tuple) else response
    assert body.get_json()["success"], body.get_json()


# Feature: engine-scale-review, Property 31: Manual routes are never changed
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(pfsense_cases())
def test_prop_31_pfsense_manual_routes_are_never_changed(case):
    """**Validates: Requirements 19.2, 19.3, 19.11**"""
    owned, specs, events = case
    routes = [PfRoute(ip, gateway="WAN_GW" if kind == "gateway" else None,
                      descr=descr, disabled=disabled)
              for ip, kind, descr, disabled in specs]
    with temp_db() as (db, monkeypatch):
        monkeypatch.setattr(lockout, "refresh", lambda *args: None)
        # The floating rules are not routes; the fake rules page is fixed
        for name in ("create_floating_rule", "remove_floating_rules"):
            monkeypatch.setattr(pfsense.PfSenseClient, name, lambda self, alias: True)
        device = PfSenseBoth(*routes, *[
            PfRoute(ip, descr=f"{pfsense.ROUTE_TAG} {ip}") for ip in owned])
        device.install(monkeypatch)
        before = manual_of(device)
        if owned:
            RulesEngine(db).process_block(owned, "analyst")
        device_id = add_device(
            db, "pfsense", web_username="admin", web_password=FakePfSense.password,
            group_name="soc_blocklist")
        with get_db(db) as conn:
            conn.executemany(
                "INSERT INTO device_records (device_id, ip, confirmed, methods) "
                "VALUES (?, ?, 1, ?)",
                [(device_id, ip, '["null_route"]') for ip in owned])

        run_engine(monkeypatch, db, events, device_id,
                   lambda: switch_method(db, device_id))

        assert manual_of(device) == before, device.posts
