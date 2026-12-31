"""Property 14: Reconcile only real drift.

The real Reconciler, database and queue run; only the read of the device is
replaced by the generated state.

**Validates: Requirements 8.1, 8.2, 8.3, 8.4, 19.10**
"""
import ipaddress
import json

from hypothesis import event, given, settings
from hypothesis import strategies as st

from clients.null_routes import Route, RouteTable
from database import get_db
from engine_fakes import add_device, query
from engine_model import temp_db
from services import lockout, op_queue
from services.ip_validation import canonical_ip
from services.reconciliation_engine import ReconciliationEngine
from services.rules_engine import RulesEngine

CHUNK = 3
POOL = ["192.0.2.1/32", "192.0.2.10/32", "192.0.2.100/32", "10.0.0.0/32",
        "10.0.0.0/24", "10.0.0.0/16", "2001:db8::1/128", "2001:db8::10/128",
        "2001:db8::/32", "2001:db8::/64", "fd00::a/128"]
# Unfinished rows cover their IPs; the others do not
ROW_STATES = {"pending": True, "in_progress": True, "retrying": True,
              "failed": False, "completed": False, "cancelled": False}
KINDS = ("rejected", "unreachable", "timeout", "auth", "config", "capacity", "cancelled")


def spellings(ip):
    """The ways a user or a device may write *ip*."""
    network = ipaddress.ip_network(ip)
    forms = [ip, network.exploded, network.exploded.upper()]
    if network.prefixlen == network.max_prefixlen:
        forms += [str(network.network_address), network.network_address.exploded.upper()]
    return st.sampled_from(forms)


addresses = st.sampled_from(POOL)


def entries(**kwargs):
    """Addresses, each in one of its spellings."""
    return st.lists(addresses, unique=True, **kwargs).flatmap(
        lambda ips: st.tuples(*[st.tuples(st.just(ip), spellings(ip)) for ip in ips]))


@st.composite
def cases(draw):
    kind = draw(st.sampled_from(("linux", "pfsense_routes", "pfsense_alias")))
    listed = draw(entries(max_size=8))
    owned = draw(entries(max_size=8))
    manual = draw(st.lists(addresses, unique=True, max_size=3)) \
        if kind != "pfsense_alias" else []
    disabled = draw(st.sets(addresses, max_size=3)) if kind == "pfsense_routes" else set()
    rows = draw(st.lists(st.tuples(
        st.sampled_from(("add", "remove")), st.sampled_from(sorted(ROW_STATES)),
        st.lists(addresses, unique=True, min_size=1, max_size=4)), max_size=4))
    failures = draw(st.lists(st.tuples(
        addresses, st.sampled_from(("add", "remove")), st.sampled_from(KINDS), st.booleans()),
        max_size=4, unique_by=lambda f: f[:2]))
    return kind, listed, owned, manual, disabled, rows, failures


def actual_state(kind, owned, manual, disabled):
    if kind == "pfsense_alias":
        return {spelling for _, spelling in owned}
    routes = [Route(ipaddress.ip_network(ip), True, True, ip, disabled=ip in disabled)
              for ip, _ in owned]
    routes += [Route(ipaddress.ip_network(ip), True, False, ip) for ip in manual]
    return RouteTable(routes)


def expected_drift(listed, owned, manual, disabled):
    listed = {ip for ip, _ in listed}
    owned = {ip for ip, _ in owned}

    def manually_blocked(ip):
        network = ipaddress.ip_network(ip)
        return any(other.version == network.version and network.subnet_of(other)
                   for other in map(ipaddress.ip_network, manual))

    missing = {ip for ip in listed - (owned - disabled) if not manually_blocked(ip)}
    return missing, owned - listed


def insert_rows(db, device_id, rows):
    covered = {"add": set(), "remove": set()}
    with get_db(db) as conn:
        for number, (action, state, ips) in enumerate(rows):
            retrying = state == "retrying"
            conn.execute(
                """INSERT INTO operation_queue
                   (operation_id, device_id, action, ip_addresses, status,
                    attempt_count, max_attempts, next_retry_at)
                   VALUES (?, ?, ?, ?, ?, 1, 3, ?)""",
                (f"row{number}", device_id, action, json.dumps(ips),
                 "failed" if retrying else state,
                 "2999-01-01 00:00:00" if retrying else None))
            if ROW_STATES[state]:
                covered[action] |= set(ips)
    return covered


# Feature: engine-scale-review, Property 14: Reconcile only real drift
@settings(max_examples=100, deadline=None)
@given(cases())
def test_prop_14_reconcile_only_real_drift(case):
    """**Validates: Requirements 8.1, 8.2, 8.3, 8.4, 19.10**"""
    kind, listed, owned, manual, disabled, rows, failures = case
    with temp_db() as (db, monkeypatch):
        monkeypatch.setattr(op_queue, "CHUNK_SIZE", CHUNK)
        monkeypatch.setattr(op_queue.chunked, "__defaults__", (CHUNK,))
        monkeypatch.setattr(lockout, "refresh", lambda *args: None)
        monkeypatch.setattr(ReconciliationEngine, "get_actual_state",
                            lambda self, device: actual_state(kind, owned, manual, disabled))
        if listed:  # blocked before the device exists, so nothing is queued
            RulesEngine(db).process_block([s for _, s in listed], "analyst")
        device_id = add_device(
            db, "linux" if kind == "linux" else "pfsense",
            block_method="floating_rule" if kind == "pfsense_alias" else "null_route",
            group_name="soc_blocklist")
        covered = insert_rows(db, device_id, rows)
        with get_db(db) as conn:
            conn.executemany(
                """INSERT INTO failed_items (device_id, ip, action, kind, dismissed_at)
                   VALUES (?, ?, ?, ?, ?)""",
                [(device_id, ip, action, failure, "2026-01-01" if dismissed else None)
                 for ip, action, failure, dismissed in failures])

        result = ReconciliationEngine(db).run_reconciliation()

        queued = query(db, "SELECT action, ip_addresses FROM operation_queue "
                           "WHERE operation_id NOT LIKE 'row%'")
        sent = {"add": [], "remove": []}
        for row in queued:
            chunk = json.loads(row["ip_addresses"])
            assert 0 < len(chunk) <= CHUNK
            sent[row["action"]] += chunk

        # A dismissed or cancelled removal is retried by the sweep; an add is not
        excluded = {(action, ip) for ip, action, failure, dismissed in failures
                    if failure in ("auth", "config", "capacity")
                    or (action == "add" and (failure == "cancelled" or dismissed))}
        missing, extraneous = expected_drift(listed, owned, manual, disabled)
        for action, drift in (("add", missing), ("remove", extraneous)):
            wanted = {ip for ip in drift - covered[action] if (action, ip) not in excluded}
            assert len(sent[action]) == len(set(sent[action])), "queued twice"
            assert set(map(canonical_ip, sent[action])) == wanted, (action, case)

        reported = {ip for ip in missing if ("add", ip) not in excluded} \
            or {ip for ip in extraneous if ("remove", ip) not in excluded}
        assert result["drift_events"] == (1 if reported else 0)
        event(f"{kind} drift" if reported else f"{kind} in step")

        # A second sweep finds everything covered
        before = query(db, "SELECT id FROM operation_queue")
        ReconciliationEngine(db).run_reconciliation()
        assert query(db, "SELECT id FROM operation_queue") == before
