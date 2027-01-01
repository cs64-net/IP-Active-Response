"""Property 41: Only active failures are shown.

**Validates: Requirements 21.6**

Failures are made, resolved, dismissed and cancelled through the engine. After
every event each error list and failed count of the operations view, the
dashboard, the blocklist and the sync status is compared with the active items:
unresolved, undismissed and not cancelled.
"""

import json
import re

from flask import Flask
from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st

from database import get_db
from engine_fakes import FakeFleet, add_device, query
from engine_model import temp_db
from routes import dashboard_routes, operation_routes
from services import dismissal, pending_work
from services.blocklist_service import BlocklistService
from services.push_orchestrator import PushOrchestrator
from services.rules_engine import _UNFINISHED, RulesEngine

IPS = ("203.0.113.5/32", "203.0.113.6/32", "2001:db8::5/128")

ips = st.lists(st.sampled_from(IPS), min_size=1, max_size=3, unique=True)
device = st.integers(0, 1)
step = st.one_of(
    st.tuples(st.sampled_from(("block", "unblock")), ips),
    st.tuples(st.just("reject"), device, ips),
    st.tuples(st.just("heal"), device),
    st.tuples(st.just("dispatch"), device),
    st.tuples(st.just("dispatch"), device),
    st.tuples(st.just("dismiss"), st.sampled_from(("item", "item", "operation", "all")),
              st.integers(0, 7)),
    st.tuples(st.just("cancel"), st.integers(0, 7)),
)


def quoted(error):
    """The IPs whose rejection reason an error message quotes."""
    return set(re.findall(r"rejected ([0-9a-f.:]+/\d+)", error or ""))


def views(db, app, ids):
    """Compare every error display with the active failed items."""
    hosts = {r["hostname"]: r["id"]
             for r in query(db, "SELECT id, hostname FROM managed_devices")}
    items = query(db, "SELECT * FROM failed_items WHERE resolved_at IS NULL "
                      "AND dismissed_at IS NULL AND kind <> 'cancelled'")
    active = {(i["device_id"], i["action"], i["ip"]) for i in items}
    active_adds = {(d, ip) for d, action, ip in active if action == "add"}

    # Blocklist and dashboard
    entries = BlocklistService(db).get_blocklist()
    assert {(s["device_id"], e["ip_address"]) for e in entries for s in e["push_statuses"]
            if s["status"] == "failed" or s["error_message"]} == active_adds, "blocklist"
    with get_db(db) as conn:
        by_id = {e["id"]: e["ip_address"] for e in entries}
        if by_id:
            badges = dashboard_routes._badges(conn, list(by_id))
            assert {(hosts[b["hostname"]], by_id[i]) for i, v in badges.items()
                    for b in v["push_status"]["badges"]
                    if b["status"] == "failed" or b["error_message"]} == active_adds, "badges"
            counts = dashboard_routes._counts(conn, list(by_id))
            assert {by_id[i]: v["push_status"]["counts"]["failed"]
                    for i, v in counts.items()} == {
                ip: sum(1 for _, a in active_adds if a == ip)
                for ip in by_id.values()}, "counts"

        # Sync status: an IP still being retried counts as remaining
        covered = {(r["device_id"], ip) for r in conn.execute(
            f"SELECT device_id, ip_addresses, pending_ips FROM operation_queue "
            f"WHERE action = 'add' AND {_UNFINISHED}")
            for ip in json.loads(r["pending_ips"] or r["ip_addresses"])}
        for device_id in ids:
            assert pending_work.sync_status(conn, device_id)["failed"] == sum(
                1 for d, ip in active_adds - covered if d == device_id), "sync status"

        # Operations view
        operations, summary = operation_routes.load_operations(conn)
        shown = {(o["device_id"], o["action"], ip) for o in operations
                 for ip in o["failed_ips"]}
        assert shown == active, "operations list"
        for operation in operations:
            assert operation["failed_ips"] or operation["error_message"] is None, operation
            assert operation["failed_ips"] or operation["status"] != "failed", operation
            assert quoted(operation["error_message"]) <= set(operation["failed_ips"]), operation
        failed_rows = sum(o["status"] == "failed" for o in operations)
        assert summary["failed"] == failed_rows
        assert operation_routes.operation_summary(conn)["failed"] == failed_rows

        operation_ids = [r[0] for r in conn.execute(
            "SELECT DISTINCT operation_id FROM operation_queue")]
        detail = operation_routes._operation_items(conn, operation_ids) if operation_ids else {}
        for (operation_id, device_id, action, ip), item in detail.items():
            if item["category"] == "failed" or item["error_message"]:
                assert (device_id, action, ip) in active, ("item", item)

    for operation_id in operation_ids:
        own = {(i["device_id"], i["action"]) for i in items
               if i["operation_id"] == operation_id}
        status = RulesEngine(db).get_operation_status(operation_id)
        for row in status["devices"]:
            assert quoted(row["error_message"]) <= {
                i["ip"] for i in items if i["operation_id"] == operation_id
                and (i["device_id"], i["action"]) == (row["device_id"], row["action"])}, row
            if (row["device_id"], row["action"]) not in own:
                assert row["error_message"] is None, ("status", row)
                assert row["status"] != "failed", ("status", row)
        if not own:
            assert status["status"] != "failed"

    with app.test_request_context("/api/operations?page=1&page_size=100"):
        page = operation_routes._operations_page().get_json()
    for operation in page["items"]:
        numbers = [int(n) for n in re.findall(
            r"(\d+) (?:IPs )?failed", operation["error_message"] or "")]
        most = max((sum(1 for i in items if i["operation_id"] == operation["operation_id"]
                        and i["device_id"] == d) for d in ids), default=0)
        assert not operation["error_message"] or most, ("page", operation)
        assert all(n <= most for n in numbers), ("page", operation)
        assert quoted(operation["error_message"]) <= {
            i["ip"] for i in items
            if i["operation_id"] == operation["operation_id"]}, ("page", operation)


# Feature: engine-scale-review, Property 41: Only active failures are shown
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(max_attempts=st.sampled_from((1, 3)), events=st.lists(step, max_size=16))
# A failed remove is resolved by a new block, then its row is cancelled
@example(max_attempts=3, events=[
    ("block", [IPS[0]]), ("unblock", [IPS[0]]), ("reject", 0, [IPS[0]]), ("dispatch", 0),
    ("dispatch", 1), ("block", [IPS[0]]), ("cancel", 2)])
# A retrying add is cancelled
@example(max_attempts=3, events=[
    ("reject", 0, [IPS[0]]), ("block", [IPS[0]]), ("dispatch", 0), ("dispatch", 1),
    ("cancel", 0)])
# One of two failed IPs is dismissed
@example(max_attempts=1, events=[
    ("reject", 0, list(IPS[:2])), ("block", list(IPS[:2])), ("dispatch", 0),
    ("dismiss", "item", 0)])
# A later block deletes one failed item, leaving the row's summary counting two
@example(max_attempts=1, events=[
    ("block", list(IPS[:2])), ("reject", 0, list(IPS[:2])), ("dispatch", 0),
    ("block", [IPS[0]]), ("unblock", [IPS[0]]), ("block", [IPS[0]])])
# The same after a partial push, whose summary starts "Partial: ..."
@example(max_attempts=1, events=[
    ("block", list(IPS)), ("reject", 0, list(IPS[:2])), ("dispatch", 0),
    ("unblock", [IPS[0]]), ("block", [IPS[0]])])
def test_prop_41_only_active_failures_are_shown(max_attempts, events):
    """**Validates: Requirements 21.6**"""
    with temp_db() as (db, monkeypatch):
        fleet = FakeFleet().install(monkeypatch)
        with get_db(db) as conn:
            conn.execute("UPDATE app_settings SET max_retry_attempts = ?", (max_attempts,))
        ids = [add_device(db, "cisco_ios", hostname=f"d{n}.invalid") for n in range(2)]
        rules, orchestrator = RulesEngine(db), PushOrchestrator(db)
        orchestrator._pool.shutdown(wait=False)
        app = Flask(__name__)

        for event in events:
            kind, args = event[0], event[1:]
            if kind == "block":
                rules.process_block(args[0], "u", skip_invalid=True)
            elif kind == "unblock":
                rules.process_unblock(args[0], "u")
            elif kind == "reject":
                fleet.device(ids[args[0]]).fail_ips.update(
                    {ip: f"rejected {ip}" for ip in args[1]})
            elif kind == "heal":
                fleet.device(ids[args[0]]).fail_ips.clear()
            elif kind == "dispatch":
                with get_db(db) as conn:
                    conn.execute("UPDATE operation_queue SET next_retry_at = "
                                 "'2000-01-01 00:00:00' WHERE next_retry_at IS NOT NULL")
                orchestrator.dispatch_batch(ids[args[0]])
            elif kind == "cancel":
                with get_db(db) as conn:
                    rows = operation_routes._unfinished_rows(conn)
                    if rows:
                        operation_routes._cancel(conn, [rows[args[0] % len(rows)]])
            else:
                scope, pick = args
                active = query(db, "SELECT * FROM failed_items WHERE resolved_at IS NULL "
                                   "AND dismissed_at IS NULL AND kind <> 'cancelled' "
                                   "ORDER BY device_id, action, ip")
                if scope == "all":
                    dismissal.dismiss(db, "u", "all")
                elif active:
                    item = active[pick % len(active)]
                    dismissal.dismiss(
                        db, "u", scope, device_id=item["device_id"], ip=item["ip"],
                        action=item["action"], operation_id=item["operation_id"])
            views(db, app, ids)
