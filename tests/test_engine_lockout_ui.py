"""A skip shows which protected address caused it (task 22.3).

**Validates: Requirements 2.4, 22.3**
"""
import json

import pytest

from conftest import login
from engine_fakes import FakeFleet, add_device, make_db
from services.push_orchestrator import PushOrchestrator
from services.rules_engine import RulesEngine

GATEWAY = "192.0.2.1"
REASON = f"covers gateway {GATEWAY}"
COVERING, OTHER = "192.0.2.0/24", "203.0.113.5/32"


@pytest.fixture
def web(client, tmp_path, monkeypatch):
    login(client)  # in the app's database, before the test one replaces it
    db = make_db(tmp_path, monkeypatch)
    FakeFleet().install(monkeypatch)
    add_device(db, "cisco_ios", protected_addresses=json.dumps([{"kind": "gateway", "address": GATEWAY}]))
    client.operation_id = RulesEngine(db).process_block([COVERING, OTHER], "u")["operation_id"]
    orchestrator = PushOrchestrator(db)
    orchestrator.process_pending_operations()
    assert orchestrator.wait_idle(10)
    client.db = db
    return client


def get(web, url):
    return web.get(url).get_json()


def test_dashboard_badge_names_the_address(web):
    badges = {e["ip_address"]: e["push_status"]["badges"][0]
              for e in get(web, "/api/dashboard")["items"]}
    assert (badges[COVERING]["skip_reason"], badges[COVERING]["note"]) == (REASON, "")
    assert badges[OTHER]["skip_reason"] == ""


def test_counts_do_not_report_a_skip_as_a_manual_route(web):
    from database import get_db
    from routes.dashboard_routes import _counts

    with get_db(web.db) as conn:
        ids = dict(conn.execute("SELECT ip_address, id FROM block_entries").fetchall())
        counts = _counts(conn, list(ids.values()))
    skipped = counts[ids[COVERING]]
    assert skipped["protected_skips"] == {"count": 1, "reasons": [REASON]}
    assert skipped["route_notes"] == 0
    assert counts[ids[OTHER]]["protected_skips"] == {"count": 0, "reasons": []}


def test_operation_apis_name_the_address(web):
    op = web.operation_id
    [group] = get(web, "/api/operations?page=1")["items"]
    assert group["protected_skips"] == {"count": 1, "reasons": [REASON]}
    assert group["route_notes"] == 0

    for url in (f"/api/push-status/items?operation_id={op}", "/api/push-status/items"):
        items = {i["ip"]: (i["skip_reason"], i["note"]) for i in get(web, url)["items"]}
        assert items == {COVERING: (REASON, ""), OTHER: ("", "")}

    [row] = get(web, f"/api/operations/{op}/rows")["items"]
    assert (row["skipped_ips"], row["skip_count"]) == ({COVERING: REASON}, 1)

    [device] = get(web, f"/api/operations/{op}")["devices"]
    assert sorted(p["skip_reason"] for p in device["push_statuses"]) == ["", REASON]


def test_pages_show_the_reason_as_text(web):
    dashboard = web.get("/dashboard").get_data(as_text=True)
    assert REASON in dashboard  # embedded in the initial data
    assert "ui.skipText(entry.protected_skips)" in dashboard

    operations = web.get("/operations").get_data(as_text=True)
    assert "ui.skipText(op.protected_skips)" in operations
    assert "row.skipped_ips[ip]" in operations
    assert "innerHTML" not in operations.split("var STATUSES")[1].split("// Audit log")[0]
    assert "innerHTML" not in web.get("/static/app.js").get_data(as_text=True)
