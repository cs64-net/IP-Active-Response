"""Grouped operations page, summary and drill-down routes.

**Validates: Requirements 16.1, 16.4, 16.5, 16.6, 16.15, 18.6**
"""
import json

import pytest

from conftest import login
from database import get_db
from engine_fakes import add_device, make_db
from routes.operation_routes import load_operations


@pytest.fixture
def db(client, tmp_path, monkeypatch):
    login(client)  # in the app's database, before the test one replaces it
    return make_db(tmp_path, monkeypatch)


def queue(conn, operation_id, device_id, status, ips, pending=None):
    conn.execute(
        "INSERT INTO operation_queue (operation_id, device_id, action, ip_addresses,"
        " pending_ips, status, ip_count) VALUES (?, ?, 'add', ?, ?, ?, ?)",
        (operation_id, device_id, json.dumps(ips),
         None if pending is None else json.dumps(pending), status, len(ips)))


A, B = "203.0.113.1/32", "203.0.113.2/32"


def seed(db):
    """op1: one device completed with a route note, one failed on A. op2: offline."""
    good, bad = add_device(db, hostname="good.invalid"), add_device(db, hostname="bad.invalid")
    off = add_device(db, hostname="off.invalid")
    with get_db(db) as conn:
        conn.execute("UPDATE managed_devices SET status = 'offline' WHERE id = ?", (off,))
        queue(conn, "op1", good, "completed", [A, B], [])
        queue(conn, "op1", bad, "failed", [A, B], [A])
        queue(conn, "op2", off, "pending", [A])
        conn.execute(
            "INSERT INTO failed_items (device_id, ip, action, kind, message, operation_id)"
            " VALUES (?, ?, 'add', 'rejected', 'no room', 'op1')", (bad, A))
        for ip in (A, B):
            conn.execute("INSERT INTO block_entries (ip_address, added_by) VALUES (?, 'a')", (ip,))
        conn.execute(
            "INSERT INTO push_statuses (block_entry_id, device_id, status, note)"
            " VALUES (1, ?, 'success', 'manual route')", (good,))
        conn.execute(
            "INSERT INTO push_statuses (block_entry_id, device_id, status, error_message)"
            " VALUES (1, ?, 'failed', 'no room')", (bad,))
    return good, bad, off


@pytest.mark.parametrize("url", [
    "/api/operations?page=1", "/api/operations/summary", "/api/push-status/items"])
def test_login_required(app, url):
    assert app.test_client().get(url).status_code == 302


@pytest.mark.parametrize("url", [
    "/api/operations?page=0", "/api/operations?page_size=501",
    "/api/operations?page=1&status=nope", "/api/push-status/items?page=x",
    "/api/push-status/items?category=nope", "/api/push-status/items?ip=nope",
    "/api/push-status/items?device_id=-1"])
def test_invalid_input(client, db, url):
    response = client.get(url)
    assert response.status_code == 400
    assert url.split("=")[-1] in response.get_json()["message"]


def test_grouped_page_and_summary(client, db):
    seed(db)
    data = client.get("/api/operations?page=1").get_json()
    assert (data["total"], [o["operation_id"] for o in data["items"]]) == (2, ["op2", "op1"])
    op2, op1 = data["items"]
    assert (op1["status"], op1["device_count"], op1["ips"]) == ("failed", 2, [A, B])
    assert op1["devices"] == {"in_progress": 0, "pending": 0, "failed": 1,
                              "completed": 1, "cancelled": 0}
    assert op1["counts"] == {"succeeded": 3, "failed": 1, "pending": 0,
                             "waiting": 0, "cancelled": 0}
    assert (op1["route_notes"], op2["counts"]["waiting"]) == (1, 1)
    for query in ("status=failed", "search=bad.inv"):
        data = client.get(f"/api/operations?page=1&{query}").get_json()
        assert [o["operation_id"] for o in data["items"]] == ["op1"]
    with get_db(db) as conn:
        assert client.get("/api/operations/summary").get_json() == load_operations(conn)[1]


def test_drill_down_by_operation_and_by_ip(client, db):
    good, bad, _ = seed(db)
    get = lambda query: client.get(f"/api/push-status/items?{query}").get_json()
    [item] = get("operation_id=op1&category=failed")["items"]
    assert (item["device_id"], item["ip"], item["error_message"]) == (bad, A, "no room")
    page = get("operation_id=op1&page=2&page_size=3")
    assert (page["total"], page["pages"], len(page["items"])) == (4, 2, 1)
    [noted] = get(f"operation_id=op1&device_id={good}&ip=203.0.113.1")["items"]
    assert (noted["category"], noted["note"]) == ("succeeded", "manual route")
    data = get(f"ip={A}")
    assert [(i["hostname"], i["category"], i["error_message"], i["note"])
            for i in data["items"]] == [
        ("bad.invalid", "failed", "no room", ""),
        ("good.invalid", "succeeded", None, "manual route")]
    assert get(f"ip={A}&category=failed")["total"] == 1

def test_one_summary_above_the_threshold(client, db):
    """One summary that links to the operation entry (Requirements 27.6, 27.7)."""
    with client.session_transaction() as sess:
        client.environ_base["HTTP_X_CSRF_TOKEN"] = sess["_csrf"]
    with get_db(db) as conn:
        conn.execute("INSERT OR IGNORE INTO app_settings (id) VALUES (1)")
        conn.execute("UPDATE app_settings SET status_summary_threshold = 2 WHERE id = 1")
    add_device(db), add_device(db)
    at = client.post("/blocklist/add", json={"ip_address": A}).get_json()
    assert "summary" not in at

    add_device(db, status="offline")
    added = client.post("/blocklist/add-bulk", json={"ip_addresses": [B]}).get_json()
    summary = added["summary"]
    assert (summary["device_count"], summary["queued_devices"]) == (3, 2)
    assert added["message"] == summary["message"]
    assert summary["url"] == f"/operations?operation_id={added['operation_id']}"
    entry = client.get(
        f"/api/operations?page=1&operation_id={added['operation_id']}").get_json()
    assert [(o["operation_id"], o["device_count"]) for o in entry["items"]] == [
        (added["operation_id"], 2)]

    removed = client.post("/blocklist/remove-bulk", json={"ip_addresses": [B]}).get_json()
    assert removed["summary"]["operation_id"] == removed["operation_id"]
    client.post(f"/blocklist/remove/{A.split('/')[0]}")  # form post: flashed with a link
    page = client.get("/operations").get_data(as_text=True)
    assert 'class="alert-link" href="/operations?operation_id=' in page
