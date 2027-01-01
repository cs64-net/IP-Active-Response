"""Manual route notes in the API and the pages.

**Validates: Requirements 2.4, 19.5, 19.6, 19.11**
"""

import pytest

from auth import hash_password
from conftest import PASSWORD, login
from database import get_db
from engine_fakes import FakeFleet, add_device, make_db
from services.push_orchestrator import PushOrchestrator
from services.rules_engine import RulesEngine

IP = "203.0.113.5/32"
IP6 = "2001:db8::5/128"
ROUTE = 'blackhole </script><img src=x onerror="alert(1)">'


@pytest.fixture
def noted(client, tmp_path, monkeypatch):
    """A block and an unblock that both meet a manual route, run by the orchestrator."""
    login(client)  # in the app's database, before the test one replaces it
    db_path = make_db(tmp_path, monkeypatch)
    fleet = FakeFleet().install(monkeypatch)
    with get_db(db_path) as conn:
        conn.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'admin')",
                     ("analyst", hash_password(PASSWORD)))
    device = fleet.device(add_device(db_path))

    def manual_route(action, ips):
        return {"success": [], "failed": [], "skipped": list(ips),
                "notes": {ip: ROUTE for ip in ips}}

    device.apply = manual_route
    engine = RulesEngine(db_path=db_path)

    def run():
        orchestrator = PushOrchestrator(db_path)
        orchestrator.process_pending_operations()
        assert orchestrator.wait_idle(10)

    add_id = engine.process_block([IP, IP6], "tester")["operation_id"]
    run()
    remove_id = engine.process_unblock([IP6], "tester")["operation_id"]
    run()
    return client, add_id, remove_id


def test_dashboard_api_counts_noted_add_as_synced(noted):
    client, _, _ = noted
    data = client.get("/api/dashboard").get_json()

    [entry] = data["items"]
    [status] = entry["push_status"]["badges"]
    assert (status["status"], status["note"]) == ("success", ROUTE)
    assert data["devices"][0]["synced_count"] == data["total_blocked"] == 1


def test_operation_apis_return_route_notes(noted):
    client, add_id, remove_id = noted

    operations = client.get("/api/operations").get_json()["operations"]
    notes = {op["action"]: op["ip_notes"] for op in operations}
    assert notes == {"add": {}, "remove": {IP6: ROUTE}}

    [removal] = client.get(f"/api/operations/{remove_id}").get_json()["devices"]
    assert removal["ip_notes"] == {IP6: ROUTE}
    [addition] = client.get(f"/api/operations/{add_id}").get_json()["devices"]
    assert [ps["note"] for ps in addition["push_statuses"]] == [ROUTE]


def test_dashboard_page_shows_note_and_escapes_route_text(noted):
    client, _, _ = noted
    page = client.get("/dashboard").get_data(as_text=True)

    assert r"blackhole \u003c/script\u003e" in page  # embedded in the initial data
    assert ROUTE not in page and "<img src=x" not in page


def test_operations_page_shows_escaped_removal_notes(noted):
    client, _, _ = noted
    page = client.get("/operations").get_data(as_text=True)

    assert "Manual route left in place" in page
    assert "row.ip_notes[ip]" in page
    assert "innerHTML" not in page.split("var STATUSES")[1].split("// Audit log")[0]
