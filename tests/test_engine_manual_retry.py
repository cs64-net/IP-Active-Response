"""Manual retry of failed items (E-48, E-50).

Requirements 3.1, 16.10 to 16.13, 18.6, 25.5, 25.6 and 28.8.
"""

import pytest

from clients.errors import DeviceError
from config import Config
from conftest import login, token
from database import get_db
from services import device_records, manual_retry, push_orchestrator
from tests.engine_fakes import add_device, make_db, query
from tests.fake_routes import FakeLinux, Route

GONE, THERE, ADD = "203.0.113.1/32", "203.0.113.2/32", "203.0.113.3/32"


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


def fail(db, device_id, action, ips, kind="rejected", operation_id="op-1"):
    with get_db(db) as conn:
        device_records.record_failures(conn, device_id, action, ips, kind,
                                       operation_id=operation_id)


def listed(db, *ips):
    with get_db(db) as conn:
        conn.executemany("INSERT INTO block_entries (ip_address, added_by) VALUES (?, 't')",
                         [(i,) for i in ips])


def record(db, device_id, *ips):
    with get_db(db) as conn:
        conn.executemany(
            "INSERT INTO device_records (device_id, ip, confirmed) VALUES (?, ?, 0)",
            [(device_id, i) for i in ips])


def queued(db):
    return [(r["device_id"], r["action"], r["ip_addresses"], r["attempt_count"])
            for r in query(db, "SELECT * FROM operation_queue WHERE status = 'pending' "
                               "ORDER BY id")]


def failed(db):
    return {(r["device_id"], r["ip"]) for r in query(db, "SELECT * FROM failed_items")}


def test_e48_retry_queues_pending_work_and_skips_the_rest(db):
    device_id = add_device(db, device_type="cisco_ios")
    listed(db, ADD, THERE)
    with get_db(db) as conn:  # an unfinished add covers THERE
        conn.execute(
            """INSERT INTO operation_queue (operation_id, device_id, action, ip_addresses)
               VALUES ('running', ?, 'add', ?)""", (device_id, f'["{THERE}"]'))
    # GONE is no longer listed, so its add is not Pending_Work
    fail(db, device_id, "add", [ADD, THERE, GONE], kind="auth")

    result = manual_retry.retry(db, "analyst", "operation", operation_id="op-1")

    assert result == {"queued": 1, "skipped": 2}
    assert queued(db)[1:] == [(device_id, "add", f'["{ADD}"]', 0)]
    assert failed(db) == {(device_id, THERE), (device_id, GONE)}
    (entry,) = query(db, "SELECT * FROM audit_log WHERE event_type = 'retry'")
    assert entry["user"] == "analyst" and '"ip_count": 1' in entry["details"]


def test_e48_offline_device_only_loses_the_exclusion(db):
    device_id = add_device(db, status="offline")
    other = add_device(db, device_type="cisco_ios")
    listed(db, ADD)
    fail(db, device_id, "add", [ADD], kind="config")
    fail(db, other, "add", [ADD])

    result = manual_retry.retry(db, "analyst", "item", device_id=device_id, ip=ADD)

    assert result == {"queued": 1, "skipped": 0}
    assert queued(db) == [] and failed(db) == {(other, ADD)}


@pytest.mark.parametrize("answers", [True, False])
def test_e48_removals_are_settled_before_they_are_queued(db, monkeypatch, answers):
    linux = FakeLinux(Route(THERE, proto="201")).install(monkeypatch)

    def client(device):
        if not answers:
            raise DeviceError("auth", "login refused")
        return linux

    monkeypatch.setitem(push_orchestrator.CLIENT_REGISTRY, "linux", client)
    device_id = add_device(db)
    record(db, device_id, GONE, THERE)
    fail(db, device_id, "remove", [GONE, THERE])

    result = manual_retry.retry(db, "analyst", "all")

    if answers:
        assert result == {"queued": 1, "skipped": 1}  # GONE was settled
        assert queued(db) == [(device_id, "remove", f'["{THERE}"]', 0)]
    else:
        assert result == {"queued": 0, "skipped": 2}
        assert queued(db) == [] and len(failed(db)) == 2


@pytest.fixture
def web(client):
    client.environ_base["HTTP_X_CSRF_TOKEN"] = login(client)
    return client


@pytest.mark.parametrize("body", [
    [1], {}, {"scope": "x"}, {"scope": "device"}, {"scope": "device", "device_id": True},
    {"scope": "item", "device_id": 1, "ip": "nope"},
    {"scope": "item", "device_id": 1, "ip": ADD, "action": "drop"},
    {"scope": "operation", "operation_id": ""},
])
def test_retry_rejects_invalid_input(web, body):
    assert web.post("/api/retry", json=body).status_code == 400


def test_retry_needs_a_login_and_reports_counts(client):
    response = client.post("/api/retry", json={"scope": "all"},
                           headers={"X-CSRF-Token": token(client)})
    assert response.status_code == 302

    client.environ_base["HTTP_X_CSRF_TOKEN"] = login(client)
    response = client.post("/api/retry", json={"scope": "operation", "operation_id": "none"})
    assert response.get_json()["queued"] == 0 and response.get_json()["skipped"] == 0
    assert "Retry all failures" in client.get("/settings/engine").get_data(as_text=True)


def test_e50_changed_credentials_retry_auth_and_config_failures(web):
    path = Config.DATABASE_PATH
    device_id = add_device(path, device_type="cisco_ios", ssh_password="old")
    ips = ["198.51.100.1/32", "198.51.100.2/32"]
    listed(path, *ips)
    fail(path, device_id, "add", ips[:1], kind="auth")
    fail(path, device_id, "add", ips[1:], kind="rejected")
    try:
        web.post(f"/devices/edit/{device_id}", data={"friendly_name": "renamed"})
        assert len(failed(path)) >= 2

        web.post(f"/devices/edit/{device_id}", data={"ssh_password": "new"})

        rows = query(path, "SELECT ip_addresses FROM operation_queue WHERE device_id = ?",
                     (device_id,))
        assert rows == [{"ip_addresses": f'["{ips[0]}"]'}]
        assert [r["ip"] for r in query(
            path, "SELECT ip FROM failed_items WHERE device_id = ?", (device_id,))] == ips[1:]

        operations = web.get("/api/operations").get_json()["operations"]
        assert [o["failed_ips"] for o in operations if o["device_id"] == device_id] == [[]]
    finally:  # this database is shared by the web tests
        with get_db(path) as conn:
            for table in ("operation_queue", "failed_items", "push_statuses"):
                conn.execute(f"DELETE FROM {table} WHERE device_id = ?", (device_id,))
            conn.execute("DELETE FROM managed_devices WHERE id = ?", (device_id,))
            conn.execute("DELETE FROM block_entries WHERE ip_address IN (?, ?)", ips)
