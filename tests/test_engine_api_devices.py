"""Paged device status route and the device list on the Devices page.

**Validates: Requirements 14.7, 15.4, 16.3, 16.6, 16.8, 16.15, 18.6**
"""
import pytest

from conftest import login
from database import get_db
from engine_fakes import add_device, make_db, query


@pytest.fixture
def db(client, tmp_path, monkeypatch):
    login(client)  # in the app's database, before the test one replaces it
    return make_db(tmp_path, monkeypatch)


A, B = "203.0.113.1/32", "203.0.113.2/32"


def test_login_required(app):
    assert app.test_client().get("/api/devices/status").status_code == 302


@pytest.mark.parametrize("query", ["page=0", "page=x", "page_size=501", "state=nope"])
def test_invalid_input(client, db, query):
    response = client.get("/api/devices/status?" + query)
    assert response.status_code == 400
    assert query.split("=")[1] in response.get_json()["message"]


def test_counts_offline_fields_and_initial_sync(client, db):
    done = add_device(db, hostname="a.invalid")
    off = add_device(db, hostname="b.invalid", status="offline",
                     offline_since="2026-01-01 10:00:00",
                     next_check_at="2026-01-01 10:05:00")
    broken = add_device(db, hostname="c.invalid", status="unknown")
    with get_db(db) as conn:
        for ip in (A, B):
            conn.execute("INSERT INTO block_entries (ip_address, added_by) VALUES (?, 'a')", (ip,))
            conn.execute("INSERT INTO device_records (device_id, ip, confirmed) VALUES (?, ?, 1)",
                         (done, ip))
        conn.execute("INSERT INTO device_records (device_id, ip, confirmed) VALUES (?, ?, 1)",
                     (off, A))
        # Excluded failures leave no Pending_Work but keep the sync incomplete
        for ip in (A, B):
            conn.execute(
                "INSERT INTO failed_items (device_id, ip, action, kind, message)"
                " VALUES (?, ?, 'add', 'capacity', 'full')", (broken, ip))

    data = client.get("/api/devices/status").get_json()
    assert data["states"] == {"online": 1, "offline": 1, "unknown": 1}
    first, second, third = data["items"]
    assert (first["pending_count"], first["sync"], first["offline_since"]) == (0, None, None)
    assert (second["offline_since"], second["next_check_at"], second["pending_count"]) == (
        "2026-01-01 10:00:00", "2026-01-01 10:05:00", 1)
    assert second["sync"] == {"applied": 1, "remaining": 1, "failed": 0, "state": "offline"}
    assert third["pending_count"] == 0
    assert third["sync"] == {"applied": 0, "remaining": 0, "failed": 2, "state": "failed"}


def test_state_filter_and_paging(client, db):
    for number in range(3):
        add_device(db, hostname=f"{number}.invalid", status="offline")
    add_device(db, hostname="up.invalid")
    data = client.get("/api/devices/status?state=offline&page=2&page_size=2").get_json()
    assert (data["total"], [d["hostname"] for d in data["items"]]) == (3, ["2.invalid"])
    assert data["states"]["online"] == 1


def test_devices_page_has_status_list_and_edit_modal(client, db):
    device_id = add_device(db, hostname="a.invalid")
    page = client.get("/devices").get_data(as_text=True)
    assert 'id="deviceStatusList"' in page
    assert "ui.poll('device-status'" in page
    assert f'id="editModal{device_id}"' in page


@pytest.mark.parametrize("device_type", ["fortinet", "palo_alto"])
@pytest.mark.parametrize("route", ["/devices/add", "/devices/add-json"])
def test_add_keeps_custom_https_port(client, db, route, device_type):
    headers = {"X-CSRF-Token": login(client), "X-Requested-With": "XMLHttpRequest"}
    fields = {"device_type": device_type, "hostname": "fw.invalid",
              "connection_protocol": "https", "api_key": "placeholder", "api_port": "8443"}
    body = {"json": fields} if route.endswith("-json") else {"data": fields}
    response = client.post(route, headers=headers, **body)
    assert response.status_code == 200, response.get_data(as_text=True)
    [row] = query(db, "SELECT api_port FROM managed_devices")
    assert row["api_port"] == 8443
