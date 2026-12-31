"""Paged dashboard API: paging, filters, counts and device fields.

**Validates: Requirements 14.7, 16.2, 16.6, 16.9, 16.15, 18.6**
"""
import pytest

from database import get_db
from engine_fakes import add_device, make_db
from conftest import login
from services import pending_work


@pytest.fixture
def db(client, tmp_path, monkeypatch):
    login(client)  # in the app's database, before the test one replaces it
    return make_db(tmp_path, monkeypatch)


def run(db, sql, rows):
    with get_db(db) as conn:
        conn.executemany(sql, rows)


def block(db, ips):
    run(db, "INSERT INTO block_entries (ip_address, added_by) VALUES (?, 'analyst')",
        [(ip,) for ip in ips])


def test_login_required(app):
    assert app.test_client().get("/api/dashboard").status_code == 302


@pytest.mark.parametrize("query", ["page=0", "page_size=501", "sort=nope", "status=nope"])
def test_invalid_input(client, db, query):
    response = client.get(f"/api/dashboard?{query}")
    assert response.status_code == 400
    assert query.split("=")[1] in response.get_json()["message"]


def test_paging_search_sort_and_status_cover_the_whole_set(client, db):
    device = add_device(db)
    block(db, [f"203.0.113.{i}/32" for i in range(1, 8)])
    run(db, "INSERT INTO push_statuses (block_entry_id, device_id, status) VALUES (?, ?, ?)",
        [(7, device, "failed")])

    data = client.get("/api/dashboard?page=2&page_size=3&sort=ip").get_json()
    assert [e["ip_address"] for e in data["items"]] == [f"203.0.113.{i}/32" for i in (4, 5, 6)]
    assert (data["total"], data["pages"], data["total_blocked"]) == (7, 3, 7)
    for query in ("search=113.7", "status=failed"):
        data = client.get(f"/api/dashboard?page_size=3&{query}").get_json()
        assert [e["ip_address"] for e in data["items"]] == ["203.0.113.7/32"]
        assert data["total_blocked"] == 7


@pytest.mark.parametrize("devices", [1, 10, 100, 1000])
def test_badges_up_to_the_threshold_and_counts_above(client, db, devices):
    ids = [add_device(db, hostname=f"fw{i}.invalid") for i in range(devices)]
    block(db, ["203.0.113.1/32"])
    run(db, "INSERT INTO push_statuses (block_entry_id, device_id, status) VALUES (1, ?, 'pending')",
        [(i,) for i in ids])
    run(db, "UPDATE managed_devices SET status = 'offline' WHERE id = ?", [(ids[0],)])

    data = client.get("/api/dashboard").get_json()
    status = data["items"][0]["push_status"]
    if devices <= 20:
        assert len(status["badges"]) == devices and "counts" not in status
    else:
        assert status == {"counts": {"succeeded": 0, "failed": 0, "pending": devices - 1,
                                     "waiting": 1, "cancelled": 0}}
    assert len(data["devices"]) == devices
    assert client.get("/dashboard").status_code == 200


def test_offline_device_fields_and_pending_count(client, db):
    offline = add_device(db, hostname="off.invalid")
    other = add_device(db)
    block(db, ["203.0.113.1/32", "203.0.113.2/32", "203.0.113.3/32"])
    run(db, "INSERT INTO device_records (device_id, ip, confirmed) VALUES (?, ?, ?)",
        [(offline, "203.0.113.1/32", 1), (offline, "198.51.100.1/32", 1),
         (other, "203.0.113.2/32", 0)])
    run(db, "INSERT INTO failed_items (device_id, ip, action, kind) VALUES (?, ?, 'add', 'auth')",
        [(offline, "203.0.113.2/32")])
    run(db, "UPDATE managed_devices SET status = 'offline', offline_since = ?,"
            " next_check_at = ? WHERE id = ?",
        [("2024-01-01 00:00:00", "2024-01-01 00:05:00", offline)])

    with get_db(db) as conn:
        counts = pending_work.pending_counts(conn)
        for device in (offline, other):
            assert counts[device] == len(pending_work.pending_adds(conn, device)) + len(
                pending_work.pending_removes(conn, device))
    devices = {d["id"]: d for d in client.get("/api/dashboard").get_json()["devices"]}
    assert (devices[offline]["pending_count"], devices[offline]["offline_since"],
            devices[offline]["next_check_at"]) == (2, "2024-01-01 00:00:00", "2024-01-01 00:05:00")
    assert devices[other]["offline_since"] is None
