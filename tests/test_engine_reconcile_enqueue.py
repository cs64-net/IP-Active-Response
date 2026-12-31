"""Reconciliation queues corrections through op_queue (E-07, E-13; Requirements 3.2, 8.4)."""

import json

from database import get_db
from engine_fakes import add_device, make_db, query
from fake_routes import FakeLinux, Route
from services.reconciliation_engine import ReconciliationEngine


def addresses(prefix, count):
    return [f"{prefix}.{i // 250}.{i % 250 + 1}/32" for i in range(count)]


def setup(tmp_path, monkeypatch, listed, routes=()):
    db_path = make_db(tmp_path, monkeypatch)
    device_id = add_device(db_path, ssh_username="root")
    with get_db(db_path) as conn:
        conn.executemany(
            "INSERT INTO block_entries (ip_address, added_by) VALUES (?, 'analyst')",
            [(ip,) for ip in listed],
        )
    FakeLinux(*[Route(ip, proto="201") for ip in routes]).install(monkeypatch)
    return db_path, device_id


def test_e07_e13_corrections_are_chunked_and_use_the_retry_setting(tmp_path, monkeypatch):
    listed, stray = addresses("10.1", 1201), addresses("10.2", 501)
    db_path, _ = setup(tmp_path, monkeypatch, listed, routes=stray)
    with get_db(db_path) as conn:
        conn.execute("UPDATE app_settings SET max_retry_attempts = 7")

    result = ReconciliationEngine(db_path).run_reconciliation()

    rows = query(db_path, "SELECT * FROM operation_queue ORDER BY id")
    assert [(r["action"], len(json.loads(r["ip_addresses"]))) for r in rows] == [
        ("remove", 500), ("remove", 1), ("add", 500), ("add", 500), ("add", 201)]
    for row in rows:
        assert (row["source"], row["max_attempts"]) == ("reconciliation", 7)
        assert row["ip_count"] == row["remaining_count"] == len(json.loads(row["ip_addresses"]))
    for action, ips in (("add", listed), ("remove", stray)):
        chunks = [r for r in rows if r["action"] == action]
        assert len({r["operation_id"] for r in chunks}) == 1
        assert sorted(ip for r in chunks for ip in json.loads(r["ip_addresses"])) == sorted(ips)
    assert result["corrective_ops"] == 2  # operations, not rows


def test_e13_queued_adds_get_a_push_status(tmp_path, monkeypatch):
    new, failed, lost = "10.0.0.1/32", "10.0.0.2/32", "10.0.0.3/32"
    db_path, device_id = setup(tmp_path, monkeypatch, [new, failed, lost])
    with get_db(db_path) as conn:
        for ip, status in ((failed, "failed"), (lost, "success")):
            conn.execute(
                "INSERT INTO push_statuses (block_entry_id, device_id, status) "
                "SELECT id, ?, ? FROM block_entries WHERE ip_address = ?",
                (device_id, status, ip),
            )

    ReconciliationEngine(db_path).run_reconciliation()

    statuses = query(db_path, "SELECT be.ip_address, ps.status FROM push_statuses ps "
                              "JOIN block_entries be ON be.id = ps.block_entry_id")
    assert {r["ip_address"]: r["status"] for r in statuses} == {
        new: "pending", failed: "pending", lost: "success"}


def test_reconciliation_adjusts_records(tmp_path, monkeypatch):
    db_path = make_db(tmp_path, monkeypatch)
    listed = ["203.0.113.1/32", "203.0.113.2/32"]
    extra = "203.0.113.9/32"
    device_id = add_device(db_path, "pfsense", block_method="floating_rule")
    with get_db(db_path) as conn:
        conn.executemany(
            "INSERT INTO block_entries (ip_address, added_by) VALUES (?, 't')",
            [(ip,) for ip in listed])
        conn.execute(
            "INSERT INTO device_records (device_id, ip, confirmed, methods) "
            "VALUES (?, ?, 1, '[\"floating_rule\"]')", (device_id, listed[1]))
    monkeypatch.setattr(ReconciliationEngine, "get_actual_state",
                        lambda self, device: {listed[0], extra})

    ReconciliationEngine(db_path).run_reconciliation()

    records = query(db_path, "SELECT ip, confirmed, methods FROM device_records ORDER BY ip")
    assert [(r["ip"], r["confirmed"]) for r in records] == [
        (listed[0], 1), (listed[1], 0), (extra, 0)]
    assert {r["methods"] for r in records} == {'["floating_rule"]'}
    assert [(r["action"], r["ip_addresses"]) for r in query(
        db_path, "SELECT action, ip_addresses FROM operation_queue ORDER BY id")] == [
        ("remove", f'["{extra}"]'), ("add", f'["{listed[1]}"]')]
