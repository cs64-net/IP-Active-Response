"""Each failed item keeps the reason for its IP (Requirements 21.1, 21.7)."""
import json

from clients.errors import DeviceError
from services import op_queue
from services.push_orchestrator import PushOrchestrator
from tests.engine_fakes import FakeFleet, add_device, make_db, query
from database import get_db

A, B = "203.0.113.1/32", "203.0.113.2/32"
SECRET = "hunter2-secret"


def _push(tmp_path, monkeypatch, setup, ips=(A, B), device_type="linux"):
    """Push one ``add`` row; the device becomes *device_type* after it is queued."""
    db = make_db(tmp_path, monkeypatch)
    fleet = FakeFleet().install(monkeypatch)
    device_id = add_device(db, ssh_password=SECRET)
    setup(fleet.device(device_id))
    with get_db(db) as conn:
        for ip in ips:
            conn.execute(
                "INSERT INTO block_entries (ip_address, added_by) VALUES (?, 'manual')", (ip,))
        op_queue.enqueue(conn, device_id, "add", list(ips), "manual", "op-1")
        # enqueue would split the row at the cloud limit
        conn.execute("UPDATE managed_devices SET device_type = ?", (device_type,))
    PushOrchestrator(db).dispatch_batch(device_id)
    items = {r["ip"]: r["message"] for r in query(db, "SELECT ip, message FROM failed_items")}
    audit = [json.loads(r["details"]) for r in query(
        db, "SELECT details FROM audit_log WHERE event_type = 'push'")]
    return items, audit


def test_each_ip_keeps_its_own_redacted_reason(tmp_path, monkeypatch):
    def setup(device):
        device.fail_ips = {A: f"bad route, password {SECRET}", B: "table full"}

    items, (details,) = _push(tmp_path, monkeypatch, setup)

    assert items == {A: "bad route, password ***", B: "table full"}
    assert details["failures"] == {"bad route, password ***": [A], "table full": [B]}
    assert SECRET not in json.dumps(details)


def test_ip_without_a_reason_does_not_get_the_count_summary(tmp_path, monkeypatch):
    items, (details,) = _push(
        tmp_path, monkeypatch, lambda device: setattr(device, "fail_ips", {A: ""}))

    assert items == {A: "The linux device gave no reason for rejecting this IP"}
    assert details["failures"] == {items[A]: [A]}


def test_call_error_is_the_reason_of_every_ip(tmp_path, monkeypatch):
    error = DeviceError("auth", f"login refused for {SECRET}")

    items, (details,) = _push(tmp_path, monkeypatch, lambda d: d.raise_next(error))

    assert items == {A: "login refused for ***", B: "login refused for ***"}
    assert sorted(details["failures"]["login refused for ***"]) == [A, B]


def test_unsent_chunks_keep_the_device_reason_at_capacity(tmp_path, monkeypatch):
    ips = [f"10.0.{i // 250}.{i % 250 + 1}/32" for i in range(60)]

    items, _ = _push(tmp_path, monkeypatch,
                     lambda d: setattr(d, "fail_ips", dict.fromkeys(ips, "rule limit hit")),
                     ips=ips, device_type="oci_nsg")

    # One chunk of 50 was sent; the other 10 were not
    assert sorted(items.values()) == sorted(
        ["rule limit hit"] * 50 + ["Skipped — device at capacity: rule limit hit"] * 10)
