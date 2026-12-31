"""Failure kinds, retry delays and exclusions (E-01, E-19).

**Validates: Requirements 3.1, 3.4, 5.5, 12.10, 17.5**
"""

import json
import logging

import pytest

from clients.errors import DeviceError
from clock_fake import FakeClock
from database import get_db
from engine_fakes import FakeFleet, add_device, make_db, query
from fake_routes import FakeLinux
from services import device_records, op_queue
from services.push_orchestrator import PushOrchestrator
from services.reconciliation_engine import ReconciliationEngine
from services.redaction import redact
from services.rules_engine import RulesEngine

WAIT = 5
IP = "203.0.113.5/32"
IP2 = "203.0.113.6/32"


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


@pytest.fixture
def fleet(monkeypatch):
    return FakeFleet().install(monkeypatch)


@pytest.fixture
def clock(monkeypatch):
    return FakeClock().install(monkeypatch)


def run(db, sql, params=()):
    with get_db(db) as conn:
        conn.execute(sql, params)


def queue(db, device_id, ips=(IP,), action="add", source="api"):
    with get_db(db) as conn:
        if action == "add":
            conn.executemany("INSERT OR IGNORE INTO block_entries (ip_address, added_by) "
                             "VALUES (?, 't')", [(ip,) for ip in ips])
        return op_queue.enqueue(conn, device_id, action, list(ips), source, "op")


def poll(db, orchestrator=None):
    orchestrator = orchestrator or PushOrchestrator(db)
    orchestrator.process_pending_operations()
    assert orchestrator.wait_idle(WAIT)


def rows(db):
    return query(db, "SELECT * FROM operation_queue ORDER BY id")


def statuses(db):
    return query(db, "SELECT be.ip_address AS ip, ps.status, ps.error_message "
                     "FROM push_statuses ps "
                     "JOIN block_entries be ON be.id = ps.block_entry_id ORDER BY be.id")


@pytest.mark.parametrize("kind", ["auth", "config", "capacity"])
def test_e01_terminal_kind_uses_no_attempt_and_excludes(db, fleet, clock, kind):
    device_id = add_device(db)
    fleet.device(device_id).raise_next(DeviceError(kind, "why"), times=5)
    queue(db, device_id)

    poll(db)
    clock.advance(86400)
    poll(db)

    [row] = rows(db)
    assert (row["status"], row["failure_kind"], row["attempt_count"],
            row["next_retry_at"]) == ("failed", kind, 0, None)
    assert len(fleet.device(device_id).calls) == 1
    assert statuses(db) == [{"ip": IP, "status": "failed", "error_message": "why"}]
    assert items(db) == [(IP, "add", kind, 0)]


@pytest.mark.parametrize("error, kind", [
    (DeviceError("timeout", "commit timed out"), "timeout"),
    (RuntimeError("Authentication failed (401)"), "rejected"),
])
def test_e19_other_kinds_are_retried_with_capped_delay(db, fleet, clock, error, kind):
    run(db, "UPDATE app_settings SET retry_backoff_base = 1000, max_retry_attempts = 5")
    device_id = add_device(db)
    fleet.device(device_id).raise_next(error, times=10)
    queue(db, device_id)

    delays = []
    for _ in range(5):
        poll(db)
        [row] = rows(db)
        if row["next_retry_at"]:
            [diff] = query(db, "SELECT strftime('%s', ?) - strftime('%s', ?) AS s",
                           (row["next_retry_at"], clock.now().strftime("%Y-%m-%d %H:%M:%S")))
            delays.append(diff["s"])
        clock.advance(3600)

    assert delays == [1000, 2000, 3600, 3600]
    assert (row["status"], row["failure_kind"], row["attempt_count"],
            row["next_retry_at"]) == ("failed", kind, 5, None)
    assert items(db) == [(IP, "add", kind, 0)]


def test_unclassified_exception_is_logged_with_traceback(db, fleet, caplog):
    device_id = add_device(db, ssh_password="placeholder-pw")
    fleet.device(device_id).raise_next(RuntimeError("bad placeholder-pw"))
    queue(db, device_id)

    with caplog.at_level(logging.INFO):
        poll(db)

    assert "Traceback" in caplog.text
    assert "placeholder-pw" not in caplog.text
    assert rows(db)[0]["error_message"] == "bad ***"


def test_e19_failure_count_of_401_is_not_an_auth_error(db, fleet):
    ips = [f"10.0.{i // 250}.{i % 250 + 1}/32" for i in range(401)]
    device_id = add_device(db)
    fleet.device(device_id).fail_ips = dict.fromkeys(ips, "rejected by device")
    queue(db, device_id, ips)

    poll(db)

    [row] = rows(db)
    assert row["failure_kind"] == "rejected" and row["next_retry_at"]
    assert row["error_message"] == "401 IPs failed on linux device: rejected by device"


@pytest.mark.parametrize("action", ["add", "remove"])
def test_each_ip_keeps_its_own_reason_without_credentials(db, fleet, action):
    device_id = add_device(db, ssh_password="placeholder-pw")
    fleet.device(device_id).present = {IP, IP2} if action == "remove" else set()
    fleet.device(device_id).fail_ips = {IP: "conflict A",
                                        IP2: "sudo placeholder-pw refused"}
    queue(db, device_id, (IP, IP2), action)

    poll(db)

    expected = {IP: "conflict A", IP2: "sudo *** refused"}
    [row] = rows(db)
    assert "placeholder-pw" not in row["error_message"]
    if action == "add":
        assert {s["ip"]: s["error_message"] for s in statuses(db)} == expected
    else:
        assert json.loads(row["ip_errors"]) == expected
    assert {r["ip"]: (r["action"], r["message"]) for r in query(
        db, "SELECT * FROM failed_items")} == {
            ip: (action, text) for ip, text in expected.items()}


def test_confirmed_ips_of_a_device_error_are_recorded_first(db, fleet, clock):
    device_id = add_device(db)
    device = fleet.device(device_id)
    device.raise_next(DeviceError("timeout", "cut off", success=[IP]))
    queue(db, device_id, (IP, IP2))

    poll(db)
    assert [s["status"] for s in statuses(db)] == ["success", "failed"]
    assert json.loads(rows(db)[0]["pending_ips"]) == [IP2]

    assert items(db) == [(IP2, "add", "timeout", 0)]

    clock.advance(3600)
    poll(db)
    assert items(db) == [(IP2, "add", "timeout", 1)]
    assert device.calls[-1] == ("add", [IP2])
    assert (rows(db)[0]["status"], rows(db)[0]["failure_kind"]) == ("completed", None)


def test_auth_failure_fails_remaining_rows_without_another_login(db, fleet):
    device_id = add_device(db)
    fleet.device(device_id).raise_next(DeviceError("auth", "login refused"), times=5)
    queue(db, device_id, (IP,))
    queue(db, device_id, (IP2,))

    poll(db)

    assert len(fleet.device(device_id).calls) == 1
    assert [(r["status"], r["failure_kind"], r["next_retry_at"]) for r in rows(db)] == [
        ("failed", "auth", None)] * 2
    assert items(db) == [(IP, "add", "auth", 0), (IP2, "add", "auth", 0)]


def test_unsupported_device_type_is_a_config_failure(db, fleet, monkeypatch):
    from services import push_orchestrator
    monkeypatch.delitem(push_orchestrator.CLIENT_REGISTRY, "linux")
    queue(db, add_device(db))

    poll(db)

    assert rows(db)[0]["failure_kind"] == "config"


@pytest.mark.parametrize("kind, retried", [("auth", False), ("timeout", True)])
def test_route_tagging_failure_follows_its_kind(db, fleet, monkeypatch, kind, retried):
    from services import route_tagging

    def fail(*args):
        raise DeviceError(kind, "no tags")

    monkeypatch.setattr(route_tagging, "tag_device", fail)
    queue(db, add_device(db))

    poll(db)

    [row] = rows(db)
    assert row["failure_kind"] == kind
    assert bool(row["next_retry_at"]) is retried
    assert row["error_message"] == "Route tagging failed: no tags"


def items(db):
    return [tuple(r.values()) for r in query(
        db, "SELECT ip, action, kind, resolved_at IS NOT NULL FROM failed_items "
            "ORDER BY ip, action")]


def reconcile_setup(db, monkeypatch):
    device_id = add_device(db, ssh_username="root")
    FakeLinux().install(monkeypatch)
    with get_db(db) as conn:
        for ip in (IP, IP2):
            conn.execute("INSERT INTO block_entries (ip_address, added_by) "
                         "VALUES (?, 't')", (ip,))
        device_records.record_failures(conn, device_id, "add", [IP], "auth")
    return device_id


def test_reconciliation_skips_excluded_ips(db, monkeypatch):
    reconcile_setup(db, monkeypatch)

    ReconciliationEngine(db).run_reconciliation()

    assert [json.loads(r["ip_addresses"]) for r in rows(db)] == [[IP2]]
    assert items(db) == [(IP, "add", "auth", 0)]


def test_unblock_and_block_end_an_exclusion(db, fleet):
    device_id = add_device(db)
    fleet.device(device_id).raise_next(DeviceError("auth", "login refused"), times=5)
    engine = RulesEngine(db)

    engine.process_block([IP], "t")
    poll(db)
    engine.process_unblock([IP], "t")
    assert items(db) == [(IP, "add", "auth", 1)]

    poll(db)  # the removal is refused too
    engine.process_block([IP], "t")
    assert items(db) == [(IP, "remove", "auth", 1)]


def test_a_row_cancelled_during_its_call_writes_no_failure(db, fleet, monkeypatch):
    device_id = add_device(db)
    queue(db, device_id)

    def cancel_then_fail(ips):
        run(db, "UPDATE operation_queue SET status = 'cancelled'")
        raise DeviceError("timeout", "cut off")

    monkeypatch.setattr(fleet.device(device_id), "add_rules_bulk", cancel_then_fail,
                        raising=False)
    poll(db)

    assert items(db) == []


def test_redact_covers_cloud_keys_and_url_credentials():
    device = {"cloud_credentials": json.dumps(
        {"client_secret": "placeholder-secret", "network_name": "default"})}

    text = redact("placeholder-secret on default https://u:pw@host/api?key=abc123&x=1",
                  device)

    assert text == "*** on default https://***@host/api?key=***&x=1"
