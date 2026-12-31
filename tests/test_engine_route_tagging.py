"""Tagging of the previous version's Linux routes, and storage of route notes.

The real LinuxClient runs against ``FakeLinux``; only the SSH transport is faked.

**Validates: Requirements 19.5, 19.6, 19.8, 19.9, 19.11**
"""

import json

import pytest

from clients.linux_client import LinuxClient
from clock_fake import FakeClock
from database import get_db, init_db
from engine_fakes import add_device, make_db, query
from fake_routes import FakeLinux, Route
from services import connectivity, op_queue
from services.push_orchestrator import PushOrchestrator
from services.queue_processor import QueueProcessor
from services.rules_engine import RulesEngine

IP = "203.0.113.5/32"


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


def linux(db, monkeypatch, *routes, backlog=(IP,), busybox=False):
    """A Linux device whose *backlog* IPs were applied by the previous version."""
    fake = FakeLinux(*routes, busybox=busybox)
    fake.install(monkeypatch)
    device_id = add_device(db, ssh_username="root")
    with get_db(db) as conn:
        conn.executemany("INSERT INTO linux_tag_backlog VALUES (?, ?)",
                         [(device_id, ip) for ip in backlog])
    return fake, device_id


def backlog_rows(db):
    return [r["ip_address"] for r in query(db, "SELECT ip_address FROM linux_tag_backlog")]


def operations(db):
    return query(db, "SELECT status, attempt_count, error_message, ip_notes "
                     "FROM operation_queue ORDER BY id")


def unblock_listed_ip(db):
    with get_db(db) as conn:
        conn.execute("INSERT INTO block_entries (ip_address, added_by) VALUES (?, 't')", (IP,))
    RulesEngine(db).process_unblock([IP], "t")


def queue_add(db, device_id, ip=IP):
    with get_db(db) as conn:
        conn.execute("INSERT OR IGNORE INTO block_entries (ip_address, added_by) "
                     "VALUES (?, 't')", (ip,))
        op_queue.enqueue(conn, device_id, "add", [ip], "api", "op")


def dispatch(db):
    orchestrator = PushOrchestrator(db)
    orchestrator.process_pending_operations()
    assert orchestrator.wait_idle(10)


def poll(processor):
    processor.poll()
    assert processor.orchestrator.wait_idle(10)


def retry_now(db):
    with get_db(db) as conn:
        conn.execute("UPDATE operation_queue SET next_retry_at = '2000-01-01 00:00:00'")


def unreachable(monkeypatch):
    def refuse(client):
        raise ConnectionRefusedError("connection refused")
    monkeypatch.setattr(LinuxClient, "_get_ssh_client", refuse)


def test_e52_unblock_before_tagging_tags_then_removes(db, monkeypatch):
    fake, _ = linux(db, monkeypatch, Route(IP))
    unblock_listed_ip(db)

    dispatch(db)

    assert fake.find(IP) == []
    assert [c.split()[0] for c in fake.changes()] == ["bash", "bash"]
    assert "replace" in fake.changes()[0] and "del" in fake.changes()[1]
    assert operations(db)[0]["status"] == "completed"
    assert backlog_rows(db) == []


def test_e52_unreachable_device_keeps_backlog_across_restart(db, monkeypatch):
    fake, _ = linux(db, monkeypatch, Route(IP))
    unblock_listed_ip(db)
    with monkeypatch.context() as outage:
        unreachable(outage)
        dispatch(db)

    [op] = operations(db)
    assert (op["status"], op["attempt_count"]) == ("cancelled", 0)
    assert op["error_message"] == "device offline"
    assert backlog_rows(db) == [IP] and fake.find(IP)

    init_db(db)  # restart
    [device] = query(db, "SELECT id, status FROM managed_devices")
    assert device["status"] == "offline"
    connectivity.record_reached(device["id"], by_call=False)
    with get_db(db) as conn:  # forced: queueing on recovery is not built yet
        op_queue.enqueue(conn, device["id"], "remove", [IP], "api", "op", force=True)
    dispatch(db)

    assert fake.find(IP) == [] and backlog_rows(db) == []
    assert operations(db)[-1]["status"] == "completed"


def test_e52_failed_tagging_blocks_every_route_change(db, monkeypatch):
    other = "203.0.113.9/32"
    fake, device_id = linux(db, monkeypatch, Route(IP))
    fake.rt_protos += "201 other\n"
    unblock_listed_ip(db)
    queue_add(db, device_id, other)

    dispatch(db)

    assert fake.changes() == []
    assert [op["status"] for op in operations(db)] == ["failed", "failed"]
    assert query(db, "SELECT status FROM push_statuses") == [{"status": "failed"}]
    assert backlog_rows(db) == [IP]


def test_poll_tags_an_idle_device_and_backs_off_after_failure(db, monkeypatch):
    clock = FakeClock().install(monkeypatch)
    fake, _ = linux(db, monkeypatch, Route(IP))
    fake.rt_protos += "201 other\n"
    processor = QueueProcessor(db)

    poll(processor)
    first = len(fake.commands)
    poll(processor)
    assert first and len(fake.commands) == first and backlog_rows(db) == [IP]

    fake.rt_protos = ""
    clock.advance(3600)
    poll(processor)

    assert fake.find(IP)[0].proto == "201" and backlog_rows(db) == []


def test_poll_leaves_an_offline_device_alone(db, monkeypatch):
    fake, _ = linux(db, monkeypatch, Route(IP))
    with get_db(db) as conn:
        conn.execute("UPDATE managed_devices SET status = 'offline'")

    poll(QueueProcessor(db))

    assert fake.commands == [] and backlog_rows(db) == [IP]


def test_deleting_the_device_deletes_its_backlog(db, monkeypatch):
    _, device_id = linux(db, monkeypatch)
    with get_db(db) as conn:
        conn.execute("DELETE FROM managed_devices WHERE id = ?", (device_id,))
    assert backlog_rows(db) == []


def test_device_error_from_a_route_client_uses_an_attempt(db, monkeypatch):
    fake, device_id = linux(db, monkeypatch, backlog=())
    fake.fail["ip route show table main"] = (2, "", "boom")
    queue_add(db, device_id)

    dispatch(db)

    [op] = operations(db)
    assert (op["status"], op["attempt_count"]) == ("failed", 1)
    assert "boom" in op["error_message"]


def test_add_note_is_stored_and_cleared_by_an_owned_route(db, monkeypatch):
    fake, device_id = linux(db, monkeypatch, Route("203.0.113.0/24"), backlog=())
    note = lambda: query(db, "SELECT status, note FROM push_statuses")[0]
    queue_add(db, device_id)
    dispatch(db)
    assert note()["status"] == "success" and "203.0.113.0/24" in note()["note"]

    fake.routes.clear()
    queue_add(db, device_id)
    dispatch(db)

    assert note() == {"status": "success", "note": None}


def test_removal_note_is_stored_on_the_operation(db, monkeypatch):
    linux(db, monkeypatch, Route("203.0.113.0/24"), backlog=())
    unblock_listed_ip(db)

    dispatch(db)

    [op] = operations(db)
    assert op["status"] == "completed"
    assert "203.0.113.0/24" in json.loads(op["ip_notes"])[IP]


@pytest.mark.parametrize("recorded", [True, False])
def test_limited_device_notes_only_unrecorded_skips(db, monkeypatch, recorded):
    _, device_id = linux(db, monkeypatch, Route(IP, proto="201"), backlog=(), busybox=True)
    queue_add(db, device_id)
    if recorded:
        with get_db(db) as conn:
            conn.execute("UPDATE push_statuses SET status = 'success'")

    dispatch(db)

    [row] = query(db, "SELECT status, note FROM push_statuses")
    assert row["status"] == "success"
    assert (row["note"] is None) == recorded
