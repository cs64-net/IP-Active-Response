"""Property 18: Upgrade loses nothing.

A database with the a5c30ed schema is filled, upgraded with ``init_db`` and then
processed by the orchestrator.

**Validates: Requirements 2.6, 2.7, 2.8**
"""

import json
import sqlite3
import tempfile
from pathlib import Path

import pytest
from hypothesis import HealthCheck, event, example, given, settings
from hypothesis import strategies as st

from clock_fake import FakeClock
from clients.null_routes import Route, RouteTable, parse_destination
from config import Config
from database import init_db
from engine_fakes import FakeDeviceClient, FakeFleet, query
from services import op_queue
from services.push_orchestrator import DEVICE_BATCH_SIZE, PushOrchestrator

WAIT = 10
SCHEMA = (Path(__file__).parent / "fixtures" / "schema_a5c30ed.sql").read_text(encoding="utf-8")

LISTED = ("203.0.113.1/32", "203.0.113.2/32", "203.0.113.128/25", "2001:db8::1/128")
UNLISTED = ("198.51.100.1/32", "198.51.100.2/32", "2001:db8::2/128")
MANY = tuple(f"10.30.{n // 256}.{n % 256}/32" for n in range(1100))  # over two chunks
DEVICE_TYPES = ("linux", "pfsense", "cisco_ios", "fortinet", "aws_waf", "azure_nsg",
                "oci_nsg", "checkpoint")
UNFINISHED_KINDS = ("pending", "in_progress", "retryable")


READABLE = ("linux", "pfsense")
# A state read that finds every IP, so no seeded removal is settled away
EVERYTHING = RouteTable(Route(parse_destination(ip), True, True, ip)
                        for ip in LISTED + UNLISTED + MANY)


class TaggingClient(FakeDeviceClient):
    def tag_routes(self, ips):
        self.device.tagged = sorted(ips)

    def get_route_table(self):
        return EVERYTHING

    def read_block_state(self):
        return EVERYTHING, set(LISTED + UNLISTED + MANY), False


class Fleet(FakeFleet):
    def client(self, device):
        return TaggingClient(self.device(device["id"]))


@st.composite
def queue_rows(draw, device_ids):
    action = draw(st.sampled_from(("add", "remove")))
    ips = draw(st.lists(st.sampled_from(LISTED + UNLISTED), min_size=1, max_size=5,
                        unique=True))
    if draw(st.integers(0, 24)) == 0:  # the old version did not split large rows
        ips += MANY
    state = draw(st.sampled_from(
        (*UNFINISHED_KINDS, "completed", "cancelled", "exhausted", "terminal")))
    row = {
        "device_id": draw(st.sampled_from(device_ids)),
        "action": action,
        "ip_addresses": json.dumps(ips),
        "status": {"retryable": "failed", "exhausted": "failed",
                   "terminal": "failed"}.get(state, state),
        "attempt_count": {"retryable": draw(st.integers(1, 2)), "exhausted": 3}.get(state, 0),
        "max_attempts": 3,
        "next_retry_at": "2024-03-01 00:00:00" if state in ("retryable", "exhausted") else None,
        "error_message": draw(st.sampled_from(
            ("Authentication failed", "timed out", "2 IPs failed on linux device")))
            if state in ("retryable", "exhausted", "terminal") else None,
        "created_at": f"2024-01-0{draw(st.integers(1, 3))} 00:00:00",
        "started_at": "2024-02-01 00:00:00" if state == "in_progress" else None,
        "completed_at": "2024-02-02 00:00:00" if state == "completed" else None,
        "source": draw(st.sampled_from(("api", "onboarding", "reconciliation", "decommission")
                                       if action == "remove" else
                                       ("api", "onboarding", "reconciliation"))),
    }
    return state, row


@st.composite
def old_databases(draw):
    """``{table: [row dicts]}`` for the previous version, and each queue row's state."""
    types = draw(st.lists(st.sampled_from(DEVICE_TYPES), min_size=1, max_size=4))
    ids = list(range(1, len(types) + 1))
    devices = [{
        "id": i, "hostname": f"d{i}.invalid", "device_type": device_type,
        # Not floating_rule: its cleanup step builds a real pfSense client
        "block_method": "null_route", "status": draw(st.sampled_from(("online", "offline"))),
        "friendly_name": draw(st.sampled_from(("", "edge"))),
        "group_name": draw(st.sampled_from(("SOC_BLOCKLIST", "custom_list"))),
        "verify_identity": draw(st.integers(0, 1)),
    } for i, device_type in zip(ids, types)]
    listed = draw(st.lists(st.sampled_from(LISTED), unique=True))
    entries = [{"id": n, "ip_address": ip, "added_by": draw(st.sampled_from(("admin", "feed:x"))),
                "added_at": "2024-01-01 00:00:00", "note": draw(st.sampled_from(("", "n")))}
               for n, ip in enumerate(listed, 1)]
    statuses = [{
        "block_entry_id": entry["id"], "device_id": device_id,
        "status": draw(st.sampled_from(
            ("pending", "in_progress", "success", "failed", "retrying"))),
        "error_message": draw(st.sampled_from((None, "boom"))),
        "retry_count": draw(st.integers(0, 3)), "pushed_at": "2024-01-02 00:00:00",
    } for entry in entries for device_id in ids if draw(st.booleans())]

    rows, states = [], []
    for n, (state, row) in enumerate(draw(st.lists(queue_rows(ids), max_size=8)), 1):
        rows.append({"id": n, "operation_id": f"op-{n}", **row})
        states.append(state)

    feeds = draw(st.booleans())
    tables = {
        # The previous version always had the default user and the settings row
        "users": [{"username": Config.DEFAULT_ADMIN_USER, "password_hash": "placeholder"}],
        "app_settings": [{
            "id": 1, "monitor_interval": draw(st.integers(30, 600)),
            "concurrency_limit": draw(st.integers(1, 50)),
            "max_retry_attempts": draw(st.integers(1, 10)),
            "protected_ranges": draw(st.sampled_from(("", "10.0.0.0/8"))),
            "audit_retention_days": draw(st.integers(1, 365)),
        }],
        "managed_devices": devices,
        "block_entries": entries,
        "push_statuses": statuses,
        "operation_queue": rows,
        "audit_log": [{"event_type": "block", "action": "block requested",
                       "device_id": draw(st.sampled_from(ids)), "details": "{}"}
                      for _ in range(draw(st.integers(0, 2)))],
        "feeds": [{"id": 1, "name": "f", "url": "https://feed.invalid/x"}] if feeds else [],
        "feed_entries": [{"feed_id": 1, "ip_address": ip} for ip in listed] if feeds else [],
    }
    return tables, states


def create(path, tables):
    conn = sqlite3.connect(path)
    try:
        conn.executescript(SCHEMA)
        for table, rows in tables.items():
            for row in rows:
                conn.execute(f"INSERT INTO {table} ({', '.join(row)}) "
                             f"VALUES ({', '.join('?' for _ in row)})", list(row.values()))
        conn.commit()
    finally:
        conn.close()


def dump(path, columns=None):
    """Every row of every table, limited to *columns* per table when given."""
    conn = sqlite3.connect(path)
    try:
        if columns is None:
            tables = [r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' "
                "AND name NOT LIKE 'sqlite_%'")]
            columns = {t: [r[1] for r in conn.execute(f"PRAGMA table_info({t})")]
                       for t in tables}
        return columns, {t: conn.execute(
            f"SELECT {', '.join(names)} FROM {t} ORDER BY rowid").fetchall()
            for t, names in columns.items()}
    finally:
        conn.close()


def expected_calls(rows, device_type, listed):
    """The calls one device's unfinished rows must produce, in dispatch order.

    Upgrade seeding names both pfSense block methods, so a remove is made once
    per method until the record is gone. An add after that records only the
    current method, so later removes of that IP are made once.
    """
    calls = []
    removed = set()  # pfSense IPs whose seeded record is gone
    for row in sorted(rows, key=lambda r: (r["created_at"], r["id"])):
        size = DEVICE_BATCH_SIZE.get(device_type, op_queue.CHUNK_SIZE)
        for chunk in op_queue.chunked(json.loads(row["ip_addresses"]), size):
            if row["action"] == "add":
                send = [ip for ip in chunk if ip in listed]
            elif row["source"] == "decommission":
                send = list(chunk)
            else:
                send = [ip for ip in chunk if ip not in listed]
            if send:
                calls.append((row["action"], send))
                if device_type != "pfsense":
                    continue
                if row["action"] == "remove":
                    seeded = [ip for ip in send if ip not in removed]
                    if seeded:  # the second method
                        calls.append(("remove", seeded))
                    removed.update(send)
    return calls


def _remove_row(n, source, status, **fields):
    return {"id": n, "operation_id": f"op-{n}", "device_id": 1, "action": "remove",
            "ip_addresses": json.dumps([LISTED[0]]), "status": status, "attempt_count": 0,
            "max_attempts": 3, "created_at": "2024-01-01 00:00:00", "source": source, **fields}


# An ordinary removal clears the last record that a failed cleanup was waiting for
CLEARED_CLEANUP = ({
    "users": [{"username": Config.DEFAULT_ADMIN_USER, "password_hash": "placeholder"}],
    "app_settings": [{"id": 1}],
    "managed_devices": [{"id": 1, "hostname": "d1.invalid", "device_type": "cisco_ios",
                         "block_method": "null_route", "status": "online",
                         "friendly_name": "", "group_name": "SOC_BLOCKLIST",
                         "verify_identity": 0}],
    "block_entries": [], "push_statuses": [],
    "operation_queue": [
        _remove_row(1, "api", "pending"),
        _remove_row(2, "decommission", "failed", attempt_count=3,
                    next_retry_at="2024-03-01 00:00:00",
                    error_message="Authentication failed")],
}, ["pending", "exhausted"])


def _row(n, action, source, created):
    return {**_remove_row(n, source, "pending", created_at=created), "action": action}


# An add after a pfSense removal records one method, so the next removal is sent once
ADD_BETWEEN_REMOVALS = ({
    **CLEARED_CLEANUP[0],
    "managed_devices": [{**CLEARED_CLEANUP[0]["managed_devices"][0], "device_type": "pfsense"}],
    "block_entries": [{"id": 1, "ip_address": LISTED[0], "added_by": "admin",
                       "added_at": "2024-01-01 00:00:00", "note": ""}],
    "operation_queue": [
        _row(1, "add", "api", "2024-01-01 00:00:00"),
        _row(2, "remove", "decommission", "2024-01-01 00:00:00"),
        _row(3, "remove", "decommission", "2024-01-02 00:00:00"),
        _row(4, "add", "api", "2024-01-01 00:00:00")],
}, ["pending"] * 4)


# Feature: engine-scale-review, Property 18: Upgrade loses nothing
@settings(max_examples=150, deadline=None,
          suppress_health_check=[HealthCheck.too_slow, HealthCheck.large_base_example])
@given(database=old_databases(), runs=st.integers(1, 2))
@example(database=CLEARED_CLEANUP, runs=1)
@example(database=ADD_BETWEEN_REMOVALS, runs=1)
def test_prop_18_upgrade_loses_nothing(database, runs):
    """**Validates: Requirements 2.6, 2.7, 2.8**"""
    tables, states = database
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, \
            pytest.MonkeyPatch.context() as monkeypatch:
        db = str(Path(tmp) / "old.db")
        create(db, tables)
        columns, before = dump(db)

        for _ in range(runs):
            init_db(db)
        # The one intended change (Requirement 20.5): pfSense always used this alias
        names = columns["managed_devices"]
        kind, group = names.index("device_type"), names.index("group_name")
        expected_rows = dict(before)
        expected_rows["managed_devices"] = [
            row[:group] + ("soc_blocklist",) + row[group + 1:] if row[kind] == "pfsense" else row
            for row in before["managed_devices"]]
        assert dump(db, columns)[1] == expected_rows

        # Start the new version: every retry time in the old data has passed
        FakeClock().install(monkeypatch)
        fleet = Fleet().install(monkeypatch)
        orchestrator = PushOrchestrator(db)
        unfinished = [row for row, state in zip(tables["operation_queue"], states)
                      if state in UNFINISHED_KINDS]
        try:
            orchestrator.reset_in_progress()
            # A limit below the device count needs more than one poll
            for _ in range(len(tables["managed_devices"])):
                orchestrator.process_pending_operations()
                assert orchestrator.wait_idle(WAIT)
        finally:
            orchestrator.stop()
            orchestrator.wait_idle(WAIT)
            orchestrator._pool.shutdown(wait=False)

        listed = {e["ip_address"] for e in tables["block_entries"]}
        after = {r["id"]: r for r in query(db, "SELECT * FROM operation_queue")}
        remaining_devices = {r["id"] for r in query(db, "SELECT id FROM managed_devices")}
        for device in tables["managed_devices"]:
            device_id = device["id"]
            mine = [r for r in unfinished if r["device_id"] == device_id]
            expected = expected_calls(mine, device["device_type"], listed)
            calls = fleet.device(device_id).calls
            assert calls[:len(expected)] == expected
            # A cleanup also removes the seeded records that no old row covered
            cleaning = device["device_type"] in READABLE and any(
                r["device_id"] == device_id and r["source"] == "decommission"
                for r in tables["operation_queue"])
            assert all(action == "remove" and cleaning
                       for action, _ in calls[len(expected):])

            if mine and device["device_type"] == "linux":
                entry_ids = {s["block_entry_id"] for s in tables["push_statuses"]
                             if s["device_id"] == device_id and s["status"] == "success"}
                recorded = {e["ip_address"] for e in tables["block_entries"]
                            if e["id"] in entry_ids}
                # Requirement 19.8: also the IPs of unfinished or failed removals
                for row in tables["operation_queue"]:
                    if (row["device_id"] == device_id and row["action"] == "remove"
                            and row["status"] not in ("completed", "cancelled")):
                        recorded.update(json.loads(row["ip_addresses"]))
                recorded = sorted(recorded)
                assert getattr(fleet.device(device_id), "tagged", []) == recorded

            if device_id not in remaining_devices:
                # A device goes only with its rows once nothing is left to remove
                event("decommissioned device deleted")
                cleanup = [r for r, s in zip(tables["operation_queue"], states)
                           if r["device_id"] == device_id and r["source"] == "decommission"]
                latest = max(cleanup, key=lambda r: r["id"])
                removed = {ip for action, sent in calls if action == "remove" for ip in sent}
                assert (cleaning or latest["status"] == "completed" or latest in mine
                        or set(json.loads(latest["ip_addresses"])) <= removed)
                continue
            for row, state in zip(tables["operation_queue"], states):
                if row["device_id"] != device_id:
                    continue
                if state in UNFINISHED_KINDS:
                    assert after[row["id"]]["status"] == "completed", row
                else:
                    assert after[row["id"]]["status"] == row["status"], row
