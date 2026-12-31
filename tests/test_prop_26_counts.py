"""Property 26: Status counts partition the work.

Queue rows are generated with a known fate for every IP on every device, so the
expected category of each follows from Requirement 16.1.
"""
import json
import shutil
import tempfile
from collections import Counter
from contextlib import contextmanager
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from conftest import login
from database import get_db
from engine_fakes import add_device, make_db
from routes.operation_routes import CATEGORIES

STAMP = "2030-01-01 00:00:00"
# Highest first (Requirement 16.5)
PRECEDENCE = ("in_progress", "pending", "failed", "completed", "cancelled")
# The fates an IP can have in a row of each kind
FATES = {
    "completed": ("done",),
    "pending": ("done", "open", "open_failed"),
    "in_progress": ("done", "open", "open_failed"),
    "retrying": ("done", "open", "open_failed"),
    "failed": ("done", "failed", "dismissed", "resolved", "moot", "dropped"),
    "cancelled": ("done", "dropped", "cancelled_item"),
}
# fate of a push status on the dashboard -> (stored status, failed item kind)
PUSHES = {
    "success": ("success", None), "noted": ("success", None),
    "failed": ("failed", "rejected"), "dismissed": ("failed", "dismissed"),
    "pending": ("pending", None), "in_progress": ("in_progress", None),
    "cancelled": ("pending", "cancelled"),
}


@pytest.fixture(scope="module")
def template(tmp_path_factory):
    with pytest.MonkeyPatch.context() as monkeypatch:
        return make_db(tmp_path_factory.mktemp("template"), monkeypatch)


@pytest.fixture(scope="module")
def browser_session(app):
    client = app.test_client()
    login(client)
    return client


@contextmanager
def database(template):
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, \
            pytest.MonkeyPatch.context() as monkeypatch:
        db = str(Path(tmp) / "engine.db")
        shutil.copy(template, db)
        monkeypatch.setattr("config.Config.DATABASE_PATH", db)
        yield db


def make_devices(db, offline):
    return [add_device(db, hostname=f"fw{i}.invalid", status="offline" if off else "online")
            for i, off in enumerate(offline)]


def add_failure(conn, device_id, ip, action, kind, operation_id=None):
    """A failed item; *kind* ``dismissed`` and ``resolved`` set their timestamp."""
    conn.execute(
        "INSERT INTO failed_items (device_id, ip, action, kind, message, operation_id,"
        " resolved_at, dismissed_at) VALUES (?, ?, ?, ?, 'no room', ?, ?, ?)",
        (device_id, ip, action,
         "rejected" if kind in ("dismissed", "resolved") else kind, operation_id,
         STAMP if kind == "resolved" else None, STAMP if kind == "dismissed" else None))


@st.composite
def queues(draw):
    offline = draw(st.lists(st.booleans(), min_size=1, max_size=4))
    rows = []
    for operation in range(draw(st.integers(1, 3))):
        for number in range(draw(st.integers(1, 5))):
            status = draw(st.sampled_from(sorted(FATES)))
            rows.append({
                "operation": f"op{operation}",
                "device": draw(st.integers(0, len(offline) - 1)),
                "action": draw(st.sampled_from(["add", "remove"])),
                "status": status,
                "ips": [(f"10.{operation}.{number}.{i}/32", draw(st.sampled_from(FATES[status])))
                        for i in range(draw(st.integers(1, 4)))],
            })
    return {"offline": offline, "rows": rows}


def store(db, case, devices):
    """Write the case. Return the expected categories and shown status of each row."""
    expected, shown = {}, []
    with get_db(db) as conn:
        for row in case["rows"]:
            device_id, action = devices[row["device"]], row["action"]
            operation, status = row["operation"], row["status"]
            retrying = status == "retrying"
            stored = "failed" if retrying else status
            left = [ip for ip, fate in row["ips"] if fate != "done"]
            conn.execute(
                "INSERT INTO operation_queue (operation_id, device_id, action, ip_addresses,"
                " pending_ips, status, ip_count, attempt_count, max_attempts, next_retry_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, 3, ?)",
                (operation, device_id, action, json.dumps([ip for ip, _ in row["ips"]]),
                 json.dumps(left), stored, len(row["ips"]), 1 if retrying else 3,
                 STAMP if retrying else None))
            unfinished = retrying or status in ("pending", "in_progress")
            live = "waiting" if case["offline"][row["device"]] else "pending"
            for ip, fate in row["ips"]:
                if fate == "done":
                    category = "succeeded"
                elif fate in ("open", "open_failed"):
                    category = live
                elif fate == "failed":
                    category = "failed"
                elif fate == "resolved":  # the outcome was achieved
                    category = "succeeded"
                else:  # moot (resolved, outcome not achieved), dismissed, cancelled
                    category = "cancelled"
                if fate in ("failed", "open_failed"):
                    add_failure(conn, device_id, ip, action, "rejected", operation)
                elif fate == "cancelled_item":
                    add_failure(conn, device_id, ip, action, "cancelled", operation)
                elif fate == "dismissed":
                    add_failure(conn, device_id, ip, action, "dismissed", operation)
                elif fate in ("resolved", "moot"):
                    add_failure(conn, device_id, ip, action, "resolved", operation)
                    # An add is achieved with a record, a removal without one
                    if (fate == "resolved") == (action == "add"):
                        conn.execute("INSERT INTO device_records (device_id, ip, confirmed)"
                                     " VALUES (?, ?, 1)", (device_id, ip))
                expected[operation, device_id, action, ip] = category
            if stored == "failed":
                if any(fate in ("failed", "open_failed") for _, fate in row["ips"]):
                    shown.append((operation, device_id, "failed"))
                elif retrying:
                    shown.append((operation, device_id, "pending"))
            else:
                shown.append((operation, device_id, stored))
    return expected, shown


def first_of(statuses):
    return min(statuses, key=PRECEDENCE.index)


def get(client, url):
    response = client.get(url)
    assert response.status_code == 200, url
    return response.get_json()


# Feature: engine-scale-review, Property 26: Status counts partition the work
@settings(max_examples=100, deadline=None,
          suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow])
@given(case=queues())
def test_prop_26_operation_counts_partition_the_work(template, browser_session, case):
    """**Validates: Requirements 16.1, 16.5**"""
    with database(template) as db:
        devices = make_devices(db, case["offline"])
        expected, shown = store(db, case, devices)
        page = get(browser_session, "/api/operations?page_size=500")
        operations = {o["operation_id"]: o for o in page["items"]}
        assert set(operations) == {operation for operation, _, _ in shown}
        for name, operation in operations.items():
            mine = {key: category for key, category in expected.items() if key[0] == name}
            assert operation["counts"] == {c: list(mine.values()).count(c) for c in CATEGORIES}

            items = get(browser_session,
                        f"/api/push-status/items?page_size=500&operation_id={name}")["items"]
            listed = [(name, i["device_id"], i["action"], i["ip"]) for i in items]
            assert len(listed) == len(set(listed))
            assert {key: i["category"] for key, i in zip(listed, items)} == mine

            of_device = {}
            for operation_id, device_id, status in shown:
                if operation_id == name:
                    of_device.setdefault(device_id, []).append(status)
            devices_by_status = Counter(first_of(s) for s in of_device.values())
            assert operation["devices"] == {s: devices_by_status[s] for s in PRECEDENCE}
            assert operation["device_count"] == len(of_device)
            assert operation["status"] == first_of(devices_by_status)


@st.composite
def blocklists(draw):
    # More devices than the Summary_Threshold of 1 set below
    offline = draw(st.lists(st.booleans(), min_size=2, max_size=5))
    fate = st.none() | st.sampled_from(sorted(PUSHES))
    entries = draw(st.lists(st.lists(fate, min_size=len(offline), max_size=len(offline)),
                            min_size=1, max_size=5))
    return {"offline": offline, "entries": entries}


# Feature: engine-scale-review, Property 26: Status counts partition the work
@settings(max_examples=100, deadline=None,
          suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow])
@given(case=blocklists())
def test_prop_26_blocklist_counts_partition_the_devices(template, browser_session, case):
    """**Validates: Requirements 16.2**"""
    with database(template) as db:
        devices = make_devices(db, case["offline"])
        expected = {}
        with get_db(db) as conn:
            conn.execute("UPDATE app_settings SET status_summary_threshold = 1")
            for number, fates in enumerate(case["entries"]):
                ip = f"203.0.113.{number}/32"
                entry = conn.execute("INSERT INTO block_entries (ip_address, added_by)"
                                     " VALUES (?, 'analyst')", (ip,)).lastrowid
                expected[ip] = {}
                for device_id, off, fate in zip(devices, case["offline"], fates):
                    if fate is None:
                        continue
                    status, kind = PUSHES[fate]
                    conn.execute(
                        "INSERT INTO push_statuses (block_entry_id, device_id, status, note)"
                        " VALUES (?, ?, ?, ?)",
                        (entry, device_id, status, "manual route" if fate == "noted" else None))
                    if kind:
                        add_failure(conn, device_id, ip, "add", kind)
                    expected[ip][device_id] = (
                        "succeeded" if status == "success" else
                        "cancelled" if fate in ("dismissed", "cancelled") else
                        "failed" if status == "failed" else
                        "waiting" if off else "pending")

        entries = get(browser_session, "/api/dashboard?page_size=500")["items"]
        assert {e["ip_address"] for e in entries} == set(expected)
        for entry in entries:
            ip = entry["ip_address"]
            mine = list(expected[ip].values())
            assert entry["push_status"] == {"counts": {c: mine.count(c) for c in CATEGORIES}}
            items = get(browser_session,
                        f"/api/push-status/items?page_size=500&ip={ip}")["items"]
            assert len(items) == len(expected[ip])
            assert {i["device_id"]: i["category"] for i in items} == expected[ip]
