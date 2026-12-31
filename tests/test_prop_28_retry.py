"""Property 28: Manual retry selects only valid work.

**Validates: Requirements 16.10, 16.11, 16.13**

The devices cannot be read or are offline, so no state read settles anything
first; that is Property 49.
"""
import json
import tempfile
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from database import get_db
from services import manual_retry
from tests.engine_fakes import add_device, make_db, query

IPS = ("203.0.113.1/32", "203.0.113.2/32", "198.51.100.0/24", "2001:db8::1/128")
ACTIONS = ("add", "remove")
OPERATIONS = ("op-1", "op-2")
KINDS = ("auth", "config", "rejected", "capacity", "cancelled")
# (status, attempt_count, next_retry_at); the first three are unfinished
ROWS = {
    "pending": ("pending", 0, None),
    "in_progress": ("in_progress", 0, None),
    "retryable": ("failed", 1, "2099-01-01 00:00:00"),
    "exhausted": ("failed", 3, None),
    "completed": ("completed", 0, None),
    "cancelled": ("cancelled", 0, None),
}
UNFINISHED = ("pending", "in_progress", "retryable")

failures = st.fixed_dictionaries({
    "kind": st.sampled_from(KINDS),
    "operation": st.sampled_from(OPERATIONS),
    "state": st.sampled_from(("active", "active", "dismissed", "resolved")),
})
keys = st.tuples(st.sampled_from(IPS), st.sampled_from(ACTIONS))
devices = st.fixed_dictionaries({
    "state": st.sampled_from(("online", "offline", "recovering")),
    "decommissioning": st.sampled_from((False, False, True)),
    "records": st.dictionaries(st.sampled_from(IPS), st.sampled_from((0, 1))),
    "failed": st.dictionaries(keys, failures, max_size=8),
    "rows": st.dictionaries(keys, st.sampled_from(sorted(ROWS)), max_size=3),
})
scopes = st.fixed_dictionaries({
    "scope": st.sampled_from(manual_retry.SCOPES),
    "device": st.integers(0, 1),
    "ip": st.sampled_from(IPS),
    "action": st.sampled_from((None,) + ACTIONS),
    "operation_id": st.sampled_from(OPERATIONS),
})


def setup(db, listed, specs):
    ids = []
    with get_db(db) as conn:
        conn.executemany("INSERT INTO block_entries (ip_address, added_by) VALUES (?, 't')",
                         [(ip,) for ip in listed])
    for spec in specs:
        device_id = add_device(
            db, "cisco_ios", status="offline" if spec["state"] == "offline" else "online",
            recovery_pending=int(spec["state"] == "recovering"),
            decommissioning=int(spec["decommissioning"]))
        ids.append(device_id)
        with get_db(db) as conn:
            conn.executemany(
                "INSERT INTO device_records (device_id, ip, confirmed) VALUES (?, ?, ?)",
                [(device_id, ip, confirmed) for ip, confirmed in spec["records"].items()])
            for (ip, action), f in spec["failed"].items():
                conn.execute(
                    """INSERT INTO failed_items (device_id, ip, action, kind, operation_id,
                           dismissed_at, resolved_at) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (device_id, ip, action, f["kind"], f["operation"],
                     "2025-01-01" if f["state"] == "dismissed" else None,
                     "2025-01-01" if f["state"] == "resolved" else None))
            for (ip, action), name in spec["rows"].items():
                status, attempts, next_retry = ROWS[name]
                conn.execute(
                    """INSERT INTO operation_queue (operation_id, device_id, action,
                           ip_addresses, status, attempt_count, max_attempts, next_retry_at)
                       VALUES ('old', ?, ?, ?, ?, ?, 3, ?)""",
                    (device_id, action, json.dumps([ip]), status, attempts, next_retry))
    return ids


def failed_keys(db):
    return {(r["device_id"], r["ip"], r["action"])
            for r in query(db, "SELECT * FROM failed_items")}


def check(db, listed, specs, request):
    ids = setup(db, listed, specs)
    scope = request["scope"]
    target = ids[request["device"] % len(ids)]
    selected, expected = set(), set()
    for device_id, spec in zip(ids, specs):
        for (ip, action), f in spec["failed"].items():
            if f["state"] != "active" or f["kind"] == "cancelled":
                continue
            if scope in ("item", "device") and device_id != target:
                continue
            if scope == "item" and (ip != request["ip"]
                                    or request["action"] not in (None, action)):
                continue
            if scope == "operation" and f["operation"] != request["operation_id"]:
                continue
            selected.add((device_id, ip, action))
            if action == "add":
                pending = (not spec["decommissioning"] and ip in listed
                           and spec["records"].get(ip) != 1)
            else:
                pending = ip in spec["records"] and (spec["decommissioning"]
                                                     or ip not in listed)
            if pending and spec["rows"].get((ip, action)) not in UNFINISHED:
                expected.add((device_id, ip, action))
    before = failed_keys(db)
    old_rows = query(db, "SELECT * FROM operation_queue ORDER BY id")

    result = manual_retry.retry(
        db, "analyst", scope, device_id=target, ip=request["ip"],
        action=request["action"] if scope == "item" else None,
        operation_id=request["operation_id"])

    assert result == {"queued": len(expected), "skipped": len(selected - expected)}
    assert failed_keys(db) == before - expected
    rows = query(db, "SELECT * FROM operation_queue ORDER BY id")
    assert rows[:len(old_rows)] == old_rows
    new = rows[len(old_rows):]
    assert all(r["status"] == "pending" and r["attempt_count"] == 0 for r in new)
    queued = [(r["device_id"], ip, r["action"])
              for r in new for ip in json.loads(r["ip_addresses"])]
    waiting = {d for d, spec in zip(ids, specs) if spec["state"] != "online"}
    assert len(queued) == len(set(queued))
    assert set(queued) == {key for key in expected if key[0] not in waiting}
    assert len(query(db, "SELECT * FROM audit_log WHERE event_type = 'retry'")) == 1


# Feature: engine-scale-review, Property 28: Manual retry selects only valid work
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(listed=st.sets(st.sampled_from(IPS)), specs=st.lists(devices, min_size=1, max_size=2),
       request=scopes)
def test_property_28_manual_retry_selects_only_valid_work(listed, specs, request):
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder, \
            pytest.MonkeyPatch.context() as monkeypatch:
        check(make_db(Path(folder), monkeypatch), listed, specs, request)
