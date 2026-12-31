"""Property 35: Upgrade seeding.

A random history is replayed with the SQL and the device calls of the previous
version (commit a5c30ed) against its schema, while the test tracks what is
really on each device. ``init_db`` then upgrades the database.

The history covers block, unblock (also used by feeds, DNS and honeypots), Sync,
reconciliation, decommission, dispatch with total and partial failures, retries,
unblocks and cancels during a dispatch, crashes, the stale reset, Clear Stats
and the pfSense block method switch.

**Validates: Requirements 13.12**
"""

import ipaddress
import json
import sqlite3
import tempfile
from pathlib import Path

from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st

from database import init_db

SCHEMA = (Path(__file__).parent / "fixtures" / "schema_a5c30ed.sql").read_text(encoding="utf-8")
IPS = ("203.0.113.1/32", "203.0.113.2/32", "198.51.100.0/24", "2001:db8::1/128")
TYPES = ("linux", "pfsense", "cisco_ios")
METHODS = ("null_route", "floating_rule")  # separate places on a pfSense device
MAX_ATTEMPTS = 3
# Repeated names are drawn more often
OPS = ("block", "block", "unblock", "unblock", "start", "start", "start", "run", "run",
       "run", "run", "sync", "reconcile", "decommission", "cancel", "crash", "reset",
       "clear", "switch")


def canonical(value):
    return str(ipaddress.ip_network(value, strict=False))


class OldVersion:
    """The database writes and device effects of a5c30ed."""

    def __init__(self, types):
        self.db = sqlite3.connect(":memory:")
        self.db.executescript(SCHEMA)
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("INSERT INTO app_settings (id) VALUES (1)")
        self.devices = {}
        for device_id, device_type in enumerate(types, 1):
            self.devices[device_id] = device_type
            self.db.execute(
                "INSERT INTO managed_devices (id, hostname, device_type, block_method) "
                "VALUES (?, 'device.invalid', ?, 'null_route')", (device_id, device_type))
        self.present = {(d, m): set() for d in self.devices for m in METHODS}
        self.running = {}  # device_id -> row ids of its batch still to execute
        self.mentioned = set()  # (device_id, ip) the database has ever named
        self.second = 0

    # -- helpers

    def now(self):
        return f"2025-01-01 {self.second // 3600:02d}:{self.second // 60 % 60:02d}:{self.second % 60:02d}"

    def rows(self, sql, *params):
        return self.db.execute(sql, params).fetchall()

    def listed(self):
        return [ip for (ip,) in self.rows("SELECT ip_address FROM block_entries ORDER BY id")]

    def method(self, device_id):
        return self.rows("SELECT block_method FROM managed_devices WHERE id = ?", device_id)[0][0]

    def enqueue(self, device_id, action, ips, source):
        self.mentioned.update((device_id, canonical(ip)) for ip in ips)
        self.db.execute(
            "INSERT INTO operation_queue (operation_id, device_id, action, ip_addresses, "
            "source, created_at) VALUES ('op', ?, ?, ?, ?, ?)",
            (device_id, action, json.dumps(ips), source, self.now()))

    def set_status(self, device_id, ip, status):
        self.db.execute(
            "UPDATE push_statuses SET status = ? WHERE device_id = ? AND block_entry_id IN "
            "(SELECT id FROM block_entries WHERE ip_address = ?)", (status, device_id, ip))

    def pend(self, device_id, ip):
        self.db.execute(
            "INSERT OR IGNORE INTO push_statuses (block_entry_id, device_id, status) "
            "SELECT id, ?, 'pending' FROM block_entries WHERE ip_address = ?", (device_id, ip))

    # -- user and scheduler actions

    def block(self, device_id, ips, more):
        new = [ip for ip in ips if ip not in self.listed()]
        for ip in new:
            self.db.execute(
                "INSERT INTO block_entries (ip_address, added_by) VALUES (?, 'admin')", (ip,))
        for d in self.devices:
            if new:
                self.enqueue(d, "add", new, "api")
            for ip in new:
                self.pend(d, ip)

    def unblock(self, device_id, ips, more):
        removed = [ip for ip in ips if ip in self.listed()]
        for ip in removed:  # push statuses cascade
            self.db.execute("DELETE FROM block_entries WHERE ip_address = ?", (ip,))
        for d in self.devices:
            if removed:
                self.enqueue(d, "remove", removed, "api")

    def sync(self, device_id, ips=(), more=()):
        queued = set()
        for (text,) in self.rows(
                "SELECT ip_addresses FROM operation_queue WHERE device_id = ? "
                "AND action = 'add' AND status IN ('pending', 'in_progress')", device_id):
            queued.update(json.loads(text))
        push = [ip for ip in self.listed() if ip not in queued]
        if push:
            self.enqueue(device_id, "add", push, "onboarding")
        for ip in push:
            self.pend(device_id, ip)

    def reconcile(self, device_id, ips, more):
        if self.devices[device_id] == "cisco_ios":  # its state cannot be read
            return
        desired = set(self.listed())
        actual = self.present[device_id, self.method(device_id)]
        missing, extraneous = desired - actual, actual - desired
        if self.devices[device_id] == "linux":
            # E-11: host routes are read without a prefix and never match
            hosts = {ip for ip in desired | actual if ip.endswith(("/32", "/128"))}
            missing |= hosts & desired
            extraneous = (extraneous - hosts) | {ip.split("/")[0] for ip in hosts & actual}
        if missing:
            self.enqueue(device_id, "add", sorted(missing), "reconciliation")
        if extraneous:
            self.enqueue(device_id, "remove", sorted(extraneous), "reconciliation")

    def decommission(self, device_id, ips, more):
        if self.listed():
            self.enqueue(device_id, "remove", self.listed(), "decommission")

    def cancel(self, device_id, ips, more):
        open_rows = self.rows(
            "SELECT id FROM operation_queue WHERE device_id = ? "
            "AND status IN ('pending', 'in_progress') ORDER BY id", device_id)
        if open_rows:
            self.db.execute(
                "UPDATE operation_queue SET status = 'cancelled', completed_at = ? WHERE id = ?",
                (self.now(), open_rows[len(ips) % len(open_rows)][0]))

    def clear(self, device_id, ips, more):
        self.db.execute(
            "DELETE FROM push_statuses WHERE status IN ('pending', 'in_progress', 'failed')")

    def switch(self, device_id, ips, more):
        """``more`` empty: old entries left in place. ``ips``: removals that fail."""
        if self.devices[device_id] != "pfsense" or device_id in self.running:
            return
        old = self.method(device_id)
        new = METHODS[1 - METHODS.index(old)]
        if more:  # cleanup_old; failures are reported or logged and the switch goes on
            # Null routes are removed per listed IP; the alias goes as a whole
            targets = set(self.listed()) if old == "null_route" else self.present[device_id, old]
            self.present[device_id, old] -= targets - set(ips)
        if new == "floating_rule":  # ensure_alias_exists writes the whole blocklist
            self.present[device_id, new] |= set(self.listed())
        self.sync(device_id)
        self.db.execute(
            "UPDATE managed_devices SET block_method = ? WHERE id = ?", (new, device_id))

    # -- dispatch

    def start(self, device_id, ips, more):
        """A poll marks the device's runnable rows; ``ips`` delays some retries."""
        if device_id in self.running:
            return
        batch = [
            row_id for row_id, status, attempts in self.rows(
                "SELECT id, status, attempt_count FROM operation_queue WHERE device_id = ? "
                "AND (status = 'pending' OR (status = 'failed' AND attempt_count < max_attempts)) "
                "ORDER BY created_at, id", device_id)
            if status == "pending" or not ips
        ]
        if not batch:
            return
        for row_id in batch:
            self.db.execute(
                "UPDATE operation_queue SET status = 'in_progress', started_at = ? WHERE id = ?",
                (self.now(), row_id))
            for ip in self.row(row_id)[1]:
                self.set_status(device_id, ip, "in_progress")
        self.running[device_id] = batch

    def row(self, row_id):
        action, text, attempts, source = self.rows(
            "SELECT action, ip_addresses, attempt_count, source FROM operation_queue "
            "WHERE id = ?", row_id)[0]
        return action, json.loads(text), attempts, source

    def apply(self, device_id, action, ips):
        entries = self.present[device_id, self.method(device_id)]
        if action == "add":
            entries |= {canonical(ip) for ip in ips}
        else:
            entries -= {canonical(ip) for ip in ips}

    def run(self, device_id, ips, more):
        """Execute the next row: ``ips`` are reported failed, ``more`` took effect anyway."""
        if device_id not in self.running:
            return
        row_id = self.running[device_id].pop(0)
        if not self.running[device_id]:
            del self.running[device_id]
        action, addresses, attempts, source = self.row(row_id)
        failed = [ip for ip in addresses if canonical(ip) in ips]
        done = [ip for ip in addresses if ip not in failed]
        self.apply(device_id, action, done + [ip for ip in failed if canonical(ip) in more])
        for ip in done:
            self.set_status(device_id, ip, "success")
        for ip in failed:
            self.set_status(device_id, ip, "failed")
        if not failed:
            self.db.execute(
                "UPDATE operation_queue SET status = 'completed', completed_at = ? WHERE id = ?",
                (self.now(), row_id))
        else:
            attempts += 1
            self.db.execute(
                "UPDATE operation_queue SET status = 'failed', attempt_count = ?, "
                "next_retry_at = ?, completed_at = COALESCE(?, completed_at) WHERE id = ?",
                (attempts, self.now() if attempts < MAX_ATTEMPTS else None,
                 None if attempts < MAX_ATTEMPTS else self.now(), row_id))
        unfinished = self.rows(
            "SELECT 1 FROM operation_queue WHERE device_id = ? "
            "AND status IN ('pending', 'in_progress')", device_id)
        if source == "decommission" and done and not unfinished:
            self.delete(device_id)

    def delete(self, device_id):
        for table in ("operation_queue", "push_statuses"):
            self.db.execute(f"DELETE FROM {table} WHERE device_id = ?", (device_id,))
        self.db.execute("DELETE FROM managed_devices WHERE id = ?", (device_id,))
        del self.devices[device_id]
        self.running.pop(device_id, None)

    def crash(self, device_id=None, ips=(), more=()):
        """The process stops; ``ips`` of each executing row had reached the device."""
        for d, batch in self.running.items():
            action, addresses = self.row(batch[0])[:2]
            self.apply(d, action, [ip for ip in addresses if canonical(ip) in ips])
        self.running = {}

    def reset(self, device_id, ips, more):
        """The stale reset of a later poll, before a worker takes the device."""
        active = [row_id for batch in self.running.values() for row_id in batch]
        self.db.execute(
            "UPDATE operation_queue SET status = 'pending', started_at = NULL "
            f"WHERE status = 'in_progress' AND id NOT IN ({','.join('?' * len(active))})", active)

    def replay(self, history):
        for name, device, ips, more, tick in history:
            if not self.devices:
                break
            self.second += tick
            ids = sorted(self.devices)
            getattr(self, name)(ids[device % len(ids)], ips, more)
        self.crash()  # stop the old version for the upgrade

    # -- expectations

    def on_devices(self):
        return {(d, ip) for (d, _), ips in self.present.items() if d in self.devices for ip in ips}

    def statuses(self):
        return {(d, ip, status) for d, ip, status in self.rows(
            "SELECT ps.device_id, be.ip_address, ps.status FROM push_statuses ps "
            "JOIN block_entries be ON be.id = ps.block_entry_id")}

    def outstanding_removals(self):
        return {(d, canonical(ip))
                for d, text in self.rows(
                    "SELECT device_id, ip_addresses FROM operation_queue "
                    "WHERE action = 'remove' AND status != 'completed'")
                for ip in json.loads(text)}


def histories(ops=OPS):
    some_ips = st.lists(st.sampled_from(IPS), max_size=3, unique=True)
    step = st.tuples(st.sampled_from(ops), st.integers(0, 2), some_ips, some_ips,
                     st.integers(0, 2))
    return st.lists(step, max_size=30)


def upgraded_records(path):
    conn = sqlite3.connect(path)
    try:
        return conn.execute(
            "SELECT device_id, ip, confirmed, methods FROM device_records "
            "ORDER BY device_id, ip").fetchall()
    finally:
        conn.close()


def check(types, history):
    old = OldVersion(types)
    old.replay(history)
    old.db.commit()
    statuses, outstanding = old.statuses(), old.outstanding_removals()
    successes = {(d, ip) for d, ip, status in statuses if status == "success"}

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        path = str(Path(folder) / "old.db")
        target = sqlite3.connect(path)
        old.db.backup(target)
        target.close()
        old.db.close()

        init_db(path)
        first = upgraded_records(path)
        init_db(path)
        assert upgraded_records(path) == first, "a second init_db changed the records"

    keys = [(d, ip) for d, ip, _, _ in first]
    records = set(keys)
    assert len(keys) == len(records)

    unrecorded = old.on_devices() - records
    assert not unrecorded, f"on a device without a record: {sorted(unrecorded)}"
    assert {(d, ip) for d, ip, _ in statuses} | outstanding <= records
    assert records <= old.mentioned

    # A pfSense record names every place the IP is in, so a removal reaches it
    named = {(d, m, ip) for d, ip, _, methods in first for m in json.loads(methods or "[]")}
    unnamed = {(d, m, ip) for (d, m), ips in old.present.items()
               if old.devices.get(d) == "pfsense" for ip in ips} - named
    assert not unnamed, f"on pfSense under a method no record names: {sorted(unnamed)}"
    assert all((methods is None) == (types[d - 1] != "pfsense") for d, _, _, methods in first)

    assert {(d, ip) for d, ip, confirmed, _ in first if confirmed} == successes - outstanding


# Feature: engine-scale-review, Property 35: Upgrade seeding
@settings(max_examples=200, deadline=None,
          suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large])
@given(types=st.lists(st.sampled_from(TYPES), min_size=1, max_size=3), history=histories())
# pfSense method switch that leaves the old null route, then an unblock under the new method
@example(types=["pfsense"], history=[
    ("block", 0, [IPS[0]], [], 0), ("start", 0, [], [], 0), ("run", 0, [], [], 0),
    ("switch", 0, [], [], 0), ("start", 0, [], [], 1), ("run", 0, [], [], 0),
    ("unblock", 0, [IPS[0]], [], 0), ("start", 0, [], [], 1), ("run", 0, [], [], 0),
])
def test_property_35_upgrade_seeding(types, history):
    check(types, history)
