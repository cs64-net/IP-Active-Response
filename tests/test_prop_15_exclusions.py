"""Property 15: Exclusions and dismissals.

**Validates: Requirements 13.4, 13.9, 21.5**

The blocklist, queue, recovery, sweep, cancel and clients run unchanged on the
devices of ``engine_model.OutageModel``. Every queue row inserted is logged by a
trigger, and every device call by the model, so each event is checked for what
it queued and what it did to the exclusions.
"""

import ipaddress
import json

from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st

import engine_model
from database import get_db
from engine_fakes import query
from engine_model import OutageModel, temp_db
from routes import operation_routes
from services import device_records
from services.rules_engine import _UNFINISHED

TERMINAL = ("auth", "config", "capacity")


def excluded(item):
    """Requirement 13.4: the work of this failed item is not queued on its own."""
    if item["resolved_at"]:
        return False
    if item["kind"] in TERMINAL:
        return True
    return item["action"] == "add" and bool(
        item["kind"] == "cancelled" or item["dismissed_at"])


class _Logged(engine_model._Unreliable):
    def _call(self, method, ips):
        action = "add" if method.startswith("add") else "remove"
        device_id = self.model.ids[self.name]
        self.model.sent.update((device_id, action, ip) for ip in ips)
        return super()._call(method, ips)


class ExclusionModel(OutageModel):
    def __init__(self, db_path, monkeypatch, max_attempts):
        monkeypatch.setattr(engine_model, "_Unreliable", _Logged)
        self.sent = set()
        super().__init__(db_path, monkeypatch, max_attempts=max_attempts)
        with get_db(db_path) as conn:
            conn.execute("CREATE TABLE queued (device_id INTEGER, action TEXT, ips TEXT)")
            conn.execute(
                """CREATE TRIGGER log_queued AFTER INSERT ON operation_queue
                   BEGIN INSERT INTO queued VALUES
                       (new.device_id, new.action, new.ip_addresses); END""")

    def items(self):
        return {(r["device_id"], r["action"], r["ip"]): r
                for r in query(self.db, "SELECT * FROM failed_items")}

    def take_queued(self):
        with get_db(self.db) as conn:
            rows = conn.execute("SELECT * FROM queued").fetchall()
            conn.execute("DELETE FROM queued")
        return {(r["device_id"], r["action"], ip)
                for r in rows for ip in json.loads(r["ips"])}

    def cancel(self, pick):
        with get_db(self.db) as conn:
            conn.execute("BEGIN IMMEDIATE")
            rows = operation_routes._unfinished_rows(conn)
            if not rows:
                return
            row = rows[pick % len(rows)]
            operation_routes._cancel(conn, [row])
        if row["action"] == "add":
            items = self.items()
            for ip in set(json.loads(row["ips"])) & self.listed:
                assert excluded(items[row["device_id"], "add", ip])

    def dismiss(self, pick):
        active = sorted(key for key, item in self.items().items()
                        if not item["resolved_at"] and item["kind"] != "cancelled")
        if active:
            device_id, action, ip = active[pick % len(active)]
            with get_db(self.db) as conn:
                device_records.dismiss_failures(conn, device_id, action, [ip])
            assert self.items()[device_id, action, ip]["dismissed_at"]

    def assert_dismissed_removals_swept(self):
        """A sweep leaves every dismissed, retryable removal queued and hidden."""
        covered = set()
        for row in query(self.db, f"""SELECT device_id, COALESCE(pending_ips, ip_addresses) AS ips
                FROM operation_queue WHERE action = 'remove' AND {_UNFINISHED}"""):
            covered.update((row["device_id"], ip) for ip in json.loads(row["ips"]))
        devices = {r["id"]: r for r in query(self.db, "SELECT * FROM managed_devices")}
        records = {(r["device_id"], r["ip"])
                   for r in query(self.db, "SELECT device_id, ip FROM device_records")}
        for (device_id, action, ip), item in self.items().items():
            device = devices.get(device_id)
            if (action != "remove" or item["resolved_at"] or not item["dismissed_at"]
                    or item["kind"] in TERMINAL or (device_id, ip) not in records
                    or device["status"] != "online" or device["recovery_pending"]
                    or (ip in self.listed and not device["decommissioning"])):
                continue
            assert (device_id, ip) in covered, f"dismissed removal of {ip} not queued"

    def settled_absent(self, key, after):
        """A state read showed the IP of a failed removal gone (28.3, 28.8).

        Nothing is then left to remove: the item is resolved, the record is
        deleted and the readable device really does not hold the IP.
        """
        device_id, action, ip = key
        name = self.names[device_id]
        return (action == "remove" and name != "plain"
                and key in after and bool(after[key]["resolved_at"])
                and not query(self.db,
                              "SELECT 1 FROM device_records WHERE device_id = ? AND ip = ?",
                              (device_id, ip))
                and ipaddress.ip_network(ip) not in self.held()[name])

    def settled_present(self, key, after):
        """A state read found the IP of a failed add on the device (21.2).

        The add is then achieved and nothing is left to exclude: the item is
        resolved, the record is confirmed and the readable device holds the IP.
        Cancelled and dismissed adds are never resolved this way.
        """
        device_id, action, ip = key
        name = self.names[device_id]
        item = after.get(key)
        return (action == "add" and name != "plain" and item is not None
                and bool(item["resolved_at"]) and not item["dismissed_at"]
                and item["kind"] != "cancelled"
                and bool(query(self.db, "SELECT 1 FROM device_records WHERE device_id = ? "
                                        "AND ip = ? AND confirmed = 1", (device_id, ip)))
                and ipaddress.ip_network(ip) in self.held()[name])

    def decommissioning(self):
        return {r["id"] for r in query(
            self.db, "SELECT id FROM managed_devices WHERE decommissioning = 1")}

    def returned_to_service(self, key, returned, after):
        """A cancel ended the cleanup of a device that must keep a listed IP.

        A decommission removes listed IPs too. Once it is cancelled, the failed
        removal of a listed IP is no longer work: the item is resolved, no
        removal stays queued, and the engine does not believe the device holds
        the IP unless it does.
        """
        device_id, action, ip = key
        if not (action == "remove" and device_id in returned and ip in self.listed
                and key in after and after[key]["resolved_at"]):
            return False
        queued = [value for row in query(
            self.db, f"""SELECT COALESCE(pending_ips, ip_addresses) AS ips FROM operation_queue
                         WHERE device_id = ? AND action = 'remove' AND {_UNFINISHED}""",
            (device_id,)) for value in json.loads(row["ips"])]
        confirmed = query(self.db, "SELECT 1 FROM device_records WHERE device_id = ? "
                                   "AND ip = ? AND confirmed = 1", (device_id, ip))
        return ip not in queued and (
            not confirmed
            or ipaddress.ip_network(ip) in self.held()[self.names[device_id]])

    def step(self, event):
        """Run one event and check what it queued and changed."""
        before, listed = self.items(), set(self.listed)
        was_leaving = self.decommissioning()
        self.sent.clear()
        kind, args = event[0], event[1:]
        if kind == "fault":
            self.faults[args[0]].append(args[1])
        else:
            getattr(self, kind)(*args)

        after = self.items()
        added, removed = self.listed - listed, listed - self.listed
        # A block ends every exclusion of the IP, and so does an unblock, except
        # that a decommissioning device keeps its removals (21.3)
        leaving = self.decommissioning()
        returned = was_leaving - leaving if kind == "cancel" else set()
        for (device_id, action, ip), item in after.items():
            if action == "remove" and device_id in leaving and ip in added:
                continue
            assert not (ip in added and (action == "add" or not item["resolved_at"]))
            assert not (ip in removed and (action == "remove" or not item["resolved_at"]))

        lifted = added | removed
        existing = {r["id"] for r in query(self.db, "SELECT id FROM managed_devices")}
        for key, item in before.items():
            device_id, action, ip = key
            if ip in lifted or device_id not in existing:
                continue
            if item["resolved_at"] and key not in after:
                assert kind == "cleanup", f"{event} deleted the resolved item {key}"
                continue
            if item["dismissed_at"]:
                assert after[key]["dismissed_at"], f"{key} became visible again"
            # Otherwise only a call that carried the IP can end an exclusion, or
            # a sweep or recovery that read the device and found nothing left to do
            if excluded(item) and key not in self.sent and not (
                    kind in ("sweep", "poll") and (self.settled_absent(key, after)
                                                   or self.settled_present(key, after))
                    or self.returned_to_service(key, returned, after)):
                assert excluded(after[key]), f"{event} ended the exclusion of {key}"

        queued = self.take_queued()
        wrongly = {key for key in queued
                   if key[2] not in lifted and key in before and excluded(before[key])}
        assert not wrongly, f"{event} queued excluded work {wrongly}"
        if kind == "sweep":
            self.assert_dismissed_removals_swept()


ips = st.lists(st.sampled_from(("203.0.113.5/32", "203.0.113.6/32", "2001:db8::5/128")),
               min_size=1, max_size=3, unique=True)
devices = st.sampled_from(OutageModel.NAMES)
FAULTS = ("auth", "config", "capacity", "rejected", "rejected", "timeout", "partial")
pick = st.integers(0, 15)
step = st.one_of(
    st.tuples(st.sampled_from(("block", "unblock")), ips),
    st.tuples(st.just("poll"), st.sampled_from((0, 30, 3600, 25 * 3600))),
    st.tuples(st.just("fault"), devices, st.sampled_from(FAULTS)),
    st.tuples(st.just("fault"), devices, st.sampled_from(FAULTS)),
    st.tuples(st.sampled_from(("cancel", "dismiss", "dismiss")), pick),
    st.tuples(st.sampled_from(("sweep", "restart", "cleanup"))),
    st.tuples(st.sampled_from(("outage", "recover", "check", "sync", "reboot")), devices),
    st.tuples(st.just("decommission"), devices),
)


# Feature: engine-scale-review, Property 15: Exclusions and dismissals
@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(max_attempts=st.sampled_from((1, 3)),
       first=ips,
       faults=st.lists(st.tuples(st.just("fault"), devices, st.sampled_from(FAULTS)),
                       max_size=4),
       removed=ips,
       sequence=st.lists(step, max_size=14))
@example(max_attempts=1, first=["203.0.113.5/32"], faults=[("fault", "linux", "auth")],
         removed=["203.0.113.5/32"], sequence=[])  # the sweep finds the IP absent
@example(max_attempts=1, first=["203.0.113.5/32"], faults=[],
         removed=["203.0.113.5/32"],  # a failed re-push, then the sweep finds the IP present
         sequence=[("block", ["203.0.113.5/32"]), ("poll", 0),
                   ("fault", "linux", "auth"), ("poll", 3600)])
@example(max_attempts=1,  # cancelled cleanup
         first=["203.0.113.5/32", "203.0.113.6/32", "2001:db8::5/128"],
         faults=[("fault", "plain", "auth"), ("fault", "plain", "rejected"),
                 ("fault", "pfsense", "auth"), ("fault", "plain", "partial")],
         removed=["2001:db8::5/128", "203.0.113.5/32"],
         sequence=[("poll", 0),
                   ("unblock", ["203.0.113.5/32", "203.0.113.6/32", "2001:db8::5/128"]),
                   ("fault", "plain", "auth"), ("poll", 0),
                   ("block", ["203.0.113.5/32"]), ("poll", 0), ("poll", 0),
                   ("decommission", "plain"),
                   ("block", ["203.0.113.5/32", "203.0.113.6/32"]),
                   ("fault", "plain", "auth"), ("fault", "plain", "auth"),
                   ("fault", "plain", "auth"), ("cancel", 0)])
def test_prop_15_exclusions_and_dismissals(max_attempts, first, faults, removed, sequence):
    # The @example below named "cancelled cleanup" blocks a listed IP again on a
    # decommissioning device whose removal of it failed, then cancels the cleanup
    """**Validates: Requirements 13.4, 13.9, 21.5**"""
    with temp_db() as (db, monkeypatch):
        model = ExclusionModel(db, monkeypatch, max_attempts)
        try:
            # Start with failed adds and failed removes to dismiss
            events = [*faults, ("block", first), ("poll", 0), *faults,
                      ("unblock", removed), ("poll", 0), ("dismiss", 0), ("sweep",),
                      *sequence,
                      # Nothing excluded may come back however long the engine runs
                      ("poll", 3600), ("sweep",), ("poll", 3600), ("poll", 25 * 3600),
                      ("sweep",)]
            for event in events:
                model.step(event)
        finally:
            model.close()
