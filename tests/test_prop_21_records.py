"""Property 21: Records cover the device.

**Validates: Requirements 13.1, 13.10, 13.11**

The blocklist, queue, orchestrator, records and the Linux and pfSense clients run
unchanged on the fake devices of ``engine_model``. Device rows are dispatched on
the test thread, so a ``Crash`` stops a dispatch exactly where it is raised and
every example is deterministic. A crash is followed by a restart.

Two things are checked at every device call, after it, and after every step:

- every entry the application added to a device has a device record;
- every deleted record (logged by a trigger) belongs to a deleted device, or to
  an IP whose removal or absence the device reported to the engine, in the
  result of a removal or in a state read.
"""

import ipaddress

from hypothesis import example, given, settings
from hypothesis import strategies as st

import engine_model
from clients.errors import DeviceError
from database import get_db
from engine_fakes import query
from engine_model import DEVICES, EngineModel, temp_db
from routes import operation_routes
from services import device_records
from services.ip_validation import canonical_ip
from services.push_orchestrator import PushOrchestrator
from services.reconciliation_engine import ReconciliationEngine

# Faults of one device call. "Crash" means the process dies at that point.
#   unreachable, auth   nothing is applied
#   lost                applied, but the answer never arrives
#   partial             every second IP is applied, the others are rejected
#   broken              every second IP is applied and reported, then a timeout
#   crash_before        records are committed, nothing is applied
#   crash_after         applied, the engine records nothing
#   crash_checkpoint    applied, and the crash hits inside the checkpoint
FAULTS = ("unreachable", "auth", "lost", "partial", "broken",
          "crash_before", "crash_after", "crash_checkpoint")


class Crash(BaseException):
    """The process dies: no ``except Exception`` handler runs."""


class _Device(engine_model._Faulty):
    """One device call with a fault, watched by the model's checks."""

    def _read(self, method):
        """A state read also tells the engine which IPs are absent (28.2)."""
        result = super()._read(method)
        model, name = self.model, self.name
        held = model.held()[name]
        model.gone[model.ids[name]].update(
            canonical_ip(ip) for ip in IPS if ipaddress.ip_network(ip) not in held)
        return result

    def _call(self, method, ips):
        model, name = self.model, self.name
        device_id = model.ids[name]
        model.check(f"before {name} {method}")
        if method == "add_rules_bulk":
            # An earlier confirmation says nothing about this add
            model.gone[device_id].difference_update(map(canonical_ip, ips))
        during = model.during[name]
        if during:  # the user acts while this call is in flight
            during.popleft()()
        fault = model.faults[name].popleft() if model.faults[name] else None
        call = getattr(self.client, method)

        if fault == "unreachable":
            raise DeviceError("unreachable", "connection refused")
        if fault == "auth":
            raise DeviceError("auth", "login refused")
        if fault == "crash_before":
            raise Crash()

        result = call(ips[::2] if fault in ("partial", "broken") else ips)
        model.check(f"after {name} {method}")
        if fault == "crash_after":
            raise Crash()
        if fault == "lost":
            raise DeviceError("timeout", "no answer")
        if fault == "crash_checkpoint":
            model.crash_checkpoint = True
        if method == "remove_rules_bulk":  # what the engine is about to be told
            model.gone[device_id].update(map(canonical_ip, [
                *result.get("success", []), *result.get("skipped", [])]))
        if fault == "broken":
            raise DeviceError(
                "timeout", "no answer", success=result.get("success", []),
                skipped=result.get("skipped", []), failed=result.get("failed", []))
        if fault == "partial":
            result["failed"] = list(result["failed"]) + [
                {"ip": ip, "error": "rejected by device"} for ip in ips[1::2]]
        return result


class RecordModel(EngineModel):
    def __init__(self, db_path, monkeypatch, manual):
        monkeypatch.setattr(engine_model, "_Faulty", _Device)
        super().__init__(db_path, monkeypatch, manual=manual)
        # Credentials the reconciliation reads need
        with get_db(db_path) as conn:
            conn.execute(
                "UPDATE managed_devices SET web_username = 'admin', web_password = ? "
                "WHERE id = ?", (self.pfsense.password, self.ids["pfsense"]))
            conn.execute("CREATE TABLE deleted_records (device_id INTEGER, ip TEXT)")
            conn.execute(
                """CREATE TRIGGER log_record_delete AFTER DELETE ON device_records
                   BEGIN INSERT INTO deleted_records VALUES (old.device_id, old.ip); END""")
        self.gone = {device_id: set() for device_id in self.ids.values()}
        self.violations = []  # collected: the engine would swallow an assert in a call
        self.crash_checkpoint = False
        real = device_records.resolve_failures

        def resolve_failures(*args):  # inside the checkpoint transaction
            if self.crash_checkpoint:
                self.crash_checkpoint = False
                raise Crash()
            return real(*args)

        monkeypatch.setattr(device_records, "resolve_failures", resolve_failures)

    # --- checks ---

    def existing(self):
        return {r["id"] for r in query(self.db, "SELECT id FROM managed_devices")}

    def check(self, when):
        existing = self.existing()
        recorded = {device_id: set() for device_id in self.ids.values()}
        for row in query(self.db, "SELECT device_id, ip FROM device_records"):
            recorded[row["device_id"]].add(ipaddress.ip_network(row["ip"]))
        for name, held in self.held().items():
            device_id = self.ids[name]
            # A deleted device has no records, so it must hold nothing
            missing = held - recorded[device_id]
            if missing:
                self.violations.append(
                    f"{when}: {name} holds {sorted(map(str, missing))} without a record")
        with get_db(self.db) as conn:
            deleted = conn.execute(
                "SELECT device_id, ip FROM deleted_records").fetchall()
            conn.execute("DELETE FROM deleted_records")
        for device_id, ip in deleted:
            if device_id in existing and ip not in self.gone[device_id]:
                self.violations.append(
                    f"{when}: record ({device_id}, {ip}) deleted without confirmation")

    # --- events ---

    def poll(self, advance=0):
        self.clock.advance(advance)
        for row in query(self.db, "SELECT DISTINCT device_id FROM operation_queue "
                                  "ORDER BY device_id"):
            try:
                self.orchestrator.dispatch_batch(row["device_id"])
            except Crash:
                self.restart()
                return

    def restart(self):
        self.close()
        self.crash_checkpoint = False
        self.orchestrator = PushOrchestrator(self.db)
        self.orchestrator.reset_in_progress()

    def cancel(self, pick):
        """Cancel one unfinished row, or all of them when *pick* is None."""
        with get_db(self.db) as conn:
            conn.execute("BEGIN IMMEDIATE")
            rows = operation_routes._unfinished_rows(conn)
            if not rows:
                return
            if pick is not None:
                rows = [rows[pick % len(rows)]]
            _, removed_from = operation_routes._cancel(conn, rows)
        operation_routes._delete_cleaned_up(self.db, removed_from)

    def decommission(self, name):
        if self.ids[name] in self.existing():
            self.rules.decommission_device(self.ids[name], cleanup=True)

    def sync(self, name):
        if self.ids[name] in self.existing():
            self.rules.onboard_device(self.ids[name])

    def reconcile(self):
        ReconciliationEngine(self.db).run_reconciliation()


# Few IPs, so that sequences block and unblock the same one repeatedly
IPS = ("203.0.113.5/32", "203.0.113.6/32", "203.0.113.70/32",
       "198.51.100.0/24", "2001:db8::5/128")
MANUAL = ("203.0.113.6/32", "203.0.113.64/28", "2001:db8::/64")

ips = st.lists(st.sampled_from(IPS), min_size=1, max_size=4, unique=True)
devices = st.sampled_from(DEVICES)
user_action = st.one_of(
    st.tuples(st.just("block"), ips),
    st.tuples(st.just("unblock"), ips),
    st.tuples(st.just("cancel"), st.one_of(st.none(), st.integers(0, 7))),
    st.tuples(st.just("decommission"), devices),
    st.tuples(st.just("sync"), devices),
    st.tuples(st.just("reconcile")),
)
poll = st.tuples(st.just("poll"), st.sampled_from((0, 30, 3600)))
fault = st.tuples(st.just("fault"), devices, st.sampled_from(FAULTS))
steps = st.lists(st.one_of(
    user_action,
    poll,
    fault,
    st.tuples(st.just("during"), devices, user_action),
    st.tuples(st.just("restart")),
), min_size=1, max_size=14)


# Feature: engine-scale-review, Property 21: Records cover the device
@settings(max_examples=200, deadline=None)
@given(st.sets(st.sampled_from(MANUAL)), ips, st.lists(fault, max_size=4), steps)
@example({"203.0.113.6/32"}, ["203.0.113.5/32"], [],  # a read finds the IP absent
         [("block", ["203.0.113.5/32", "203.0.113.6/32"]), ("reconcile",), ("cancel", None),
          ("poll", 30), ("decommission", "linux"), ("reconcile",)])
def test_prop_21_records_cover_the_device(manual, first, faults, sequence):
    """**Validates: Requirements 13.1, 13.10, 13.11**"""
    with temp_db() as (db, monkeypatch):
        model = RecordModel(db, monkeypatch, manual=sorted(manual))
        try:
            # Start with work queued and some faults waiting for it
            sequence = [("block", first), *faults, ("poll", 0), *sequence,
                        # Meet the faults that are left, including crashes
                        ("poll", 3600), ("poll", 3600), ("poll", 3600)]
            for number, step in enumerate(sequence):
                kind, args = step[0], step[1:]
                if kind == "fault":
                    model.faults[args[0]].append(args[1])
                elif kind == "during":
                    name, (action, *rest) = args
                    model.during[name].append(
                        lambda a=action, r=rest: getattr(model, a)(*r))
                else:
                    getattr(model, kind)(*args)
                model.check(f"step {number} {step}")
                assert not model.violations, model.violations
        finally:
            model.close()
