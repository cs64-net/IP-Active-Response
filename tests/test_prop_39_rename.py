"""Property 39: Renaming leaves no gap.

**Validates: Requirements 20.9, 20.10, 20.11, 20.12, 20.13, 20.14**

The fake device holds named objects and the rules that reference them. Faults
fire once each, at the next call of the named step: an error the client raises,
or a ``Crash``, which nothing catches and so stands for the process stopping.
After every drain of the queue each referenced object must hold the blocklist,
and the fake refuses a rule that names a missing object, so a gap or a rule on
a removed object fails the test.
"""

from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st

from clients.base_client import BaseDeviceClient, ProbeResult
from database import get_db
from engine_fakes import add_device
from engine_model import temp_db
from services import object_rename, push_orchestrator
from services.device_manager import DeviceManager
from services.push_orchestrator import PushOrchestrator
from services.rules_engine import RulesEngine

POOL = tuple(f"203.0.113.{n}/32" for n in range(1, 6))


class Crash(BaseException):
    """The process stops here."""


class Device:
    def __init__(self, kind):
        self.objects = {"old": set()}
        # pfSense: the application's two floating rules. Other types: the
        # user's own policy, which the application cannot see or edit.
        self.rules = ["old", "old"]
        self.kind = kind
        self.faults = []          # (step, how), consumed in order per step
        self.during_build = []    # blocklist changes made while building
        self.builds = 0

    def fault(self, step):
        for index, (at, how) in enumerate(self.faults):
            if at == step:
                del self.faults[index]
                return how
        return None

    def fail(self, how):
        if how == "crash":
            raise Crash()
        if how:
            raise RuntimeError("the device said no")


class Client(BaseDeviceClient):
    def __init__(self, device, row):
        self.device = device
        self.alias_name = row["group_name"]

    def check_health(self):
        return True

    def probe(self):
        if self.device.fault("probe"):
            return ProbeResult(False, "unreachable", "no answer")
        return ProbeResult(True, None, "")

    def add_rules_bulk(self, ips):
        self.device.objects.setdefault(self.alias_name, set()).update(ips)
        return {"success": list(ips), "failed": []}

    def remove_rules_bulk(self, ips):
        self.device.objects.get(self.alias_name, set()).difference_update(ips)
        return {"success": list(ips), "failed": []}

    def _build(self, ips):
        self.device.builds += 1
        how = self.device.fault("build")
        half = len(ips) // 2
        self.device.objects[self.alias_name] = set(ips[:half])
        changes, self.device.during_build = self.device.during_build, []
        for change in changes:
            change()
        self.device.fail(how)
        self.device.objects[self.alias_name].update(ips[half:])
        return {"success": list(ips), "failed": []}

    build_object = _build

    def ensure_alias_exists(self, name, ips):
        assert name == self.alias_name
        self._build(list(ips))

    def object_exists(self):
        self.device.fail(self.device.fault("exists"))
        return self.alias_name in self.device.objects

    def remove_object(self):
        self.device.fail(self.device.fault("remove"))
        if self.device.kind == "pfsense" and self.alias_name in self.device.rules:
            raise RuntimeError("still referenced")
        self.device.objects.pop(self.alias_name, None)

    def repoint_floating_rules(self, old, new):
        how = self.device.fault("repoint")
        assert new in self.device.objects, "a rule would name a missing alias"
        for index, name in enumerate(self.device.rules):
            if how and how != "crash_after" and index == 1:
                self.device.fail(how)  # one rule moved, the other not
            if name == old:
                self.device.rules[index] = new
        if how == "crash_after":
            raise Crash()


ips = st.lists(st.sampled_from(POOL), min_size=1, max_size=3, unique=True)
changes = st.lists(st.tuples(st.sampled_from(("block", "unblock")), ips), max_size=3)
fault = st.one_of(
    st.tuples(st.sampled_from(("probe", "exists", "build", "remove")),
              st.sampled_from(("error", "crash"))),
    st.tuples(st.just("repoint"), st.sampled_from(("error", "crash", "crash_after"))))


# Feature: engine-scale-review, Property 39: Renaming leaves no gap
@settings(max_examples=100, deadline=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(kind=st.sampled_from(("pfsense", "cisco_asa")), first=ips,
       before=changes, during=changes, after=changes,
       faults=st.lists(fault, max_size=3), name_taken=st.booleans())
@example(kind="pfsense", first=list(POOL[:3]), before=[],
         during=[("unblock", [POOL[0]]), ("block", [POOL[4]])], after=[],
         faults=[("repoint", "crash_after"), ("repoint", "error")], name_taken=False)
@example(kind="cisco_asa", first=list(POOL[:2]), before=[],
         during=[("block", [POOL[4]])], after=[("unblock", [POOL[0]])],
         faults=[], name_taken=False)
def test_prop_39_renaming_leaves_no_gap(kind, first, before, during, after,
                                        faults, name_taken):
    """**Validates: Requirements 20.9, 20.10, 20.11, 20.12, 20.13, 20.14**"""
    with temp_db() as (db, monkeypatch):
        device = Device(kind)
        monkeypatch.setitem(push_orchestrator.CLIENT_REGISTRY, kind,
                            lambda row: Client(device, row))
        device_id = add_device(
            db, kind, group_name="old",
            block_method="floating_rule" if kind == "pfsense" else "alias_only")
        engine = RulesEngine(db_path=db)
        listed = set()

        def request(action, values):
            if action == "block":
                listed.update(engine.process_block(
                    values, "t", skip_invalid=True)["ips_added"])
            else:
                listed.difference_update(
                    engine.process_unblock(values, "t")["ips_removed"])

        def row():
            with get_db(db) as conn:
                return dict(conn.execute(
                    "SELECT * FROM managed_devices WHERE id = ?", (device_id,)).fetchone())

        def drain():
            """Dispatch, restarting after each crash, then check for gaps."""
            for _ in range(len(faults) + 2):
                try:
                    PushOrchestrator(db).dispatch_batch(device_id)
                except Crash:
                    continue
            for name in set(device.rules):
                assert device.objects.get(name) == listed, (name, row())
            # The name in effect always names a complete object
            assert device.objects.get(row()["group_name"]) == listed

        for action, values in [("block", first), *before]:
            request(action, values)
        drain()

        if name_taken:
            device.objects["new"] = {"192.0.2.200/32"}
        device.faults = list(faults)
        device.during_build = [lambda a=a, v=v: request(a, v) for a, v in during]
        notice = None
        try:
            notice = DeviceManager(db).update_device(
                device_id, group_name="new").get("rename_notice")
        except Crash:
            pass  # the restart is the next dispatch
        device.during_build = []
        if kind == "cisco_asa" and row()["group_name"] == "new":
            # The user's policy still names the old object, which must stay
            assert "old" in device.objects
        drain()

        stored = row()
        if name_taken:  # 20.13: nothing was changed on the device
            assert stored["group_name"] == "old" and not device.builds
            assert device.objects["new"] == {"192.0.2.200/32"}
        if notice and not notice[0]:  # 20.10, 20.13
            assert stored["group_name"] == "old"
        if notice and notice[0]:
            assert stored["group_name"] == "new"
        if not faults and not name_taken:
            assert notice[0]
            assert stored["rename_state"] == (None if kind == "pfsense" else "incomplete")
            assert ("old" in device.objects) == (kind == "cisco_asa")

        for action, values in after:
            request(action, values)
            drain()

        if row()["rename_state"] == "incomplete":
            if kind == "pfsense":  # 20.12: left behind, unreferenced
                assert "old" not in device.rules
            device.rules = ["new", "new"]  # the user updates the references
            try:
                ok = object_rename.remove_old(db, device_id)[0]
            except Crash:
                ok = False
            drain()
            if ok:
                assert "old" not in device.objects
                assert row()["previous_name"] is None
