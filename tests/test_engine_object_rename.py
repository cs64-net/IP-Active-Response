"""Changing a device's object name without a gap (Requirements 20.9-20.14)."""
import json

import pytest

from clients.base_client import BaseDeviceClient
from clients.pfsense_client import PfSenseClient
from engine_fakes import add_device, make_db, query
from services import object_rename, push_orchestrator
from services.device_manager import DeviceManager
from services.push_orchestrator import PushOrchestrator
from services.rules_engine import RulesEngine


class Objects:
    """The named objects of one device, and what the next calls should do."""

    def __init__(self, **objects):
        self.objects = {name: set(ips) for name, ips in objects.items()}
        self.rules = "old"  # the object the floating rules reference
        self.reachable = True
        self.reject = set()  # names whose writes fail
        self.repoint_fails = False


class NamedClient(BaseDeviceClient):
    def __init__(self, state, device):
        self.state = state
        self.alias_name = device["group_name"]

    def check_health(self):
        return self.state.reachable

    def add_rules_bulk(self, ips):
        if self.alias_name in self.state.reject:
            return {"success": [], "failed": [{"ip": ip, "error": "full"} for ip in ips]}
        self.state.objects.setdefault(self.alias_name, set()).update(ips)
        return {"success": list(ips), "failed": []}

    def remove_rules_bulk(self, ips):
        self.state.objects.get(self.alias_name, set()).difference_update(ips)
        return {"success": list(ips), "failed": []}

    def ensure_alias_exists(self, name, ips):
        self.state.objects[name] = set(ips)

    def object_exists(self):
        return self.alias_name in self.state.objects

    def remove_object(self):
        if self.state.rules == self.alias_name:
            raise RuntimeError("still referenced")
        self.state.objects.pop(self.alias_name, None)

    def repoint_floating_rules(self, old, new):
        if self.state.repoint_fails:
            self.state.repoint_fails = False
            raise RuntimeError("rule rejected")
        self.state.rules = new


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


def setup(db, monkeypatch, device_type, state, method="alias_only", **columns):
    monkeypatch.setitem(push_orchestrator.CLIENT_REGISTRY, device_type,
                        lambda device: NamedClient(state, device))
    return add_device(db, device_type, group_name="old", block_method=method, **columns)


def change(db, device_id, name="new"):
    return DeviceManager(db).update_device(device_id, group_name=name)


def row(db, device_id):
    return query(db, "SELECT * FROM managed_devices WHERE id = ?", (device_id,))[0]


def block(db, action, ip, device_id):
    getattr(RulesEngine(db_path=db), f"process_{action}")([ip], "tester")
    PushOrchestrator(db).dispatch_batch(device_id)


def test_other_types_keep_the_old_object_until_the_user_confirms(db, monkeypatch):
    state = Objects(old={"192.0.2.1/32"})
    state.rules = None  # written by the user, so the app cannot see it
    gateway = json.dumps([{"kind": "gateway", "address": "10.9.9.9"}])
    device_id = setup(db, monkeypatch, "cisco_asa", state, protected_addresses=gateway)
    RulesEngine(db_path=db).process_block(["192.0.2.1", "10.9.9.0/24"], "tester")

    ok, message = change(db, device_id)["rename_notice"]

    assert ok and "incomplete" in message and "'old'" in message
    assert state.objects["new"] == {"192.0.2.1/32"}  # without the self-lockout
    assert row(db, device_id)["group_name"] == "new"
    block(db, "block", "192.0.2.2", device_id)
    assert all("192.0.2.2/32" in ips for ips in state.objects.values())
    block(db, "unblock", "192.0.2.1", device_id)
    assert not any("192.0.2.1/32" in ips for ips in state.objects.values())
    assert not change(db, device_id, "third")["rename_notice"][0]

    assert object_rename.remove_old(db, device_id)[0]
    assert set(state.objects) == {"new"}
    assert row(db, device_id)["previous_name"] is None


def test_pfsense_repoints_the_rules_and_removes_the_old_alias(db, monkeypatch):
    state = Objects(old=())
    device_id = setup(db, monkeypatch, "pfsense", state, "floating_rule")
    RulesEngine(db_path=db).process_block(["192.0.2.1"], "tester")

    updated = change(db, device_id)

    assert updated["rename_notice"] == (True, "Object name changed to 'new'.")
    assert state.objects == {"new": {"192.0.2.1/32"}} and state.rules == "new"
    assert (updated["group_name"], updated["rename_state"]) == ("new", None)


@pytest.mark.parametrize("failure", ["build", "repoint", "exists", "unreachable"])
def test_a_failed_change_keeps_the_old_name_and_object(db, monkeypatch, failure):
    state = Objects(old={"192.0.2.1/32"}, **({"new": ()} if failure == "exists" else {}))
    state.reachable = failure != "unreachable"
    state.repoint_fails = failure == "repoint"
    device_id = setup(db, monkeypatch, "pfsense", state, "floating_rule")
    RulesEngine(db_path=db).process_block(["192.0.2.1"], "tester")
    if failure == "build":
        def reject(client, name, ips):
            state.objects[name] = set()
            raise RuntimeError("alias rejected")
        monkeypatch.setattr(NamedClient, "ensure_alias_exists", reject)

    ok, message = change(db, device_id)["rename_notice"]

    assert not ok and "'old' stays in use" in message
    stored = row(db, device_id)
    assert (stored["group_name"], stored["pending_name"]) == ("old", None)
    assert state.rules == "old" and state.objects["old"] == {"192.0.2.1/32"}
    assert ("new" in state.objects) == (failure == "exists")


def test_a_restart_undoes_the_change_before_the_next_dispatch(db, monkeypatch):
    state = Objects(old=(), new=())
    state.rules = "new"  # stopped while the rules were being repointed
    device_id = setup(db, monkeypatch, "pfsense", state, "floating_rule",
                      pending_name="new", rename_state="repointing")

    block(db, "block", "192.0.2.1", device_id)

    assert state.rules == "old" and state.objects == {"old": {"192.0.2.1/32"}}
    assert row(db, device_id)["pending_name"] is None


def test_a_null_route_pfsense_only_changes_the_stored_name(db, monkeypatch):
    state = Objects()
    device_id = setup(db, monkeypatch, "pfsense", state, "null_route")

    updated = change(db, device_id)

    assert updated["group_name"] == "new" and "rename_notice" not in updated
    assert state.objects == {}


def test_pfsense_rules_are_edited_in_place(monkeypatch):
    listing = ('<table><tr><td>old</td><td>SOC IP Blocker Inbound block (old)</td>'
               '<td><a href="?act=del&id=4">x</a></td></tr></table>')
    edit = ('<form><input type="hidden" name="__csrf_magic" value="t">'
            '<input type="checkbox" name="log" checked><input type="checkbox" name="quick">'
            '<select name="interface[]" multiple><option value="wan" selected>WAN</option>'
            '<option value="lan">LAN</option></select>'
            '<input type="text" name="src" value="old">'
            '<input type="text" name="descr" value="SOC IP Blocker Inbound block (old)">'
            '<input type="submit" name="save" value="Save"></form>')
    client = PfSenseClient("pfsense.invalid", "admin", "placeholder")
    pages = iter([listing, edit, "<table></table>"])
    saved = []
    monkeypatch.setattr(client, "_start_session", lambda: None)
    monkeypatch.setattr(client, "_get_page", lambda path: next(pages))
    monkeypatch.setattr(client, "_apply", lambda path: None)
    monkeypatch.setattr(client, "_create_single_floating_rule",
                        lambda data, path: saved.append((path, data)))

    client.repoint_floating_rules("old", "new")

    assert saved == [("/firewall_rules_edit.php?id=4", {
        "log": "on", "interface[]": ["wan"], "src": "new",
        "descr": "SOC IP Blocker Inbound block (new)", "id": "4", "save": "Save"})]


@pytest.mark.parametrize("kind, old, new", [
    ("juniper_srx", "old", "old_2"), ("juniper_mx", "old_2", "old"),
    ("checkpoint", "old", "old_2"), ("fortinet", "old", "old_V6"),
])
def test_a_name_that_shares_an_object_with_the_old_one_is_refused(
        db, monkeypatch, kind, old, new):
    state = Objects(**{old: {"192.0.2.1/32"}})
    device_id = setup(db, monkeypatch, kind, state, "address_group")
    query(db, "UPDATE managed_devices SET group_name = ? WHERE id = ?", (old, device_id))
    ok, message = change(db, device_id, new)["rename_notice"]
    assert not ok and "share an object" in message
    assert state.objects == {old: {"192.0.2.1/32"}}
    assert row(db, device_id)["group_name"] == old
