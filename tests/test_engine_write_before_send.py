"""Device records are written around every device call.

**Validates: Requirements 13.1, 13.10, 13.11**
"""

import json

import pytest

import clients.pfsense_client as pfsense_client
from clients.errors import DeviceError
from database import get_db
from engine_fakes import FakeDevice, FakeDeviceClient, FakeFleet, add_device, make_db, query
from fake_routes import FakePfSense, _Response
from test_client_pfsense import FakeAliases, alias
from services import push_orchestrator
from services.push_orchestrator import PushOrchestrator
from services.rules_engine import RulesEngine

WAIT = 10
A, B = "10.0.0.1/32", "10.0.0.2/32"


class Crash(BaseException):
    """The process dies: nothing after the device call runs."""


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


@pytest.fixture
def fleet(monkeypatch):
    fleet = FakeFleet().install(monkeypatch)
    yield fleet
    for device in list(fleet._devices.values()):
        device.release()


def queue(db, device_id, action, ips=(A, B)):
    """Queue a row; an add lists its IPs, a remove unlists them."""
    with get_db(db) as conn:
        for ip in ips:
            if action == "add":
                conn.execute("INSERT OR IGNORE INTO block_entries (ip_address, added_by) "
                             "VALUES (?, 't')", (ip,))
            else:
                conn.execute("DELETE FROM block_entries WHERE ip_address = ?", (ip,))
        return conn.execute(
            "INSERT INTO operation_queue (operation_id, device_id, action, ip_addresses, "
            "source) VALUES ('op', ?, ?, ?, 'api')",
            (device_id, action, json.dumps(list(ips)))).lastrowid


def seed(db, device_id, ips=(A, B), confirmed=1, methods=None):
    with get_db(db) as conn:
        for ip in ips:
            conn.execute(
                "INSERT INTO device_records (device_id, ip, confirmed, methods) "
                "VALUES (?, ?, ?, ?)",
                (device_id, ip, confirmed, methods and json.dumps(methods)))


def records(db):
    """{ip: (confirmed, methods)} as committed."""
    return {r["ip"]: (r["confirmed"], json.loads(r["methods"] or "null"))
            for r in query(db, "SELECT * FROM device_records")}


def dispatch(db):
    orchestrator = PushOrchestrator(db)
    orchestrator.process_pending_operations()
    assert orchestrator.wait_idle(WAIT)


def observe(monkeypatch, db, device):
    """Collect the committed records as each device call starts."""
    seen = []
    real = device.apply

    def apply(action, ips):
        seen.append(records(db))
        return real(action, ips)

    monkeypatch.setattr(device, "apply", apply)
    return seen


@pytest.mark.parametrize("action, before, after", [
    ("add", 0, {A: (1, None), B: (1, None)}),
    ("remove", 0, {}),
])
def test_records_are_committed_before_the_call(db, fleet, monkeypatch,
                                               action, before, after):
    device_id = add_device(db)
    if action == "remove":
        seed(db, device_id)
    seen = observe(monkeypatch, db, fleet.device(device_id))
    queue(db, device_id, action)
    dispatch(db)

    assert seen == [{A: (before, None), B: (before, None)}]
    assert records(db) == after


@pytest.mark.parametrize("action", ["add", "remove"])
def test_skipped_counts_as_confirmed(db, fleet, action):
    device_id = add_device(db)
    if action == "add":
        fleet.device(device_id).present = {A, B}
    else:
        seed(db, device_id)
    queue(db, device_id, action)
    dispatch(db)

    assert records(db) == ({A: (1, None), B: (1, None)} if action == "add" else {})


@pytest.mark.parametrize("action, left", [
    ("add", {A: (1, None), B: (0, None)}),
    ("remove", {B: (0, None)}),
])
@pytest.mark.parametrize("call_level", [False, True])
def test_only_confirmed_ips_change_on_failure(db, fleet, action, left, call_level):
    device_id = add_device(db)
    device = fleet.device(device_id)
    if action == "remove":
        seed(db, device_id)
        device.present = {A, B}
    if call_level:
        device.raise_next(DeviceError("timeout", "slow", success=[A]))
    else:
        device.fail_ips[B] = "rejected"
    queue(db, device_id, action)
    dispatch(db)

    assert records(db) == left


@pytest.mark.parametrize("action, left", [
    ("add", {A: (0, None), B: (0, None)}),
    ("remove", {A: (0, None), B: (0, None)}),
])
@pytest.mark.parametrize("error", [RuntimeError("boom"), DeviceError("unreachable", "down")])
def test_no_result_keeps_the_records(db, fleet, action, left, error):
    device_id = add_device(db)
    if action == "remove":
        seed(db, device_id)
    fleet.device(device_id).raise_next(error)
    queue(db, device_id, action)
    dispatch(db)

    assert records(db) == left


@pytest.mark.parametrize("action", ["add", "remove"])
def test_crash_after_the_device_applied_a_call(db, fleet, monkeypatch, action):
    device_id = add_device(db)
    device = fleet.device(device_id)
    if action == "remove":
        seed(db, device_id)
        device.present = {A, B}
    real = device.apply

    def apply(verb, ips):
        real(verb, ips)
        raise Crash()

    monkeypatch.setattr(device, "apply", apply)
    queue(db, device_id, action)
    orchestrator = PushOrchestrator(db)
    with pytest.raises(Crash):
        orchestrator.dispatch_batch(device_id)

    assert device.present == ({A, B} if action == "add" else set())
    assert records(db) == {A: (0, None), B: (0, None)}


def test_cancel_during_the_call_still_records_the_result(db, fleet, monkeypatch):
    device_id = add_device(db)
    row_id = queue(db, device_id, "add")
    device = fleet.device(device_id)
    real = device.apply

    def apply(verb, ips):
        with get_db(db) as conn:
            conn.execute("UPDATE operation_queue SET status = 'cancelled' WHERE id = ?",
                         (row_id,))
        return real(verb, ips)

    monkeypatch.setattr(device, "apply", apply)
    dispatch(db)

    assert records(db) == {A: (1, None), B: (1, None)}


def test_unnamed_ips_keep_their_records(db, fleet, monkeypatch):
    """A result that lists nothing confirms no removal."""
    device_id = add_device(db)
    seed(db, device_id)
    monkeypatch.setattr(fleet.device(device_id), "apply",
                        lambda action, ips: {"success": [], "failed": []})
    queue(db, device_id, "remove")
    dispatch(db)

    assert records(db) == {A: (0, None), B: (0, None)}


def test_unsent_chunks_write_no_record(db, fleet, monkeypatch):
    ips = [f"10.{n // 250}.{n % 250}.9/32" for n in range(600)]
    device_id = add_device(db)
    fleet.device(device_id).raise_next(DeviceError("auth", "refused"))
    queue(db, device_id, "add", ips)
    queue(db, device_id, "add", [A])  # not sent after the refused login
    dispatch(db)

    assert set(records(db)) == set(ips[:500])


def test_failed_route_tagging_writes_no_record(db, fleet):
    device_id = add_device(db)
    with get_db(db) as conn:
        conn.execute("INSERT INTO linux_tag_backlog (device_id, ip_address) VALUES (?, ?)",
                     (device_id, "10.9.9.9/32"))
    queue(db, device_id, "add")  # the fake client cannot tag routes
    dispatch(db)

    assert fleet.device(device_id).calls == []
    assert records(db) == {}


@pytest.fixture
def pfsense(monkeypatch):
    """One fake per block method of a pfSense device."""
    methods = {"null_route": FakeDevice(), "floating_rule": FakeDevice()}
    monkeypatch.setitem(
        push_orchestrator.CLIENT_REGISTRY, "pfsense",
        lambda device: FakeDeviceClient(methods[device["block_method"]]))
    return methods


def test_pfsense_add_records_the_current_method(db, pfsense, monkeypatch):
    device_id = add_device(db, "pfsense", block_method="floating_rule")
    seed(db, device_id, [A], methods=["null_route"])
    seen = observe(monkeypatch, db, pfsense["floating_rule"])
    queue(db, device_id, "add")
    dispatch(db)

    both = ["null_route", "floating_rule"]
    assert seen == [{A: (1, both), B: (0, ["floating_rule"])}]
    assert records(db) == {A: (1, both), B: (1, ["floating_rule"])}


def test_pfsense_remove_runs_under_every_recorded_method(db, pfsense):
    device_id = add_device(db, "pfsense", block_method="floating_rule")
    seed(db, device_id, [A], methods=["null_route", "floating_rule"])
    seed(db, device_id, [B], methods=["null_route"])
    queue(db, device_id, "remove")
    dispatch(db)

    assert pfsense["null_route"].calls == [("remove", [A, B])]
    assert pfsense["floating_rule"].calls == [("remove", [A])]
    assert records(db) == {}


@pytest.mark.parametrize("failing, kind", [
    ("null_route", "rejected"), ("floating_rule", "rejected"),
    ("floating_rule", "timeout"),
])
def test_pfsense_record_keeps_the_method_not_removed(db, pfsense, failing, kind):
    device_id = add_device(db, "pfsense")
    seed(db, device_id, [A], methods=["null_route", "floating_rule"])
    pfsense[failing].raise_next(DeviceError(kind, "no"))
    row_id = queue(db, device_id, "remove", [A])
    dispatch(db)

    assert records(db) == {A: (0, [failing])}
    [row] = query(db, "SELECT status, pending_ips FROM operation_queue WHERE id = ?",
                  (row_id,))
    assert row["status"] == "failed"
    assert json.loads(row["pending_ips"] or f'["{A}"]') == [A]


@pytest.mark.parametrize("aliases", [[], [alias("192.0.2.9/32")]],
                         ids=["no alias", "alias without the IPs"])
def test_pfsense_removal_of_nothing_deletes_the_record(db, monkeypatch, aliases):
    """Upgrade seeding names both methods, so one of them may hold nothing."""
    routes, lists = FakePfSense(), FakeAliases(*aliases)
    routes.install(monkeypatch)  # restores requests.Session afterwards

    def page(url):
        path = url.split("/", 3)[3]
        return path, lists if path.startswith("firewall_") else routes

    class Session:
        verify = True

        def get(self, url, **kwargs):
            path, fake = page(url)
            reply = fake.get(path)
            return _Response(reply) if fake is routes else reply

        def post(self, url, data, **kwargs):
            path, fake = page(url)
            if path == "index.php":
                fake = routes
            reply = fake.post(path, data)
            return _Response(reply) if fake is routes else reply

    monkeypatch.setattr(pfsense_client.requests, "Session", Session)
    device_id = add_device(db, "pfsense")
    with get_db(db) as conn:
        conn.execute("UPDATE managed_devices SET web_username = 'admin', web_password = ?",
                     (routes.password,))
    seed(db, device_id, methods=["null_route", "floating_rule"])
    row_id = queue(db, device_id, "remove")
    dispatch(db)

    assert records(db) == {}
    assert query(db, "SELECT status FROM operation_queue WHERE id = ?",
                 (row_id,)) == [{"status": "completed"}]
    assert routes.posts == [] and lists.posts == []


def test_floating_rule_route_records_before_writing_the_alias(tmp_path, monkeypatch):
    from flask import Flask

    from routes import settings_routes

    db = make_db(tmp_path, monkeypatch)
    device_id = add_device(db, "pfsense", block_method="floating_rule")
    RulesEngine(db).process_block(["203.0.113.5/32"], "tester")
    seen = []

    class Client:
        def __init__(self, **kwargs):
            self.alias_name = kwargs["alias_name"]

        def ensure_alias_exists(self, name, ips):
            seen.extend(query(db, "SELECT ip, confirmed, methods FROM device_records"))

        def create_floating_rule(self, name):
            pass

    monkeypatch.setattr(settings_routes, "PfSenseClient", Client)
    monkeypatch.setattr(settings_routes, "apply_security", lambda client, device: None)
    with Flask(__name__).test_request_context():
        settings_routes.create_floating_rule.__wrapped__(device_id)

    assert seen == [{"ip": "203.0.113.5/32", "confirmed": 0,
                     "methods": '["floating_rule"]'}]
