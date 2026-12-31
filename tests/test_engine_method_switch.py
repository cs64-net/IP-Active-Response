"""pfSense block method switch (task 14.7).

Routes go through the real client against ``FakePfSense``; only the alias and
floating rule calls are replaced.

**Validates: Requirements 12.12, 12.13, 19.2, 19.3, 19.11**
"""
import pytest
import requests

import clients.pfsense_client as pfsense
from clients.pfsense_client import PfSenseClient, PfSenseError
from conftest import login
from database import get_db
from engine_fakes import add_device, make_db, query
from fake_routes import FakePfSense, PfRoute
from routes import settings_routes
from services import lockout
from services.rules_engine import RulesEngine

OWNED = ["203.0.113.1/32", "2001:db8::1/128"]
MANUAL = ["203.0.113.2/32", "2001:db8::2/128"]
IPS = OWNED + MANUAL


@pytest.fixture
def web(client, tmp_path, monkeypatch):
    client.csrf = login(client)  # in the app's database, before the test one replaces it
    client.db = make_db(tmp_path, monkeypatch)
    monkeypatch.setattr(lockout, "refresh", lambda *args: None)
    return client


@pytest.fixture
def firewall(monkeypatch):
    device = FakePfSense(*[PfRoute(ip, descr=pfsense.ROUTE_TAG) for ip in OWNED],
                         *[PfRoute(ip, descr="by hand") for ip in MANUAL])
    device.install(monkeypatch)
    device.calls, device.fail = [], set()

    def stub(name):
        def call(self, *args):
            device.calls.append(name)
            if name in device.fail:
                raise PfSenseError(f"{name} failed")
            return True
        return call

    class Client(PfSenseClient):
        ensure_alias_exists = stub("ensure_alias_exists")
        create_floating_rule = stub("create_floating_rule")
        remove_floating_rules = stub("remove_floating_rules")
        remove_alias = stub("remove_alias")

    monkeypatch.setattr(settings_routes, "PfSenseClient", Client)
    monkeypatch.setattr(settings_routes, "apply_security", lambda client, device: client)
    return device


def setup(web, method, **columns):
    """A device holding every IP under *method*, confirmed."""
    RulesEngine(web.db).process_block(IPS, "u")
    device_id = add_device(web.db, "pfsense", block_method=method,
                           web_username="admin", web_password=FakePfSense.password, **columns)
    with get_db(web.db) as conn:
        conn.executemany(
            "INSERT INTO device_records (device_id, ip, confirmed, methods) VALUES (?, ?, 1, ?)",
            [(device_id, ip, f'["{method}"]') for ip in IPS])
    return device_id


def switch(web, device_id, new_method):
    return web.post(f"/settings/switch-block-method/{device_id}",
                    json={"new_method": new_method},
                    headers={"X-CSRF-Token": web.csrf})


def state(web):
    [device] = query(web.db, "SELECT block_method FROM managed_devices")
    records = {(r["confirmed"], r["methods"])
               for r in query(web.db, "SELECT * FROM device_records")}
    queued = [r["action"] for r in query(web.db, "SELECT action FROM operation_queue")]
    return device["block_method"], records, queued


def test_to_floating_rule_removes_owned_routes_only(web, firewall):
    response = switch(web, setup(web, "null_route"), "floating_rule")

    assert response.get_json()["success"]
    assert firewall.destinations() == MANUAL
    assert firewall.applies == 1  # one bulk call
    assert "2 manual route(s) left" in response.get_json()["steps"][-1]["message"]
    assert state(web) == ("floating_rule", {(0, '["floating_rule"]')}, ["add"])


def test_to_floating_rule_also_removes_leftover_owned_routes(web, firewall):
    device_id = setup(web, "null_route")
    # Owned by the app, but in neither the blocklist nor the device records
    firewall.routes.append(PfRoute("203.0.113.9/32", descr=pfsense.ROUTE_TAG))
    assert switch(web, device_id, "floating_rule").get_json()["success"]
    assert firewall.destinations() == MANUAL


@pytest.mark.parametrize("fault", ["routes", "create_floating_rule"])
def test_failed_step_keeps_null_route_and_both_methods(web, firewall, fault):
    firewall.apply_fails = fault == "routes"
    firewall.fail = {fault}

    body = switch(web, setup(web, "null_route"), "floating_rule").get_json()

    assert not body["success"]
    assert [s["success"] for s in body["steps"]][-1] is False
    assert state(web) == ("null_route", {(0, '["null_route","floating_rule"]')}, ["add"])
    if fault == "create_floating_rule":  # routes stay until the rules exist
        assert firewall.destinations() == OWNED + MANUAL


def test_to_null_route_drops_the_old_method_and_queues_the_adds(web, firewall):
    assert switch(web, setup(web, "floating_rule"), "null_route").get_json()["success"]

    assert state(web) == ("null_route", set(), ["add"])


@pytest.mark.parametrize("fault", ["remove_floating_rules", "remove_alias"])
def test_failed_removal_keeps_floating_rule_and_restores_it(web, firewall, fault):
    firewall.fail = {fault}

    body = switch(web, setup(web, "floating_rule"), "null_route").get_json()

    assert not body["success"]
    assert firewall.calls[-2:] == ["ensure_alias_exists", "create_floating_rule"]
    assert state(web) == ("floating_rule", {(0, '["floating_rule"]')}, ["add"])


def test_unreachable_device_is_rejected(web, firewall, monkeypatch):
    device_id = setup(web, "null_route")

    def refuse(*args, **kwargs):
        raise requests.exceptions.ConnectionError("refused")
    monkeypatch.setattr(pfsense.requests, "Session", refuse)

    response = switch(web, device_id, "floating_rule")

    assert response.status_code == 503
    assert firewall.calls == []
    assert state(web) == ("null_route", {(1, '["null_route"]')}, [])


def test_null_route_is_rejected_while_the_old_alias_is_left(web, firewall):
    device_id = setup(web, "floating_rule", rename_state="incomplete",
                      previous_name="old_alias")

    response = switch(web, device_id, "null_route")

    assert response.status_code == 409
    assert "old_alias" in response.get_json()["message"]
    assert firewall.calls == []
