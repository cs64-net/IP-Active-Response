"""A pfSense session that ends in the middle of a bulk call.

**Validates: Requirements 3.3**

pfSense accepted 415 of 600 addresses and then answered with its login page.
The fakes of the pfSense pages are unchanged; only the session is ended here.
"""
from types import SimpleNamespace

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

import clients.pfsense_client as module
from clients.errors import DeviceError
from database import get_db
from fake_routes import FakeLinux, FakePfSense, PfRoute
from services.queue_processor import QueueProcessor
from services.rules_engine import RulesEngine
from test_client_pfsense import APPLY_BOX, LOGIN, NAME, FakeAliases, _Response, rules_page
from tests.clock_fake import FakeClock
from tests.engine_fakes import add_device, make_db, query

TAG = "SOC IP Blocker - blocked "
IPS = [f"198.18.{i // 256}.{i % 256}/32" for i in range(600)]


def dropping(monkeypatch, device, drop):
    """*device* with sessions that end when ``drop(path, data)`` says so.

    ``"before"`` ends the session instead of handling the request, ``"after"``
    handles it and loses the answer.
    """
    client = device.install(monkeypatch)
    fake = module.requests.Session
    state = SimpleNamespace(alive=False, logins=0, refused=0, client=client)

    class Session(fake):
        def get(self, url, **kwargs):
            path = url.split("/", 3)[3]
            if path != "index.php" and (not state.alive or drop(path, None)):
                state.alive = False
                return _Response(LOGIN)
            return super().get(url, **kwargs)

        def post(self, url, data, **kwargs):
            path = url.split("/", 3)[3]
            if path == "index.php":
                response = super().post(url, data, **kwargs)
                state.alive = "usernamefld" not in response.text
                state.logins += state.alive
                state.refused += not state.alive
                return response
            when = drop(path, data) if state.alive else "before"
            if when:
                state.alive = False
                if when == "after":
                    super().post(url, data, **kwargs)
                return _Response(LOGIN)
            return super().post(url, data, **kwargs)

    monkeypatch.setattr(module.requests, "Session", Session)
    return state


def at_request(*numbers, when="before", action=None):
    """Drop at the given 1-based changing requests; *action* runs each time."""
    seen = [0]

    def drop(path, data):
        if data is None:
            return None
        seen[0] += 1
        if seen[0] not in numbers:
            return None
        if action:
            action()
        return when

    return drop


def saved(device):
    """Destinations the client asked pfSense to save, in order."""
    return [f"{p['network']}/{p['network_subnet']}" for p in device.posts if "network" in p]


def owned(ips):
    return [PfRoute(ip, descr=TAG + ip) for ip in ips]


def test_add_of_600_survives_a_session_ended_after_415(monkeypatch):
    device = FakePfSense()
    state = dropping(monkeypatch, device, at_request(416))

    result = state.client.add_null_routes_bulk(IPS)

    assert result["success"] == IPS and not result["failed"] and not result["skipped"]
    assert device.destinations() == IPS and not device.dirty
    assert saved(device) == IPS  # nothing was sent twice
    assert (state.logins, state.refused) == (2, 0)


@pytest.mark.parametrize("request_number", [3, 6])  # a delete, then the apply
def test_removal_with_a_lost_answer_is_confirmed_by_reading_back(monkeypatch, request_number):
    keep = PfRoute("192.0.2.1/32", descr="manual")
    device = FakePfSense(keep, *owned(IPS[:5]))
    state = dropping(monkeypatch, device, at_request(request_number, when="after"))

    result = state.client.remove_null_routes_bulk(IPS[:5])

    assert result["success"] == IPS[:5] and not result["failed"] and not result["skipped"]
    assert device.routes == [keep] and not device.dirty and state.logins == 2


def test_refused_new_login_is_tried_once_and_nothing_unapplied_is_reported(monkeypatch):
    device = FakePfSense()
    state = dropping(monkeypatch, device, at_request(
        4, action=lambda: setattr(device, "password", "changed")))

    with pytest.raises(DeviceError) as caught:
        state.client.add_null_routes_bulk(IPS[:6])

    assert caught.value.kind == "auth" and caught.value.success == []
    assert (state.logins, state.refused) == (1, 1)
    assert device.destinations() == IPS[:3] and device.dirty

    device.password = FakePfSense.password
    result = state.client.add_null_routes_bulk(IPS[:6])
    assert saved(device) == IPS[:6] and not device.dirty  # only the remainder was sent
    assert result["skipped"] == IPS[:3] and result["success"] == IPS[3:6]


def test_refused_new_login_during_removal_reports_exactly_the_deleted(monkeypatch):
    device = FakePfSense(*owned(IPS[:5]))
    state = dropping(monkeypatch, device, at_request(
        3, action=lambda: setattr(device, "password", "changed")))

    with pytest.raises(DeviceError) as caught:
        state.client.remove_null_routes_bulk(IPS[:5])

    assert caught.value.success == IPS[:2] and caught.value.skipped == []
    assert device.destinations() == IPS[2:5] and state.refused == 1


def test_a_second_ended_session_is_not_an_auth_failure(monkeypatch):
    device = FakePfSense()
    state = dropping(monkeypatch, device, at_request(3, 6))

    with pytest.raises(DeviceError) as caught:
        state.client.add_null_routes_bulk(IPS[:10])

    assert caught.value.kind == "rejected" and caught.value.success == []
    assert (state.logins, state.refused) == (2, 0)


def test_alias_change_ended_between_save_and_apply_is_completed(monkeypatch):
    device = FakeAliases({"name": NAME, "entries": ["192.0.2.1/32"]})
    state = dropping(monkeypatch, device,
                     lambda path, data: "before" if data and "apply" in data
                     and state.logins == 1 else None)

    result = state.client.remove_rules_bulk(["192.0.2.1"])

    assert result == {"success": ["192.0.2.1"], "failed": [], "skipped": []}
    assert device.entries() == [] and not device.dirty and state.logins == 2


def test_floating_rule_removal_survives_an_ended_session(monkeypatch):
    device = FakeAliases({"name": NAME, "entries": []})

    def post(path, data):
        if path == "firewall_rules.php" and data.get("act") == "del":
            device.posts.append(data)
            device.rules, device.dirty = rules_page() + APPLY_BOX, True
            return _Response("<html></html>")
        return FakeAliases.post(device, path, data)

    device.post = post
    state = dropping(monkeypatch, device, at_request(2))

    assert state.client.remove_floating_rules(NAME) is True
    assert state.logins == 2 and any("apply" in p for p in device.posts)


@settings(max_examples=40, deadline=None,
          suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(drops=st.sets(st.integers(1, 12), min_size=1, max_size=3),
       when=st.sampled_from(["before", "after"]),
       action=st.sampled_from(["add", "remove"]))
def test_nothing_is_reported_done_that_the_device_does_not_hold(
        monkeypatch, drops, when, action):
    ips = IPS[:5]
    device = FakePfSense(*(owned(ips) if action == "remove" else []))
    with monkeypatch.context() as patch:
        state = dropping(patch, device, at_request(*drops, when=when))
        call = (state.client.add_null_routes_bulk if action == "add"
                else state.client.remove_null_routes_bulk)
        try:
            result = call(ips)
            done, complete = result["success"] + result["skipped"], True
        except DeviceError as e:
            done, complete = e.success + e.skipped, False

    held = set(device.destinations())
    if action == "add":
        assert set(done) <= held and not (done and device.dirty)
    else:
        assert not set(done) & held
    assert not complete or sorted(done) == sorted(ips)
    assert state.logins <= 2 and state.refused == 0


def test_linux_connection_lost_mid_call_keeps_the_confirmed_batches(monkeypatch):
    device = FakeLinux()
    client = device.install(monkeypatch)
    run_batch, calls = client._run_batch, []

    def lose_second(ssh, command):
        calls.append(command)
        if len(calls) == 2:
            raise EOFError("connection closed")
        return run_batch(ssh, command)

    monkeypatch.setattr(client, "_run_batch", lose_second)
    with pytest.raises(DeviceError) as caught:
        client.add_null_routes_bulk(IPS[:250])

    assert caught.value.kind == "unreachable" and caught.value.success == IPS[:200]


# --- push statuses and retries ---

@pytest.fixture
def engine(tmp_path, monkeypatch):
    db = make_db(tmp_path, monkeypatch)
    clock = FakeClock().install(monkeypatch)
    add_device(db, "pfsense", web_username="admin", web_password=FakePfSense.password)
    with get_db(db) as conn:
        conn.execute("UPDATE managed_devices SET block_method = 'null_route'")
    processor = QueueProcessor(db)

    def poll():
        processor.poll()
        assert processor.orchestrator.wait_idle(120)

    yield SimpleNamespace(db=db, clock=clock, poll=poll)
    processor.orchestrator._pool.shutdown()


def statuses(db):
    return [r["status"] for r in query(db, "SELECT status FROM push_statuses")]


def test_statuses_follow_the_device_and_the_retry_sends_only_the_rest(monkeypatch, engine):
    ips = IPS[:10]
    device = FakePfSense()
    # Two ended sessions: this attempt gives up with 6 routes saved, not applied
    dropping(monkeypatch, device, at_request(4, 8))
    RulesEngine(engine.db).process_block(list(ips), "tester")

    engine.poll()
    assert statuses(engine.db) == ["failed"] * 10
    assert device.destinations() == ips[:6]

    engine.clock.advance(3600)
    engine.poll()
    assert statuses(engine.db) == ["success"] * 10
    assert saved(device) == ips and device.destinations() == ips and not device.dirty
