"""Reachability checks (E-16, E-43). No test opens a network connection."""

import socket
import threading

import pytest
import requests
from flask import Flask

from clients.base_client import ProbeResult
from config import Config
from engine_fakes import add_device, make_db, query
from routes.device_routes import devices_bp
from services import push_orchestrator
from services.status_monitor import StatusMonitor

SSH_TYPES = ["linux", "cisco_ios", "cisco_asa", "fortinet", "palo_alto",
             "juniper_srx", "juniper_mx"]
API_DEVICES = [
    ("pfsense", {}, "https://device.invalid/index.php"),
    ("unifi", {"api_port": 8443}, "https://device.invalid:8443/"),
    ("checkpoint", {"api_port": 4434}, "https://device.invalid:4434/"),
    ("fortinet", {"connection_protocol": "https", "api_port": 10443},
     "https://device.invalid:10443/"),
    ("palo_alto", {"connection_protocol": "https", "api_port": None},
     "https://device.invalid:443/"),
]


@pytest.fixture
def db(tmp_path, monkeypatch):
    def no_network(*args, **kwargs):
        raise AssertionError("no network access in tests")

    monkeypatch.setattr(socket.socket, "connect", no_network)
    monkeypatch.setattr(socket.socket, "connect_ex", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(requests, "get", no_network)
    return make_db(tmp_path, monkeypatch)


def device(device_type, **columns):
    return {"id": 1, "hostname": "device.invalid", "device_type": device_type, **columns}


class ProbeOnly:
    def __init__(self, result):
        self.result = result

    def probe(self):
        return self.result

    def check_health(self):
        return self.result.kind is None


def use_client(monkeypatch, device_type, result):
    monkeypatch.setitem(push_orchestrator.CLIENT_REGISTRY, device_type,
                        lambda d: ProbeOnly(result))


def forbid_clients(monkeypatch):
    """On-prem status checks must not build a client, so they cannot log in."""
    def fail(d):
        raise AssertionError("status check must not log in")

    for name in list(push_orchestrator.CLIENT_REGISTRY):
        monkeypatch.setitem(push_orchestrator.CLIENT_REGISTRY, name, fail)


class Connection:
    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass


@pytest.mark.parametrize("device_type", SSH_TYPES)
@pytest.mark.parametrize("error, status", [
    (None, "online"),
    (ConnectionRefusedError(), "offline"),
    (socket.timeout(), "offline"),
    (socket.gaierror(), "offline"),
])
def test_e16_ssh_device_is_checked_by_tcp_connect(db, monkeypatch, device_type, error, status):
    forbid_clients(monkeypatch)
    addresses = []

    def connect(address, timeout=None):
        addresses.append(address)
        if error:
            raise error
        return Connection()

    monkeypatch.setattr(socket, "create_connection", connect)
    assert StatusMonitor(db).check_device(device(device_type, ssh_port=2222)) == status
    assert addresses == [("device.invalid", 2222)]


@pytest.mark.parametrize("device_type, columns, url", API_DEVICES)
@pytest.mark.parametrize("outcome, status", [
    (200, "online"),
    (401, "online"),
    (503, "online"),
    (requests.exceptions.SSLError(), "online"),
    (requests.exceptions.ReadTimeout(), "online"),
    (requests.exceptions.ConnectionError(), "offline"),
    (requests.exceptions.ConnectTimeout(), "offline"),
])
def test_e43_api_device_any_response_is_reachable(
        db, monkeypatch, device_type, columns, url, outcome, status):
    forbid_clients(monkeypatch)
    urls = []

    def get(requested, **kwargs):
        urls.append(requested)
        if isinstance(outcome, Exception):
            raise outcome
        response = requests.Response()
        response.status_code = outcome
        return response

    monkeypatch.setattr(requests, "get", get)
    assert StatusMonitor(db).check_device(device(device_type, **columns)) == status
    assert urls == [url]


@pytest.mark.parametrize("device_type", sorted(StatusMonitor.CLOUD_DEVICE_TYPES))
@pytest.mark.parametrize("result, status", [
    (ProbeResult(True, None, ""), "online"),
    (ProbeResult(True, "auth", "refused"), "online"),
    (ProbeResult(False, "unreachable", "no route"), "offline"),
])
def test_e43_cloud_device_uses_probe(db, monkeypatch, device_type, result, status):
    use_client(monkeypatch, device_type, result)
    assert StatusMonitor(db).check_device(device(device_type)) == status


def test_e16_devices_are_checked_in_parallel(db, monkeypatch):
    ids = [add_device(db, "juniper_srx", status="unknown") for _ in range(3)]
    together = threading.Barrier(len(ids))

    def connect(address, timeout=None):
        together.wait(5)  # breaks, giving "offline", if checks run one at a time
        return Connection()

    monkeypatch.setattr(socket, "create_connection", connect)
    assert StatusMonitor(db).check_all_devices() == {i: "online" for i in ids}
    rows = query(db, "SELECT status, last_checked FROM managed_devices")
    assert all(r["status"] == "online" and r["last_checked"] for r in rows)


def test_e16_one_check_per_device_at_a_time(db, monkeypatch):
    entered, release = threading.Event(), threading.Event()
    calls, results = [], []

    def connect(address, timeout=None):
        calls.append(address)
        entered.set()
        release.wait(5)
        return Connection()

    monkeypatch.setattr(socket, "create_connection", connect)
    threads = [threading.Thread(target=lambda: results.append(
        StatusMonitor(db).check_device(device("linux")))) for _ in range(2)]
    threads[0].start()
    assert entered.wait(5)
    threads[1].start()
    threads[1].join(0.2)  # the second caller waits for the running check
    release.set()
    for thread in threads:
        thread.join(5)
    assert results == ["online", "online"] and len(calls) == 1

    # A finished check is not reused
    assert StatusMonitor(db).check_device(device("linux")) == "online"
    assert len(calls) == 2


def run_test_route(db, device_id):
    app = Flask(__name__)
    app.secret_key = "placeholder"
    app.register_blueprint(devices_bp)
    client = app.test_client()
    with client.session_transaction() as session:
        session["user"] = "analyst"
    body = client.post(f"/devices/test/{device_id}").get_json()
    stored = query(db, "SELECT status FROM managed_devices WHERE id = ?", (device_id,))
    assert body["status"] == stored[0]["status"]
    return body


@pytest.mark.parametrize("device_type", ["linux", "pfsense", "juniper_mx", "aws_waf"])
def test_e43_device_test_separates_login_failed_from_unreachable(db, monkeypatch, device_type):
    assert Config.DATABASE_PATH == db
    device_id = add_device(db, device_type, status="unknown")
    bodies = {}
    for kind in (None, "auth", "unreachable"):
        use_client(monkeypatch, device_type,
                   ProbeResult(kind != "unreachable", kind, "detail"))
        bodies[kind] = run_test_route(db, device_id)

    assert all(set(b) == {"success", "message", "status"} for b in bodies.values())
    assert [(b["success"], b["status"]) for b in bodies.values()] == [
        (True, "online"), (False, "online"), (False, "offline")]
    assert "login failed" in bodies["auth"]["message"].lower()
    assert "unreachable" in bodies["unreachable"]["message"].lower()
