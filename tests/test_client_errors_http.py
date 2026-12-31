"""Failure kinds and probe of the HTTP clients. Only ``requests`` calls are faked."""

import pytest
import requests

from clients.checkpoint_client import CheckPointClient
from clients.errors import DeviceError
from clients.fortinet_client import FortinetClient
from clients.palo_alto_client import PaloAltoClient
from clients.pfsense_client import PfSenseClient
from clients.unifi_client import UniFiClient
from fake_routes import FakePfSense

IPS = ["192.0.2.1/32", "192.0.2.2/32"]
SECRET = "placeholder-key"

CLIENTS = {
    "pfsense": lambda: PfSenseClient("h.invalid", "u", SECRET),
    "pfsense_alias": lambda: PfSenseClient("h.invalid", "u", SECRET,
                                           block_method="floating_rule"),
    "unifi": lambda: UniFiClient("h.invalid", 443, "u", SECRET),
    "checkpoint": lambda: CheckPointClient("h.invalid", 443, "u", SECRET),
    "fortinet": lambda: FortinetClient("h.invalid", connection_protocol="https",
                                       api_key=SECRET),
    "palo_alto": lambda: PaloAltoClient("h.invalid", connection_protocol="https",
                                        api_key=SECRET),
}

LOGIN_PAGE = ("<input name='__csrf_magic' value=\"t\">"
              "<input name='usernamefld'><input name='passwordfld'>")


class Response:
    def __init__(self, status=200, body=None, text=(
            '<response status="success"><msg>There are no changes to commit.</msg></response>')):
        self.status_code, self.text, self.headers = status, text, {}
        self.body = {} if body is None else body

    def json(self):
        return self.body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(str(self.status_code), response=self)


@pytest.fixture
def http(monkeypatch):
    """Route every requests call to ``handler(method, url, kwargs)``."""

    def install(handler):
        def call(method):
            def send(url, *args, **kwargs):
                answer = handler(method, url, kwargs)
                if isinstance(answer, Exception):
                    raise answer
                return answer
            return send

        class Session:
            verify = True

        for method in ("get", "post", "put", "delete"):
            monkeypatch.setattr(requests, method, call(method))
            setattr(Session, method, staticmethod(call(method)))
        monkeypatch.setattr(requests, "Session", Session)

    return install


@pytest.mark.parametrize("name", CLIENTS)
@pytest.mark.parametrize("error, kind", [
    (requests.exceptions.SSLError("bad certificate"), "config"),
    (requests.exceptions.ConnectionError("refused"), "unreachable"),
    (requests.exceptions.ConnectTimeout("no answer"), "unreachable"),
    (requests.exceptions.ReadTimeout("slow"), "timeout"),
], ids=lambda v: type(v).__name__)
def test_e37_request_failure_raises_and_probe_agrees(http, name, error, kind):
    http(lambda *call: error)
    client = CLIENTS[name]()
    for call in (client.add_rules_bulk, client.remove_rules_bulk):
        with pytest.raises(DeviceError) as caught:
            call(IPS)
        assert caught.value.kind == kind
        assert caught.value.success == []
    probe = client.probe()
    assert (probe.reachable, probe.kind) == (kind != "unreachable", kind)
    assert client.check_health() is False


@pytest.mark.parametrize("name", CLIENTS)
@pytest.mark.parametrize("status", [401, 403])
def test_e19_refused_login_is_auth(http, name, status):
    def handler(method, url, kwargs):
        if name.startswith("pfsense"):
            return Response(text=LOGIN_PAGE)  # pfSense shows the form again
        return Response(status)

    http(handler)
    client = CLIENTS[name]()
    for call in (client.add_rules_bulk, client.remove_rules_bulk):
        with pytest.raises(DeviceError) as caught:
            call(IPS)
        assert caught.value.kind == "auth"
    probe = client.probe()
    assert (probe.reachable, probe.kind) == (True, "auth")
    assert SECRET not in probe.message


def test_checkpoint_wrong_password_is_auth(http):
    http(lambda *call: Response(400, body={"code": "err_login_failed", "message": "no"}))
    with pytest.raises(DeviceError) as caught:
        CLIENTS["checkpoint"]().add_rules_bulk(IPS)
    assert caught.value.kind == "auth"


@pytest.mark.parametrize("name", ["unifi", "checkpoint", "fortinet", "palo_alto"])
def test_probe_healthy(http, name):
    http(lambda *call: Response(body={"sid": "s", "data": []}))
    assert CLIENTS[name]().probe() == (True, None, "")


def test_palo_alto_error_does_not_show_the_api_key(http):
    http(lambda method, url, kwargs: requests.exceptions.ConnectionError(
        f"{url}?key={kwargs['params']['key']}"))
    with pytest.raises(DeviceError) as caught:
        CLIENTS["palo_alto"]().add_rules_bulk(IPS)
    assert SECRET not in str(caught.value)


@pytest.mark.parametrize("name", ["fortinet", "palo_alto"])
def test_e37_confirmed_batches_travel_with_the_error(http, monkeypatch, name):
    monkeypatch.setattr(f"clients.{name}_client.BATCH_SIZE", 1)

    def handler(method, url, kwargs):
        if "192.0.2.2" in f"{url} {kwargs.get('params')} {kwargs.get('json')}":
            return requests.exceptions.ConnectionError("reset")
        return Response(body={"status": "success", "results": [{"member": []}]})

    http(handler)
    with pytest.raises(DeviceError) as caught:
        CLIENTS[name]().add_rules_bulk(IPS)
    # Palo Alto confirms nothing until the commit
    assert caught.value.success == (IPS[:1] if name == "fortinet" else [])


@pytest.mark.parametrize("name", ["fortinet", "palo_alto"])
def test_rejected_address_keeps_the_per_ip_result(http, name):
    def handler(method, url, kwargs):
        if "192.0.2.2" in f"{url} {kwargs.get('params')} {kwargs.get('json')}" \
                and "member" not in str(kwargs):
            return Response(500, text="error")
        return Response(body={"status": "success", "results": [{"member": []}]})

    http(handler)
    result = CLIENTS[name]().add_rules_bulk(IPS)
    assert result["success"] == IPS[:1]
    assert [f["ip"] for f in result["failed"]] == IPS[1:]


def test_e37_palo_alto_unreachable_commit_confirms_nothing(http):
    def handler(method, url, kwargs):
        if kwargs["params"]["type"] == "commit":
            return requests.exceptions.ReadTimeout("slow")
        return Response()

    http(handler)
    with pytest.raises(DeviceError) as caught:
        CLIENTS["palo_alto"]().add_rules_bulk(IPS)
    assert (caught.value.kind, caught.value.success) == ("timeout", [])


def test_e37_checkpoint_keeps_published_batches(http, monkeypatch):
    monkeypatch.setattr("clients.checkpoint_client.BATCH_SIZE", 1)
    calls = []

    def handler(method, url, kwargs):
        endpoint = url.rsplit("/", 1)[1]
        calls.append(endpoint)
        if kwargs["json"].get("ip-address") == "192.0.2.2":
            return requests.exceptions.ReadTimeout("slow")
        return Response(body={"sid": "s", "uid": "u", "task-id": "t",
                              "tasks": [{"status": "succeeded"}]})

    http(handler)
    with pytest.raises(DeviceError) as caught:
        CLIENTS["checkpoint"]().add_rules_bulk(IPS)
    assert (caught.value.kind, caught.value.success) == ("timeout", IPS[:1])
    assert calls[-2:] == ["discard", "logout"]


def test_e37_unifi_keeps_the_ipv4_group_when_ipv6_fails(http):
    def handler(method, url, kwargs):
        if kwargs.get("json", {}).get("name", "").endswith("_V6"):
            return requests.exceptions.ConnectionError("reset")
        return Response(body={"meta": {"rc": "ok"}, "data": []})

    http(handler)
    with pytest.raises(DeviceError) as caught:
        CLIENTS["unifi"]().add_rules_bulk(["2001:db8::1", "192.0.2.1"])
    assert caught.value.success == ["192.0.2.1"]


@pytest.mark.parametrize("error, kind", [
    (requests.exceptions.ReadTimeout("slow"), "timeout"),
    (requests.exceptions.ConnectionError("reset"), "unreachable"),
])
def test_e37_pfsense_lost_apply_raises_and_confirms_no_add(monkeypatch, error, kind):
    device = FakePfSense()
    client = device.install(monkeypatch)

    def lost():
        raise error

    post = client._read_routes  # log in first, then break only the apply call
    post()
    send = client.session.post

    def faulty(url, data=None, **kwargs):
        if "apply" in data:
            lost()
        return send(url, data=data, **kwargs)

    monkeypatch.setattr(client.session, "post", faulty)
    with pytest.raises(DeviceError) as caught:
        client.add_null_routes_bulk(["192.0.2.1"])
    assert (caught.value.kind, caught.value.success) == (kind, [])
