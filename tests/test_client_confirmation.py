"""Confirmation and read handling (Requirements 7.8, 7.9). Only the transport is faked."""
import json

import pytest
import requests

from clients.checkpoint_client import CheckPointClient
from clients.errors import DeviceError
from clients.fortinet_client import FortinetClient
from clients.palo_alto_client import PaloAltoClient
from clients.unifi_client import UniFiClient

IPS = ["192.0.2.1", "192.0.2.2"]
OK = {"rc": "ok"}


class Reply:
    def __init__(self, body=None, text="", status=200):
        self.status_code, self.body, self.text, self.headers = status, body, text, {}

    def json(self):
        if self.body is None:
            raise ValueError("not JSON")
        return self.body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(str(self.status_code), response=self)


@pytest.fixture
def http(monkeypatch):
    """``http(answer)`` routes every request to ``answer(method, url, kwargs)``."""
    calls = []

    def install(answer):
        class Session:
            def __getattr__(self, method):
                def send(url, **kwargs):
                    calls.append((method, url, kwargs))
                    return answer(method, url, kwargs)
                return send

        monkeypatch.setattr(requests, "Session", Session)
        return calls

    return install


def unifi():
    return UniFiClient("h.invalid", 443, "u", "placeholder")


@pytest.mark.parametrize("listing", [
    Reply(),                                              # not JSON
    Reply({}),                                            # no data
    Reply({"meta": {"rc": "error"}, "data": []}),
    Reply({"meta": OK, "data": [{"name": "SOC_BLOCKLIST", "_id": "1"}]}),  # no members
])
def test_unifi_unreadable_list_is_not_written(http, listing):
    calls = http(lambda method, url, kw: listing if method == "get" else Reply({}))
    for change in (unifi().add_rules_bulk, unifi().remove_rules_bulk):
        with pytest.raises(DeviceError):
            change(IPS)
    assert [c[0] for c in calls if c[0] != "get"] == ["post", "post"]  # the two logins


def test_unifi_write_needs_rc_ok(http):
    def answer(method, url, kw):
        if method == "get":
            return Reply({"meta": OK, "data": []})
        return Reply({"meta": {"rc": "error", "msg": "api.err.Invalid"}, "data": []})

    http(answer)
    with pytest.raises(DeviceError, match="api.err.Invalid") as raised:
        unifi().add_rules_bulk(IPS)
    assert raised.value.success == []


@pytest.mark.parametrize("task", ["failed", "partially succeeded", None])
def test_checkpoint_publish_task_must_succeed(http, task):
    def answer(method, url, kw):
        if url.endswith("show-task"):
            return Reply({"tasks": [{"status": task}]} if task else {})
        return Reply({"sid": "s", "uid": "u", "task-id": "t"})

    http(answer)
    result = CheckPointClient("h.invalid", 443, "u", "placeholder").add_rules_bulk(IPS)
    assert result["success"] == []
    assert [f["ip"] for f in result["failed"]] == IPS


def test_checkpoint_cleanup_with_unreadable_host_list_changes_nothing(http):
    calls = http(lambda method, url, kw: Reply({"sid": "s"} if url.endswith("login")
                                               else {"code": "err", "message": "no"}))
    assert CheckPointClient("h.invalid", 443, "u", "placeholder").cleanup() is False
    assert not any("delete" in url for _, url, _ in calls)


def xml(inner):
    return Reply(text=f'<response status="success">{inner}</response>')


def job(state, result):
    return xml(f"<result><job><status>{state}</status><result>{result}</result></job></result>")


@pytest.mark.parametrize("replies, confirmed", [
    ([job("ACT", "PEND"), job("FIN", "OK")], True),
    ([job("FIN", "FAIL")], False),
    ([Reply(text="<html/>")], False),
])
def test_palo_alto_https_commit_waits_for_the_job(http, monkeypatch, replies, confirmed):
    monkeypatch.setattr("clients.palo_alto_client.API_COMMIT_POLL", 0)
    pending = list(replies)

    def answer(method, url, kw):
        params = kw["params"]
        if params["type"] == "commit":
            return xml("<result><job>7</job></result>")
        return pending.pop(0) if params["type"] == "op" else xml("")

    http(answer)
    client = PaloAltoClient("h.invalid", connection_protocol="https", api_key="k")
    result = client.add_rules_bulk(IPS)
    assert result["success"] == (IPS if confirmed else [])
    assert len(result["failed"]) == (0 if confirmed else len(IPS))


def test_fortinet_https_reply_that_does_not_report_success_fails(http):
    def answer(method, url, kw):
        if method == "get" and "addrgrp" in url:
            return Reply({"results": [{"member": []}]})
        return Reply(text="<html>login</html>")

    http(answer)
    client = FortinetClient("h.invalid", connection_protocol="https", api_key="k")
    result = client.add_rules_bulk(IPS)
    assert result["success"] == []
    assert [f["ip"] for f in result["failed"]] == IPS
