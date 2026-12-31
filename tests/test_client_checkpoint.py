"""Check Point client (E-33). Only the HTTP session is faked."""
import pytest
import requests

from clients.checkpoint_client import CheckPointClient

IPS = ["192.0.2.1/32", "192.0.2.2/32"]
NAMES = ["SOC_192_0_2_1", "SOC_192_0_2_2"]
NOT_FOUND = {"code": "generic_err_object_not_found", "message": "Not found"}


class FakeManagement:
    """Hosts and groups. ``set-group`` refuses a whole list if one name is bad."""

    def __init__(self):
        self.hosts, self.groups = set(), {"SOC_BLOCKLIST": set()}
        self.refuse = {}  # endpoint -> answer
        self.calls, self.sessions = [], 0

    def answer(self, endpoint, body):
        self.calls.append(endpoint)
        if endpoint in self.refuse:
            return self.refuse[endpoint]
        name = body.get("name")
        if endpoint == "login":
            return {"sid": "s"}
        if endpoint == "publish":
            return {"task-id": "t"}
        if endpoint == "show-task":
            return {"tasks": [{"status": "succeeded"}]}
        if endpoint == "add-host":
            if name in self.hosts:
                return {"code": "err_validation_failed", "message": "Validation failed",
                        "errors": [{"message": f"More than one object named '{name}' exists."}]}
            self.hosts.add(name)
            return {"uid": name}
        if endpoint in ("set-group", "show-group"):
            if name not in self.groups:
                return NOT_FOUND
            members = self.groups[name]
            if endpoint == "show-group":
                return {"uid": name, "members": [{"name": m} for m in members]}
            change = body["members"]
            if not set(change.get("add", [])) <= self.hosts \
                    or not set(change.get("remove", [])) <= members:
                return NOT_FOUND
            members |= set(change.get("add", []))
            members -= set(change.get("remove", []))
            return {"uid": name}
        if endpoint == "delete-host":
            if name not in self.hosts:
                return NOT_FOUND
            if any(name in members for members in self.groups.values()):
                return {"code": "err_validation_failed", "message": "Object is in use"}
            self.hosts.remove(name)
            return {"message": "OK"}
        return {}


@pytest.fixture
def device(monkeypatch):
    fake = FakeManagement()

    class Session:
        def __init__(self):
            fake.sessions += 1

        def post(self, url, json, **kwargs):
            body = fake.answer(url.rsplit("/", 1)[1], json)
            return type("Response", (), {"status_code": 200, "json": lambda self: body})()

    monkeypatch.setattr(requests, "Session", Session)
    return fake


def client():
    return CheckPointClient("h.invalid", 443, "u", "placeholder-key")


def test_e33_existing_hosts_are_added_to_the_group_over_one_session(device):
    device.hosts.add(NAMES[0])
    result = client().add_rules_bulk(IPS)
    assert (result["success"], result["skipped"], result["failed"]) == (IPS[1:], IPS[:1], [])
    assert device.groups["SOC_BLOCKLIST"] == set(NAMES)
    assert device.sessions == 1


@pytest.mark.parametrize("endpoint", ["set-group", "publish"])
def test_e33_refused_group_change_or_publish_fails_every_ip(device, endpoint):
    device.hosts.add(NAMES[0])
    device.refuse[endpoint] = {"code": "err", "message": "locked by another session"}
    result = client().add_rules_bulk(IPS)
    assert result["success"] == result["skipped"] == []
    assert sorted(f["ip"] for f in result["failed"]) == IPS
    assert "locked by another session" in result["failed"][0]["error"]
    assert "discard" in device.calls


def test_e33_failed_delete_is_reported(device):
    client().add_rules_bulk(IPS)
    device.refuse["delete-host"] = {"code": "err", "message": "Object is in use"}
    result = client().remove_rules_bulk(IPS)
    assert result["success"] == []
    assert result["failed"] == [{"ip": ip, "error": "Object is in use"} for ip in IPS]


def test_e33_remove_handles_absent_hosts_and_can_be_repeated(device):
    client().add_rules_bulk(IPS[:1])
    result = client().remove_rules_bulk(IPS)
    assert (result["success"], result["skipped"], result["failed"]) == (IPS[:1], IPS[1:], [])
    assert device.groups["SOC_BLOCKLIST"] == set() and device.hosts == set()
    assert client().remove_rules_bulk(IPS)["skipped"] == IPS


def test_e33_member_a_group_keeps_fails_and_nothing_is_deleted(device):
    client().add_rules_bulk(IPS)
    device.refuse["set-group"] = {"code": "err", "message": "locked"}
    result = client().remove_rules_bulk(IPS)
    assert [f["ip"] for f in result["failed"]] == IPS
    assert device.hosts == set(NAMES) and "delete-host" not in device.calls[-6:]


def test_both_names_are_written_and_a_deleted_old_group_is_ignored(device):
    device.groups["OLD"] = set()
    both = client()
    both.also_names = ("OLD",)
    assert both.add_rules_bulk(IPS)["success"] == IPS
    assert device.groups["OLD"] == device.groups["SOC_BLOCKLIST"] == set(NAMES)
    assert both.remove_rules_bulk(IPS)["success"] == IPS
    del device.groups["OLD"]
    assert both.add_rules_bulk(IPS)["success"] == IPS


@pytest.mark.parametrize("endpoint", ["add-host", "set-group", "publish"])
def test_reply_that_is_not_an_object_fails_every_ip(device, endpoint):
    device.refuse[endpoint] = "error"
    result = client().add_rules_bulk(IPS)
    assert result["success"] == result["skipped"] == []
    assert sorted(f["ip"] for f in result["failed"]) == IPS
    assert "unexpected reply" in result["failed"][0]["error"]
