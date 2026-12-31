"""Juniper SRX and MX block send (E-31), address-set splits and IPv6."""

import paramiko
import pytest

from clients import junos_cli, juniper_mx_client, juniper_srx_client
from clients.errors import DeviceError
from clients.juniper_mx_client import JuniperMxClient
from clients.juniper_srx_client import JuniperSrxClient
from fake_shell import FakeShell

IPS = [f"192.0.2.{n}" for n in range(1, 6)]


class Junos(FakeShell):
    """Keeps prefix-list entries and SRX address-sets across sessions."""

    def __init__(self, commit_reply="commit complete"):
        super().__init__(self._answer, prompt="[edit]\nadmin@mx# ", chunk=4096)
        self.lists, self.commit_reply = {}, commit_reply
        self.sets, self.addresses = {}, {}
        self.routes = {}  # "routing-options ... route <cidr>" -> attributes
        self.refuse = None

    def send(self, data):
        self.sendall(data)

    def settimeout(self, seconds):
        pass

    def _answer(self, line):
        words = line.split()
        if line == "commit":
            return self.commit_reply
        if line.startswith("show policy-options"):
            return "\n".join(f"set policy-options prefix-list {name} {entry}"
                             for name, entries in self.lists.items() for entry in entries)
        if line.startswith("show security address-book global |"):
            return "\n".join(
                f"set security address-book global address-set {name} address {obj}"
                for name, members in self.sets.items() for obj in members)
        if line.startswith("show security address-book global address"):
            return "\n".join(f"address {n} {v};" for n, v in self.addresses.items())
        if self.refuse and self.refuse in line:
            return "error: invalid value"
        if line.startswith("show routing-options"):
            return "\n".join(f"set {path} {a}" for path, attrs in self.routes.items()
                             for a in attrs)
        if words[1:2] == ["routing-options"]:
            end = words.index("route") + 2
            path, rest = " ".join(words[1:end]), " ".join(words[end:])
            if words[0] == "set":
                self.routes.setdefault(path, set()).add(rest)
            elif self.routes.pop(path, None) is None:
                return "warning: statement not found"
            return ""
        if words[1:4] == ["security", "address-book", "global"]:
            return self._address_book(words[0], words[4:])
        if words[1:3] == ["policy-options", "prefix-list"]:
            entries = self.lists.setdefault(words[3], [])
            if words[0] == "set" and words[4] not in entries:
                entries.append(words[4])
            elif words[0] == "delete":
                if words[4] not in entries:
                    return "warning: statement not found"
                entries.remove(words[4])
        return ""

    def _address_book(self, verb, words):
        kind, name, *rest = words
        store = self.sets if kind == "address-set" else self.addresses
        if verb == "set":
            if kind == "address":
                store[name] = rest[0]
            elif rest[1] not in store.setdefault(name, []):
                store[name].append(rest[1])
        elif name not in store or (rest and rest[1] not in store[name]):
            return "warning: statement not found"
        elif rest:
            store[name].remove(rest[1])
            if not store[name]:
                del store[name]
        else:
            del store[name]
        return ""


@pytest.fixture
def device(monkeypatch):
    shell = Junos()

    class Ssh:
        def set_missing_host_key_policy(self, policy):
            pass

        def connect(self, *args, **kwargs):
            pass

        def invoke_shell(self):
            shell.feed("admin@mx> ")
            return shell

        def close(self):
            pass

    monkeypatch.setattr(paramiko, "SSHClient", Ssh)
    monkeypatch.setattr(juniper_mx_client, "COMMAND_DELAY", 0)
    monkeypatch.setattr("clients.juniper_srx_client.COMMAND_DELAY", 0)
    return shell


def mx():
    return JuniperMxClient("h.invalid", 22, "u", "placeholder")


def srx():
    return JuniperSrxClient("h.invalid", 22, "u", "placeholder")


def test_mx_limit_is_the_previewed_one():
    assert juniper_mx_client.MAX_PREFIX_LIST_ENTRIES == 85325


def test_mx_splits_across_calls_and_removes_from_every_list(device, monkeypatch):
    monkeypatch.setattr(juniper_mx_client, "MAX_PREFIX_LIST_ENTRIES", 2)
    for start in (0, 1, 3):  # the second call starts with an IP already there
        chunk = IPS[start:start + 2]
        assert mx().add_rules_bulk(chunk)["success"] == chunk
    assert {n: len(e) for n, e in device.lists.items()} == {
        "SOC_BLOCKLIST": 2, "SOC_BLOCKLIST_2": 2, "SOC_BLOCKLIST_3": 1}

    result = mx().remove_rules_bulk([*IPS, "198.51.100.1"])

    assert result == {"success": IPS, "failed": [], "skipped": ["198.51.100.1"]}
    assert not any(device.lists.values())
    assert not mx().object_exists()


@pytest.mark.parametrize("client", [mx, srx])
@pytest.mark.parametrize("reply", ["", "error: configuration check-out failed"])
def test_commit_needs_a_success_message(device, client, reply):
    device.commit_reply = reply
    for action in (client().add_rules_bulk, client().remove_rules_bulk):
        result = action(IPS[:2])
        assert result["success"] == result["skipped"] == []
        assert [f["ip"] for f in result["failed"]] == IPS[:2]


@pytest.mark.parametrize("client", [mx, srx])
def test_a_rejected_command_fails_only_its_ip(device, client):
    device.refuse = "192.0.2.2/32"
    result = client().add_rules_bulk(IPS[:3])
    assert result["success"] == [IPS[0], IPS[2]]
    assert [f["ip"] for f in result["failed"]] == [IPS[1]]


def test_unreadable_prefix_lists_stop_the_write(device):
    device.reply = lambda line: "error: busy" if line.startswith("show") else ""
    with pytest.raises(DeviceError) as caught:
        mx().add_rules_bulk(IPS)
    assert caught.value.kind == "rejected"
    assert not any(line.startswith("set policy") for line in device.sent)


def sizes(sets):
    return {name: len(members) for name, members in sets.items()}


def test_srx_splits_across_calls_and_removes_from_every_split(device, monkeypatch):
    monkeypatch.setattr(juniper_srx_client, "MAX_ADDRESS_SET_ENTRIES", 2)
    for start in (0, 1, 3):  # the second call starts with an IP already there
        chunk = IPS[start:start + 2]
        assert srx().add_rules_bulk(chunk)["success"] == chunk
    assert sizes(device.sets) == {
        "SOC_BLOCKLIST": 2, "SOC_BLOCKLIST_2": 2, "SOC_BLOCKLIST_3": 1}

    result = srx().remove_rules_bulk([*IPS, "198.51.100.1"])

    assert result == {"success": IPS, "failed": [], "skipped": ["198.51.100.1"]}
    assert device.sets == device.addresses == {}
    assert not srx().object_exists()


def test_srx_rename_and_cleanup_cover_all_splits(device, monkeypatch):
    monkeypatch.setattr(juniper_srx_client, "MAX_ADDRESS_SET_ENTRIES", 2)
    srx().add_rules_bulk(IPS[:3])
    both = srx()
    both.also_names = ("NEW",)
    both.add_rules_bulk(IPS)
    assert sizes(device.sets) == {
        "SOC_BLOCKLIST": 2, "SOC_BLOCKLIST_2": 2, "SOC_BLOCKLIST_3": 1,
        "NEW": 2, "NEW_2": 2, "NEW_3": 1}
    both.remove_rules_bulk(IPS[4:])
    assert "NEW_3" not in device.sets and "SOC_BLOCKLIST_3" not in device.sets

    new = JuniperSrxClient("h.invalid", 22, "u", "placeholder", "NEW")
    srx().remove_object()
    assert sorted(device.sets) == ["NEW", "NEW_2"]
    assert new.object_exists() and not srx().object_exists()
    assert new.cleanup()
    assert device.sets == device.addresses == {}


@pytest.mark.parametrize("ip, name", [
    ("192.0.2.1/32", "SOC_192_0_2_1"),
    ("10.0.3.0/24", "SOC_10_0_3_0_24"),
    ("2001:DB8:0::1", "SOC_2001_db8__1"),
    ("2001:db8::1/128", "SOC_2001_db8__1"),
    ("2001:db8::/32", "SOC_2001_db8__-32"),
    ("2001:db8::32", "SOC_2001_db8__32"),
])
def test_srx_address_object_names(ip, name):
    assert JuniperSrxClient._address_object_name(ip) == name


def test_srx_ipv6_add_and_remove_including_a_colon_named_object(device):
    srx().add_rules_bulk(["2001:db8::1"])
    assert device.addresses == {"SOC_2001_db8__1": "2001:db8::1/128"}
    device.addresses["SOC_2001:db8::2"] = "2001:db8::2/128"
    device.sets["SOC_BLOCKLIST"].append("SOC_2001:db8::2")

    result = srx().remove_rules_bulk(["2001:db8::1", "2001:db8::2"])

    assert result["success"] == ["2001:db8::1", "2001:db8::2"]
    assert device.sets == device.addresses == {}


def null_client(cls):
    return cls("h.invalid", 22, "u", "placeholder", block_method="null_route")


def path(cidr):
    rib = "rib inet6.0 " if ":" in cidr else ""
    return f"routing-options {rib}static route {cidr}"


TAG = f"tag {junos_cli.ROUTE_TAG}"


@pytest.mark.parametrize("cls", [JuniperMxClient, JuniperSrxClient])
def test_null_routes_are_tagged_and_ipv6_uses_inet6(device, cls):
    ips = ["192.0.2.1", "2001:db8::1"]
    paths = [path("192.0.2.1/32"), path("2001:db8::1/128")]
    assert null_client(cls).add_rules_bulk(ips)["success"] == ips
    assert device.routes == {p: {"discard", TAG} for p in paths}
    assert null_client(cls).remove_rules_bulk(ips)["success"] == ips
    assert device.routes == {}


@pytest.mark.parametrize("cls", [JuniperMxClient, JuniperSrxClient])
def test_null_route_add_and_cleanup_leave_other_routes(device, cls):
    manual = {path("192.0.2.2/32"): {"discard"},
              path("192.0.2.3/32"): {"next-hop 198.51.100.1"},
              path("2001:db8::2/128"): {"discard", "tag 100"}}
    device.routes.update({p: set(a) for p, a in manual.items()})
    result = null_client(cls).add_rules_bulk(IPS[:3])
    assert result["success"] == IPS[:1]
    assert result["skipped"] == IPS[1:2]
    assert [f["ip"] for f in result["failed"]] == IPS[2:3]
    assert null_client(cls).cleanup()
    assert device.routes == manual


def test_null_route_remove_takes_only_bare_discard_routes_when_untagged(device):
    # The first is what an earlier version added; the app cannot have added the rest
    device.routes = {path("192.0.2.1/32"): {"discard"},
                     path("192.0.2.2/32"): {"next-hop 198.51.100.1"},
                     path("192.0.2.3/32"): {"discard", "tag 100"},
                     path("192.0.2.4/32"): {"discard"}}
    result = null_client(JuniperSrxClient).remove_rules_bulk(IPS[:3])
    assert result == {"success": IPS[:1], "failed": [], "skipped": IPS[1:3]}
    assert list(device.routes) == [path(f"192.0.2.{n}/32") for n in (2, 3, 4)]


def test_a_half_rejected_null_route_is_not_left_staged(device):
    device.refuse = "192.0.2.1/32 discard"
    result = null_client(JuniperMxClient).add_rules_bulk(IPS[:2])
    assert result["success"] == IPS[1:2]
    assert list(device.routes) == [path("192.0.2.2/32")]
