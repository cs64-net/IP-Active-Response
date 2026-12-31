"""Null route ownership on Linux (E-52, Requirement 19)."""

import ipaddress

import pytest

from clients.errors import DeviceError
from clients.linux_client import LinuxClient, LinuxClientError, _parse_routes
from fake_routes import FakeLinux, Route

FAMILIES = [("203.0.113.5/32", "203.0.113.0/24"), ("2001:db8:1::5/128", "2001:db8:1::/48")]
both_families = pytest.mark.parametrize("host, broad", FAMILIES, ids=["v4", "v6"])
both_tools = pytest.mark.parametrize("busybox", [False, True], ids=["iproute2", "busybox"])


def make(monkeypatch, *routes, **kwargs):
    device = FakeLinux(*routes, **kwargs)
    return device, device.install(monkeypatch)


@both_families
def test_e52_bulk_add_does_not_overwrite_a_manual_route(monkeypatch, host, broad):
    device, client = make(monkeypatch, Route(host, type="unicast", proto="static", extra="dev eth0"))
    before = device.snapshot()

    result = client.add_rules_bulk([host])

    assert device.snapshot() == before and device.changes() == []
    assert not result["success"] and "dev eth0" in result["failed"][0]["error"]


@both_tools
@both_families
def test_e52_remove_leaves_a_manual_blackhole(monkeypatch, host, broad, busybox):
    device, client = make(monkeypatch, Route(host), busybox=busybox)
    before = device.snapshot()

    result = client.remove_rules_bulk([host])

    assert device.snapshot() == before
    assert result["skipped"] == [host] and not result["success"] and not result["failed"]
    assert host.split("/")[0] in result["notes"][host]


@both_tools
@both_families
def test_add_creates_owned_route_and_remove_deletes_only_it(monkeypatch, host, broad, busybox):
    device, client = make(monkeypatch, busybox=busybox)

    assert client.add_rules_bulk([host])["success"] == [host]
    assert [r.proto for r in device.find(host)] == ["201"]
    again = client.add_rules_bulk([host])
    assert again["skipped"] == [host] and not again["success"]

    assert client.remove_rules_bulk([host])["success"] == [host]
    assert device.routes == []
    assert client.remove_rules_bulk([host])["skipped"] == [host]
    assert not any("replace" in c for c in device.commands)


@both_families
def test_broader_routes_on_add(monkeypatch, host, broad):
    device, client = make(monkeypatch, Route(broad, proto="201"))
    assert client.add_rules_bulk([host])["success"] == [host]  # an owned one does not count

    device, client = make(monkeypatch, Route(broad, proto="static"))
    result = client.add_rules_bulk([host])
    assert result["skipped"] == [host] and result["notes"][host].startswith("blackhole")
    assert device.changes() == []


@both_tools
def test_remove_notes_a_manual_route_that_still_covers(monkeypatch, busybox):
    device, client = make(monkeypatch, Route("203.0.113.0/24"),
                          Route("203.0.113.5/32", proto="201"), busybox=busybox)

    result = client.remove_rules_bulk(["203.0.113.5"])

    assert result["success"] == ["203.0.113.5"]
    assert "203.0.113.0/24" in result["notes"]["203.0.113.5"]
    assert [str(r.net) for r in device.routes] == ["203.0.113.0/24"]


def test_manual_route_with_another_metric_survives_removal(monkeypatch):
    manual = Route("203.0.113.5/32", metric=50)
    device, client = make(monkeypatch, manual, Route("203.0.113.5/32", proto="201"))
    device.proto_names = {"201": "socapp"}  # printed by name, still recognised

    result = client.remove_rules_bulk(["203.0.113.5/32"])

    assert result["success"] and result["notes"] and device.routes == [manual]


@both_tools
@both_families
def test_remove_deletes_every_owned_metric_and_keeps_manual(monkeypatch, host, broad, busybox):
    manual = Route(host, metric=50)
    device, client = make(monkeypatch, Route(host, proto="201"), manual,
                          Route(host, proto="201", metric=100), busybox=busybox)

    result = client.remove_rules_bulk([host])

    assert result["success"] == [host] and not result["skipped"] and not result["failed"]
    assert host in result["notes"] and device.routes == [manual]
    assert all("proto 201" in c for c in device.changes()
               if "route del" in c and host in c)


@both_tools
def test_tag_routes_tags_every_metric(monkeypatch, busybox):
    device, client = make(monkeypatch, Route("203.0.113.5/32"),
                          Route("203.0.113.5/32", metric=100), busybox=busybox)

    result = client.tag_routes(["203.0.113.5/32"])

    # A limited `ip` leaves a destination with more than one route alone
    assert result["skipped" if busybox else "success"] == ["203.0.113.5/32"]
    tag = "boot" if busybox else "201"
    assert sorted((r.metric or 0, r.proto) for r in device.routes) == [(0, tag), (100, tag)]


@pytest.mark.parametrize("other", [
    Route("203.0.113.5/32", proto="static"),
    Route("203.0.113.5/32", metric=50),
    Route("203.0.113.5/32", type="unicast", metric=50, extra="dev eth0"),
], ids=["static", "boot", "unicast"])
def test_busybox_tagging_never_deletes_beside_another_route(monkeypatch, caplog, other):
    # The metric-less delete used to take `other` and then fail to re-add it
    device, client = make(monkeypatch, other, Route("203.0.113.5/32", metric=100),
                          busybox=True)
    before = device.snapshot()

    result = client.tag_routes(["203.0.113.5/32"])

    assert result["skipped"] == ["203.0.113.5/32"] and not result["failed"]
    assert device.snapshot() == before and not device.changes()
    assert "203.0.113.5/32" in caplog.text and "linux.invalid" in caplog.text


@pytest.mark.parametrize("metric", [None, 100])
@both_families
def test_busybox_tagging_stays_blocked_when_add_and_restore_fail(monkeypatch, host, broad, metric):
    device, client = make(monkeypatch, Route(host, metric=metric), busybox=True)
    real = device._ip

    def refuse(args):
        if "add" in args and host in args and "4000000000" not in args:
            return 2, "", "RTNETLINK answers: Cannot allocate memory"
        return real(args)

    monkeypatch.setattr(device, "_ip", refuse)

    with pytest.raises(DeviceError):
        client.tag_routes([host])

    assert [(r.type, r.proto) for r in device.find(host)] == [("blackhole", "201")]


def test_file_exists_rereads_and_classifies_again(monkeypatch):
    device, client = make(monkeypatch)
    device.before_batch = lambda: device.routes.append(Route("203.0.113.5/32"))

    result = client.add_rules_bulk(["203.0.113.5/32"])

    assert result["skipped"] == ["203.0.113.5/32"] and result["notes"]
    assert [r.proto for r in device.routes] == ["boot"]


def test_route_retagged_after_the_read_is_not_deleted(monkeypatch):
    device, client = make(monkeypatch, Route("203.0.113.5/32", proto="201"))
    device.before_batch = lambda: setattr(device.routes[0], "proto", "static")

    result = client.remove_rules_bulk(["203.0.113.5/32"])

    assert result["skipped"] and result["notes"] and len(device.routes) == 1


@pytest.mark.parametrize("command", [
    "ip route show table main", "ip route show table main proto 201",
    "ip -6 route show table main", "ip -6 route show table main proto 201",
])
@pytest.mark.parametrize("answer", [(1, "", "permission denied"), (0, "??? garbage", "")])
def test_read_or_parse_failure_raises_and_changes_nothing(monkeypatch, command, answer):
    device, client = make(monkeypatch)
    device.fail[command] = answer

    for call in (client.add_rules_bulk, client.remove_rules_bulk):
        with pytest.raises(DeviceError):
            call(["203.0.113.5/32"])
    assert device.changes() == []
    with pytest.raises(LinuxClientError):
        client.add_null_route("203.0.113.5/32")


@pytest.mark.parametrize("conflict", ["rt_protos", "v4 route", "v6 route", "rejects proto"])
def test_protocol_conflicts_are_config_failures(monkeypatch, conflict):
    device, client = make(monkeypatch)
    if conflict == "rt_protos":
        device.rt_protos += "201\tother  # taken\n"
    elif conflict == "rejects proto":
        device.rejects_proto = True
    else:
        dst = "10.1.0.0/16" if conflict == "v4 route" else "fd00::/64"
        device.routes.append(Route(dst, type="unicast", proto="201", table="100"))
    before = device.snapshot()

    with pytest.raises(DeviceError) as error:
        client.add_rules_bulk(["203.0.113.5/32"])

    assert error.value.kind == "config" and device.snapshot() == before


@both_families
def test_busybox_that_ignores_protocol_refuses_removal(monkeypatch, host, broad):
    device, client = make(monkeypatch, Route(host), busybox=True)
    device.ignores_proto = True
    before = device.snapshot()

    with pytest.raises(DeviceError) as error:
        client.remove_rules_bulk([host])

    assert error.value.kind == "config" and error.value.failed[0]["ip"] == host
    assert device.snapshot() == before  # the self-test route is gone again


@both_tools
@both_families
def test_tag_routes_tags_only_recorded_untagged_blackholes(monkeypatch, host, broad, busybox):
    other = str(ipaddress.ip_network(host).network_address + 1)
    device, client = make(monkeypatch, Route(host, metric=7), Route(other), Route(broad),
                          busybox=busybox)
    static = Route("198.51.100.1/32", proto="static")
    device.routes.append(static)

    result = client.tag_routes([host, "198.51.100.1/32", "198.51.100.2/32"])

    assert result["success"] == [host]
    assert sorted(result["skipped"]) == ["198.51.100.1/32", "198.51.100.2/32"]
    assert [(r.proto, r.metric) for r in device.find(host)] == [("201", 7)]
    assert device.find(other)[0].proto == "boot" and device.find(broad)[0].proto == "boot"
    assert static in device.routes and len(device.routes) == 4
    assert client.tag_routes([host])["skipped"] == [host]  # already owned


def test_tag_routes_refused_when_delete_ignores_protocol(monkeypatch):
    device, client = make(monkeypatch, Route("203.0.113.5/32", proto="static"), busybox=True)
    device.ignores_proto = True
    before = device.snapshot()

    with pytest.raises(DeviceError) as error:
        client.tag_routes(["203.0.113.5/32"])

    assert error.value.kind == "config" and device.snapshot() == before


def test_tag_routes_raises_when_not_confirmed(monkeypatch):
    device, client = make(monkeypatch, Route("203.0.113.5/32"))
    device.before_batch = lambda: setattr(device, "rejects_proto", True)

    with pytest.raises(DeviceError) as error:
        client.tag_routes(["203.0.113.5/32"])

    assert error.value.failed[0]["ip"] == "203.0.113.5/32"
    assert device.routes[0].proto == "boot"


def test_parse_show_output():
    routes = _parse_routes(
        "default via 10.0.0.1 dev eth0 proto dhcp metric 100 \n"
        "10.0.0.0/24 dev eth0 proto kernel scope link src 10.0.0.2 \n"
        "blackhole 203.0.113.5 \n"
        "unreachable 198.51.100.0/24 proto static \n"
        "203.0.113.64/26 proto bird \n\tnexthop via 10.0.0.3 dev eth0 weight 1 \n", 4)

    assert [(r.type, str(r.network), r.proto, r.metric) for r in routes] == [
        ("unicast", "0.0.0.0/0", "dhcp", "100"),
        ("unicast", "10.0.0.0/24", "kernel", None),
        ("blackhole", "203.0.113.5/32", None, None),
        ("unreachable", "198.51.100.0/24", "static", None),
        ("unicast", "203.0.113.64/26", "bird", None),
    ]
    v6 = _parse_routes("blackhole 2001:db8::1 dev lo metric 1024 pref medium\n"
                       "default via fe80::1 dev eth0", 6)
    assert [str(r.network) for r in v6] == ["2001:db8::1/128", "::/0"]


def test_connection_failure_raises_unreachable(monkeypatch):
    def refuse(self):
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(LinuxClient, "_get_ssh_client", refuse)
    with pytest.raises(DeviceError) as caught:
        LinuxClient("h", 22, "root").add_rules_bulk(["203.0.113.5/32"])

    assert caught.value.kind == "unreachable"
