"""Property 33: Remove classification, run through the real route clients."""

import ipaddress

import pytest
from hypothesis import given, settings, strategies as st

from fake_routes import FakeLinux, FakePfSense, PfRoute, Route

TAG = "SOC IP Blocker - blocked "

# Nested ranges around one host, plus a neighbour that covers nothing else
DESTINATIONS = {
    4: ["10.1.2.3/32", "10.1.2.0/24", "10.1.0.0/16", "0.0.0.0/0", "10.1.2.4/32"],
    6: ["fd00:1::5/128", "fd00:1::/64", "fd00::/16", "::/0", "fd00:1::6/128"],
}
EVERY = DESTINATIONS[4] + DESTINATIONS[6]


def spellings(destination):
    """Ways a caller may write *destination*."""
    net = ipaddress.ip_network(destination)
    found = [destination, f"{net.network_address.exploded.upper()}/{net.prefixlen}"]
    if net.prefixlen == net.max_prefixlen:
        found.append(str(net.network_address))
    return found


@st.composite
def cases(draw, *fields, unique_by):
    """A request and a route table that often holds routes for that destination."""
    destination = draw(st.sampled_from(EVERY))
    where = st.one_of(st.just(destination), st.sampled_from(EVERY))
    table = draw(st.lists(st.tuples(where, *fields), max_size=8, unique_by=unique_by))
    return table, destination, draw(st.sampled_from(spellings(destination)))


# (destination, kind, metric); the kernel allows one route per destination and metric
linux_cases = cases(st.sampled_from(["owned", "boot", "static", "unicast"]),
                    st.sampled_from([None, 100]), unique_by=lambda r: (r[0], r[2]))

# (destination, kind, disabled)
pfsense_cases = cases(st.sampled_from(["owned", "manual", "gateway"]), st.booleans(),
                      unique_by=lambda r: r[0])

def covers(route_destination, destination):
    route, wanted = map(ipaddress.ip_network, (route_destination, destination))
    return route.version == wanted.version and wanted.subnet_of(route)


def linux_route(destination, kind, metric):
    if kind == "unicast":
        return Route(destination, type="unicast", proto="static", metric=metric,
                     extra="dev eth0")
    return Route(destination, proto="201" if kind == "owned" else kind, metric=metric)


def pf_route(destination, kind, disabled):
    gateway = "WAN_GW" if kind == "gateway" else None
    # A tag on a non-null gateway does not make a route owned
    descr = "lab sinkhole" if kind == "manual" else TAG + destination
    return PfRoute(destination, gateway=gateway, descr=descr, disabled=disabled)


def check_result(result, ip, had_owned, noted):
    assert result["failed"] == []
    assert result["success"] == ([ip] if had_owned else [])
    assert result["skipped"] == ([] if had_owned else [ip])
    assert (ip in result.get("notes", {})) == noted


# Feature: engine-scale-review, Property 33: Remove classification
@pytest.mark.parametrize("busybox", [False, True], ids=["iproute2", "busybox"])
@settings(max_examples=200, deadline=None)
@given(case=linux_cases)
def test_prop_33_linux_remove(busybox, case):
    """**Validates: Requirements 19.2, 19.6**"""
    table, destination, ip = case
    device = FakeLinux(*[linux_route(*r) for r in table], busybox=busybox)
    wanted = ipaddress.ip_network(destination)
    owned = [r for r in device.routes if r.net == wanted and r.proto == "201"]
    expected = sorted(str(r.key()) for r in device.routes if r not in owned)

    with pytest.MonkeyPatch.context() as monkeypatch:
        result = device.install(monkeypatch).remove_null_routes_bulk([ip])

    # No owned route is left for the destination, and nothing else changed
    assert device.snapshot() == expected
    # A limited `ip` cannot read ownership, so any covering blackhole is noted
    noted = any(r.type == "blackhole" and covers(str(r.net), destination)
                and (busybox or r.proto != "201") for r in device.routes)
    check_result(result, ip, bool(owned), noted)


# Feature: engine-scale-review, Property 33: Remove classification
@settings(max_examples=200, deadline=None)
@given(case=pfsense_cases)
def test_prop_33_pfsense_remove(case):
    """**Validates: Requirements 19.2, 19.6**"""
    table, destination, ip = case
    device = FakePfSense(*[pf_route(*r) for r in table])
    had_owned = any(d == destination and kind == "owned" for d, kind, _ in table)
    expected = [r for r in device.routes
                if not (r.network == destination and r.gateway.startswith("Null")
                        and r.descr.startswith(TAG))]

    with pytest.MonkeyPatch.context() as monkeypatch:
        result = device.install(monkeypatch).remove_null_routes_bulk([ip])

    assert device.routes == expected
    assert not device.dirty
    # A disabled route does not cover
    noted = any(kind == "manual" and not disabled and covers(d, destination)
                for d, kind, disabled in table)
    check_result(result, ip, had_owned, noted)
