"""Property 32: Add classification, for the Linux and pfSense clients.

**Validates: Requirements 19.1, 19.4, 19.7**
"""

import ipaddress

import pytest
from hypothesis import event, given, settings
from hypothesis import strategies as st

from clients.pfsense_client import ROUTE_TAG
from fake_routes import FakeLinux, FakePfSense, PfRoute, Route

# A few addresses and prefix lengths, so routes often cover or equal the request.
# Documentation prefixes are left free for the limited-`ip` self-test.
ADDRESSES = {4: ("10.1.2.3", "10.1.2.4", "10.9.0.1"),
             6: ("fd00:1:2::3", "fd00:1:2::4", "fd00:9::1")}
REQUEST_LENGTHS = {4: (8, 16, 24, 32), 6: (16, 48, 64, 128)}
ROUTE_LENGTHS = {4: (8, 16, 24, 31, 32), 6: (16, 48, 64, 127, 128)}


def networks(lengths, version=None):
    versions = st.just(version) if version else st.sampled_from((4, 6))
    return versions.flatmap(lambda v: st.builds(
        lambda a, n: ipaddress.ip_network(f"{a}/{n}", strict=False),
        st.sampled_from(ADDRESSES[v]), st.sampled_from(lengths[v])))


@st.composite
def requests_(draw):
    """A requested network and one of the ways it can be written."""
    net = draw(networks(REQUEST_LENGTHS))
    forms = [str(net), net.exploded, net.exploded.upper()]
    if net.prefixlen == net.max_prefixlen:
        forms.append(str(net.network_address))
    return net, draw(st.sampled_from(forms))


def route_destinations(request_net):
    """Mostly the request itself or a broader range, otherwise anything."""
    return st.one_of(
        st.just(request_net),
        st.sampled_from([n for n in ROUTE_LENGTHS[request_net.version]
                         if n <= request_net.prefixlen]).map(
            lambda n: request_net.supernet(new_prefix=n)),
        networks(ROUTE_LENGTHS))


def covers(route_net, net):
    return route_net.version == net.version and net.subnet_of(route_net)


# --- Linux ---


def shown(route, busybox):
    """The route as the device lists it, which is how the client names it."""
    return " ".join(route.show(proto=not busybox).split())


@st.composite
def linux_cases(draw):
    net, spelling = draw(requests_())
    destination = st.one_of(route_destinations(net), st.just(ipaddress.ip_network(
        "0.0.0.0/0" if net.version == 4 else "::/0")))
    routes, used, owned_at = [], set(), set()
    for dst, kind, metric, table in draw(st.lists(st.tuples(
            destination, st.sampled_from(("owned", "null", "unicast", "unreachable")),
            st.sampled_from((None, 100, 200)), st.sampled_from(("main", "main", "main", "100"))),
            max_size=6)):
        # The kernel holds one route per destination, metric and table; the
        # application creates at most one owned route per destination
        if (dst, metric, table) in used or (kind == "owned" and (dst, table) in owned_at):
            continue
        used.add((dst, metric, table))
        if kind == "owned":
            owned_at.add((dst, table))
            route = Route(str(dst), proto="201", metric=metric, table=table)
        else:
            route = Route(
                str(dst), type="blackhole" if kind == "null" else kind,
                proto=draw(st.sampled_from(("boot", "static"))), metric=metric, table=table,
                extra="via 192.0.2.1 dev eth0" if kind == "unicast" else "")
        routes.append(route)
    return net, spelling, routes, draw(st.booleans())


# Feature: engine-scale-review, Property 32: Add classification
@settings(max_examples=300, deadline=None)
@given(linux_cases())
def test_prop_32_linux_add_classification(case):
    """**Validates: Requirements 19.1, 19.4, 19.7**"""
    net, ip, routes, busybox = case
    main = [r for r in routes if r.table == "main"]
    exact = [r for r in main if r.net == net]
    conflicts = [r for r in exact if r.type != "blackhole"]
    # A limited `ip` cannot read ownership, so every blackhole counts as manual
    manual_null = [r for r in main if r.type == "blackhole" and covers(r.net, net)
                   and (busybox or r.proto != "201")]

    with pytest.MonkeyPatch.context() as monkeypatch:
        device = FakeLinux(*routes, busybox=busybox)
        client = device.install(monkeypatch)
        before = device.snapshot()
        result = client.add_null_routes_bulk([ip])
        after = device.snapshot()

    if conflicts:
        event("conflict")
        assert (result["success"], result["skipped"]) == ([], [])
        [failure] = result["failed"]
        assert failure["ip"] == ip
        assert any(shown(r, busybox) in failure["error"] for r in conflicts)
        assert after == before
    elif manual_null:
        event("covered by manual null route")
        assert (result["success"], result["skipped"], result["failed"]) == ([], [ip], [])
        assert result["notes"][ip] in [shown(r, busybox) for r in manual_null]
        assert after == before
    else:
        owned = [r for r in exact if r.proto == "201"]
        event("already owned" if owned else "added")
        assert result["failed"] == [] and "notes" not in result
        assert result["skipped" if owned else "success"] == [ip]
        assert result["success" if owned else "skipped"] == []
        created = [] if owned else [str(Route(str(net), proto="201").key())]
        assert after == sorted(before + created)
        assert len([r for r in device.find(str(net)) if r.proto == "201"]) == 1


# --- pfSense ---


@st.composite
def pfsense_cases(draw):
    net, spelling = draw(requests_())
    entries = draw(st.lists(
        st.tuples(route_destinations(net), st.sampled_from(("owned", "null", "gateway")),
                  st.booleans()),
        max_size=6, unique_by=lambda e: e[0]))  # pfSense: one route per destination
    routes = []
    for dst, kind, disabled in entries:
        if kind == "owned":
            routes.append(PfRoute(str(dst), descr=f"{ROUTE_TAG} {dst}", disabled=disabled))
        else:
            descr = draw(st.sampled_from(("", "lab sinkhole", f"was {ROUTE_TAG}")))
            routes.append(PfRoute(str(dst), gateway="WAN_GW" if kind == "gateway" else None,
                                  descr=descr, disabled=disabled))
    return net, spelling, routes


def is_owned(route):
    return route.gateway.startswith("Null") and route.descr.startswith(ROUTE_TAG)


def snapshot(routes):
    return sorted((r.network, r.gateway, r.descr, r.disabled) for r in routes)


# Feature: engine-scale-review, Property 32: Add classification
@settings(max_examples=300, deadline=None)
@given(pfsense_cases())
def test_prop_32_pfsense_add_classification(case):
    """**Validates: Requirements 19.1, 19.4, 19.7**"""
    net, ip, routes = case
    exact = [r for r in routes if r.network == str(net)]
    conflicts = [r for r in exact if not r.disabled and not r.gateway.startswith("Null")]
    manual_null = [r for r in routes if not r.disabled and not is_owned(r)
                   and r.gateway.startswith("Null")
                   and covers(ipaddress.ip_network(r.network), net)]
    owned = [r for r in exact if is_owned(r) and not r.disabled]
    # pfSense refuses a second route to a destination held by a disabled manual one
    blocked = [r for r in exact if r.disabled and not is_owned(r)]
    before = snapshot(routes)
    created = (str(net), "Null6" if net.version == 6 else "Null4",
               f"{ROUTE_TAG} {net}", False)

    with pytest.MonkeyPatch.context() as monkeypatch:
        device = FakePfSense(*routes)
        client = device.install(monkeypatch)
        result = client.add_null_routes_bulk([ip])
        after = snapshot(device.routes)

    if conflicts or (blocked and not manual_null):
        event("conflict" if conflicts else "disabled manual route")
        assert (result["success"], result["skipped"]) == ([], [])
        [failure] = result["failed"]
        assert failure["ip"] == ip and str(net) in failure["error"]
        assert after == before
    elif manual_null:
        event("covered by manual null route")
        assert (result["success"], result["skipped"], result["failed"]) == ([], [ip], [])
        assert any(r.network in result["notes"][ip] for r in manual_null)
        assert after == before
    else:
        event("already owned" if owned else "added")
        assert result["failed"] == [] and "notes" not in result
        assert result["skipped" if owned else "success"] == [ip]
        assert result["success" if owned else "skipped"] == []
        # A disabled owned route is replaced
        kept = [r for r in before if r[0] != str(net)]
        assert after == sorted(kept + [created])
