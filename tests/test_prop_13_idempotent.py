"""Property 13: Client idempotence.

The real client classes run against the stateful fakes of client_fakes.py.

**Validates: Requirements 7.5, 7.6, 7.7, 11.6**
"""
import ipaddress

import pytest
from hypothesis import event, given, settings
from hypothesis import strategies as st

from client_fakes import HARNESSES, Oci
from clients.errors import DeviceError


def covered(ip, state):
    """True if a route in *state* blocks all of *ip*."""
    network = ipaddress.ip_network(ip)
    return any(other.version == network.version and network.subnet_of(other)
               for other in map(ipaddress.ip_network, state))


@st.composite
def cases(draw, harness):
    pool = harness.pool
    initial = draw(st.lists(st.sampled_from(pool), unique=True, max_size=5))
    if harness.hosts_only:
        initial = [ip for ip in initial if _is_host(ip)]
    ips = draw(st.lists(st.sampled_from(pool), unique=True, min_size=1, max_size=5))
    action = "remove" if harness.remove_only else draw(st.sampled_from(("add", "remove")))
    return initial, action, ips, draw(st.booleans())


def _is_host(ip):
    network = ipaddress.ip_network(ip)
    return network.prefixlen == network.max_prefixlen


# Feature: engine-scale-review, Property 13: Client idempotence
@pytest.mark.parametrize("harness_class", HARNESSES, ids=lambda h: h.__name__)
@settings(max_examples=100, deadline=None)
@given(data=st.data())
def test_prop_13_client_idempotence(harness_class, data):
    """**Validates: Requirements 7.5, 7.6, 7.7, 11.6**"""
    initial, action, ips, fail_read = data.draw(cases(harness_class))
    with pytest.MonkeyPatch.context() as monkeypatch:
        device = harness_class(monkeypatch)
        device.seed(initial)
        assert device.state() == set(initial)

        def run():
            client = device.make()
            return getattr(client, f"{action}_rules_bulk")(list(ips))

        if fail_read:
            device.faults.reset(first_read="reject")
            try:
                run()
            except DeviceError:
                pass
            if any(fault for _, fault in device.faults.log):
                event("failed read")
                assert device.state() == set(initial)
                assert not device.faults.writes_after_a_failed_read()
        device.faults.reset()

        refused = {ip for ip in ips if device.hosts_only and not _is_host(ip)}
        if action == "add":
            added = set(ips) - refused
            if device.covering:  # an existing broader route already blocks it
                added = {ip for ip in added if not covered(ip, initial)}
            expected = set(initial) | added
        else:
            expected = set(initial) - set(ips)

        states = []
        for _ in range(2):
            result = run()
            states.append(device.state())
            failed = {f["ip"] for f in result["failed"]}
            assert failed == (refused if action == "add" else set()), result
            assert set(result["success"]) | set(result.get("skipped", [])) \
                == set(ips) - failed, result
        assert states == [expected, expected]


def test_oci_add_is_refused_and_changes_nothing():
    with pytest.MonkeyPatch.context() as monkeypatch:
        device = Oci(monkeypatch)
        with pytest.raises(DeviceError):
            device.make().add_rules_bulk(["192.0.2.1/32"])
        assert device.state() == set() and device.faults.log == []
