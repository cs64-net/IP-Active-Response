"""Property 47: Only confirmed changes succeed.

The real client classes run against the stateful fakes of client_fakes.py,
whose state is what is in force on the device: committed, published or applied.
Any device interaction may be rejected, answered with silence, lose the
connection or return a truncated reply.

**Validates: Requirements 7.8, 7.9**
"""
import ipaddress

import pytest
from hypothesis import event, given, settings
from hypothesis import strategies as st

from client_fakes import HARNESSES, Linux
from clients.errors import DeviceError

FAULTS = ("reject", "silence", "drop", "garbled")


def blocked(ip, state, covering):
    if not covering:
        return ip in state
    network = ipaddress.ip_network(ip)
    return any(other.version == network.version and network.subnet_of(other)
               for other in map(ipaddress.ip_network, state))


def outcome(call):
    """``(success, skipped, error)``, also read from a DeviceError."""
    try:
        result = call()
    except DeviceError as error:
        return list(error.success), list(error.skipped), error
    return list(result["success"]), list(result.get("skipped", [])), None


@st.composite
def cases(draw, harness):
    ips = st.lists(st.sampled_from(harness.pool), unique=True, max_size=4)
    initial = draw(ips)
    if harness.hosts_only:
        initial = [ip for ip in initial if ipaddress.ip_network(ip).num_addresses == 1]
    action = "remove" if harness.remove_only else draw(st.sampled_from(("add", "remove")))
    requested = draw(st.lists(
        st.sampled_from(harness.pool), unique=True, min_size=1, max_size=4))
    # Most operations take fewer than 30 device interactions
    plan = draw(st.dictionaries(
        st.integers(0, 30), st.sampled_from(FAULTS), min_size=1, max_size=3))
    return initial, action, requested, plan


# Feature: engine-scale-review, Property 47: Only confirmed changes succeed
@pytest.mark.parametrize("harness_class", HARNESSES, ids=lambda h: h.__name__)
@settings(max_examples=100, deadline=None)
@given(data=st.data())
def test_prop_47_only_confirmed_changes_succeed(harness_class, data):
    """**Validates: Requirements 7.8, 7.9**"""
    initial, action, ips, plan = data.draw(cases(harness_class))
    with pytest.MonkeyPatch.context() as monkeypatch:
        device = harness_class(monkeypatch)
        device.seed(initial)
        client = device.make()
        device.faults.reset(plan)

        success, skipped, error = outcome(
            lambda: getattr(client, f"{action}_rules_bulk")(list(ips)))

        state = device.state()
        for kind, fault in device.faults.log:
            if fault:
                event(f"{fault} on {kind}")
        for reported, covering in ((success, device.covering),
                                   # A broader blackhole route also justifies a skip
                                   (skipped, isinstance(device, Linux))):
            for ip in reported:
                assert blocked(ip, state, covering and action == "add") \
                    == (action == "add"), (ip, state, device.faults.log, error)
        assert not device.faults.writes_after_a_failed_read(), device.faults.log
