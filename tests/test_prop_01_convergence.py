"""Property 1: Device converges to the blocklist.

**Validates: Requirements 4.1, 4.2**
"""

from hypothesis import given, settings
from hypothesis import strategies as st

from engine_model import DEVICES, FAULTS, EngineModel, temp_db

# Few IPs, so that sequences block and unblock the same one repeatedly
IPS = ("203.0.113.5/32", "203.0.113.6/32", "203.0.113.70/32",
       "198.51.100.0/24", "2001:db8::5/128")
# Manual null routes: an exact one, a broader IPv4 one and a broader IPv6 one
MANUAL = ("203.0.113.6/32", "203.0.113.64/28", "2001:db8::/64")

ips = st.lists(st.sampled_from(IPS), min_size=1, max_size=3, unique=True)
change = st.tuples(st.sampled_from(("block", "unblock")), ips)
devices = st.sampled_from(DEVICES)

steps = st.lists(st.one_of(
    change,
    # 0 leaves retries waiting, 30 releases the first, 3600 releases all
    st.tuples(st.just("poll"), st.sampled_from((0, 30, 3600))),
    st.tuples(st.just("fault"), devices, st.sampled_from(FAULTS)),
    st.tuples(st.just("during"), devices, change),
), min_size=1, max_size=10)


# Feature: engine-scale-review, Property 1: Device converges to the blocklist
@settings(max_examples=100, deadline=None)
@given(st.sets(st.sampled_from(MANUAL)), steps)
def test_prop_01_device_converges_to_blocklist(manual, sequence):
    """**Validates: Requirements 4.1, 4.2**"""
    with temp_db() as (db, monkeypatch):
        model = EngineModel(db, monkeypatch, manual=sorted(manual))
        try:
            for step in sequence:
                if step[0] == "poll":
                    model.poll(advance=step[1])
                elif step[0] == "fault":
                    model.faults[step[1]].append(step[2])
                elif step[0] == "during":
                    action, targets = step[2]
                    model.during[step[1]].append(
                        lambda a=action, t=targets: getattr(model, a)(t))
                else:
                    getattr(model, step[0])(step[1])
            model.settle()
            model.assert_converged()
        finally:
            model.close()
