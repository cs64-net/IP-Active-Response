"""Property 20: Convergence.

**Validates: Requirements 13.2, 13.3, 13.5, 13.8, 13.9, 15.2, 15.5, 18.1**

The blocklist, queue processor, recovery, sweep, cleanup and the Linux and
pfSense clients (null route and alias) run unchanged on the fake devices of
``engine_model``. No fault here excludes work, so every listed IP has to reach
every device that is not decommissioned.
"""

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from database import get_db
from engine_model import OutageModel, temp_db

# Few IPs, so that sequences block and unblock the same one repeatedly
IPS = ("203.0.113.5/32", "203.0.113.6/32", "203.0.113.70/32",
       "198.51.100.0/24", "2001:db8::5/128")
MANUAL = ("203.0.113.6/32", "203.0.113.64/28", "2001:db8::/64")
FAULTS = ("unreachable", "lost", "partial", "rejected", "timeout",
          "crash_before", "crash_after", "crash_checkpoint")
# 25 hours is past both the full resync and the re-push thresholds
ADVANCES = (0, 30, 3600, 25 * 3600)

ips = st.lists(st.sampled_from(IPS), min_size=1, max_size=3, unique=True)
devices = st.sampled_from(OutageModel.NAMES)
change = st.tuples(st.sampled_from(("block", "unblock")), ips)
# What can happen while a device call is in flight, or during a sweep's read
meanwhile = st.one_of(
    change,
    st.tuples(st.just("check"), devices),
    st.tuples(st.just("outage"), devices),
)
poll = st.tuples(st.just("poll"), st.sampled_from(ADVANCES))
step = st.one_of(
    change,
    change,
    poll,
    poll,
    # A change whose first call to one device fails
    st.tuples(st.just("faulted"), devices, st.sampled_from(FAULTS), change),
    st.tuples(st.sampled_from(("outage", "recover", "check", "reboot", "sync")), devices),
    st.tuples(st.sampled_from(("restart", "sweep", "cleanup"))),
    st.tuples(st.just("fault"), devices, st.sampled_from(FAULTS)),
    st.tuples(st.just("during"), devices, st.one_of(meanwhile, st.just(("sweep",)))),
    st.tuples(st.just("during_read"),
              st.one_of(meanwhile, st.just(("poll", 0)))),
    st.tuples(st.just("decommission"), devices),
)


def apply(model, event):
    kind, args = event[0], event[1:]
    if kind == "fault":
        model.faults[args[0]].append(args[1])
    elif kind == "faulted":
        name, fault, change_event = args
        model.faults[name].append(fault)
        apply(model, change_event)
        model.poll()
    elif kind in ("during", "during_read"):
        action, *rest = args[-1]
        queue = model.during[args[0]] if kind == "during" else model.during_read
        queue.append(lambda: getattr(model, action)(*rest))
    else:
        getattr(model, kind)(*args)


# Feature: engine-scale-review, Property 20: Convergence
@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(manual=st.sets(st.sampled_from(MANUAL)),
       max_attempts=st.sampled_from((1, 3, 20)),
       full_resync_after=st.sampled_from((0, 24)),
       repush_hours=st.sampled_from((0, 24)),
       first=ips,
       first_faults=st.lists(st.tuples(devices, st.sampled_from(FAULTS)), max_size=2),
       sequence=st.lists(step, min_size=1, max_size=20))
def test_prop_20_convergence(manual, max_attempts, full_resync_after, repush_hours,
                             first, first_faults, sequence):
    """**Validates: Requirements 13.2, 13.3, 13.5, 13.8, 13.9, 15.2, 15.5, 18.1**"""
    with temp_db() as (db, monkeypatch):
        model = OutageModel(db, monkeypatch, manual=sorted(manual),
                            max_attempts=max_attempts)
        with get_db(db) as conn:
            conn.execute("UPDATE app_settings SET full_resync_after_offline_hours = ?, "
                         "full_resync_interval_hours = ?",
                         (full_resync_after, repush_hours))
        try:
            faults = [("fault", name, fault) for name, fault in first_faults]
            for event in [*faults, ("block", first), ("poll", 0), *sequence]:
                apply(model, event)
            model.settle()
            model.assert_converged()
        finally:
            model.close()
