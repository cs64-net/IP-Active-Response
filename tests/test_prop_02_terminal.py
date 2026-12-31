"""Property 2: Terminal work is never re-dispatched.

No manual retry or connection settings change happens here, so nothing may
return a terminal row to ``pending``. ``unreachable`` is left out because it
never ends an Operation (Requirement 12).

**Validates: Requirements 3.1**
"""

from hypothesis import given, settings
from hypothesis import strategies as st

from clients.errors import DeviceError
from database import get_db
from engine_fakes import FakeFleet, add_device, query
from engine_model import WAIT, temp_db
from clock_fake import FakeClock
from services.push_orchestrator import PushOrchestrator
from services.rules_engine import RulesEngine

IPS = ["203.0.113.5/32", "203.0.113.6/32", "203.0.113.7/32"]
OTHER = "198.51.100.9/32"

# "per_ip" is a normal answer that reports failed IPs; "crash" is an
# exception the client did not classify
FAILURES = ("auth", "config", "capacity", "timeout", "rejected", "per_ip", "crash")

# What happens between terminal failure and the next look at the device
events = st.lists(st.one_of(
    st.tuples(st.just("poll"), st.sampled_from((0, 1, 600, 3600, 30 * 86400))),
    st.tuples(st.just("restart"), st.just(0)),
), min_size=1, max_size=8)


# Feature: engine-scale-review, Property 2: Terminal work is never re-dispatched
@settings(max_examples=100, deadline=None)
@given(action=st.sampled_from(("add", "remove")),
       failure=st.sampled_from(FAILURES),
       max_attempts=st.integers(1, 4),
       targets=st.lists(st.sampled_from(IPS), min_size=1, unique=True),
       later=events)
def test_prop_02_terminal_work_is_never_redispatched(
        action, failure, max_attempts, targets, later):
    """**Validates: Requirements 3.1**"""
    with temp_db() as (db, monkeypatch):
        clock = FakeClock().install(monkeypatch)
        fleet = FakeFleet().install(monkeypatch)
        with get_db(db) as conn:
            conn.execute("UPDATE app_settings SET max_retry_attempts = ?",
                         (max_attempts,))
        device_id = add_device(db, "cisco_ios")
        device = fleet.device(device_id)
        rules = RulesEngine(db)
        orchestrators = [PushOrchestrator(db)]

        def poll(advance=0):
            clock.advance(advance)
            orchestrators[-1].process_pending_operations()
            assert orchestrators[-1].wait_idle(WAIT)

        def rows():
            return query(db, "SELECT * FROM operation_queue ORDER BY id")

        try:
            rules.process_block(targets, "analyst")
            if action == "remove":
                poll()
                rules.process_unblock(targets, "analyst")
            row_id = rows()[-1]["id"]

            if failure == "per_ip":
                device.fail_ips = dict.fromkeys(targets, "rejected by device")
            elif failure == "crash":
                device.raise_next(RuntimeError("boom"), times=50)
            else:
                device.raise_next(DeviceError(failure, "why"), times=50)

            for _ in range(max_attempts):
                poll(advance=3600)
            [row] = [r for r in rows() if r["id"] == row_id]
            assert (row["status"], row["next_retry_at"]) == ("failed", None)

            # The device works again, so only the queue can hold the row back
            device.fail_ips = {}
            device._errors.clear()
            before_rows, calls = rows(), len(device.calls)
            for kind, advance in later:
                if kind == "restart":
                    orchestrators.append(PushOrchestrator(db))
                    orchestrators[-1].reset_in_progress()
                else:
                    poll(advance)
            assert device.calls[calls:] == []
            assert rows() == before_rows

            # New work for the device does not bring the terminal row with it
            rules.process_block([OTHER], "analyst")
            poll(advance=3600)
            assert device.calls[calls:] == [("add", [OTHER])]
            assert rows()[:len(before_rows)] == before_rows
        finally:
            for orchestrator in orchestrators:
                orchestrator._pool.shutdown(wait=False)
