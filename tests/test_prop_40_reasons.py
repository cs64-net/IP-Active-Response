"""Property 40: Failure reasons and resolution.

**Validates: Requirements 21.1, 21.2, 21.3**

The rules engine, orchestrator and cancel run unchanged on fake devices whose
error texts carry credentials. After every event each active failed item must
hold the latest reason reported for it, and still be needed.
"""

from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st

from clients.errors import DeviceError
from database import get_db
from engine_fakes import FakeFleet, add_device, query
from engine_model import temp_db
from routes import operation_routes
from services.push_orchestrator import PushOrchestrator
from services.rules_engine import _UNFINISHED, RulesEngine

SECRET = "hunter2-secret"
IPS = ("203.0.113.5/32", "203.0.113.6/32", "2001:db8::5/128")


def reason(number):
    """An error text with credentials, and how it must be stored."""
    return (f"error {number}: login {SECRET} password=swordfish{number}",
            f"error {number}: login *** password=***")


ips = st.lists(st.sampled_from(IPS), min_size=1, max_size=3, unique=True)
device = st.integers(0, 1)
step = st.one_of(
    st.tuples(st.sampled_from(("block", "unblock")), ips),
    st.tuples(st.just("reject"), device, ips),
    st.tuples(st.just("raise"), device,
              st.sampled_from(("rejected", "timeout", "auth", "config"))),
    st.tuples(st.just("heal"), device),
    st.tuples(st.just("dispatch"), device),
    st.tuples(st.just("dispatch"), device),
    st.tuples(st.just("decommission"), device),
    st.tuples(st.just("cancel"), st.integers(0, 7)),
)


# Feature: engine-scale-review, Property 40: Failure reasons and resolution
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(max_attempts=st.sampled_from((1, 3)), events=st.lists(step, max_size=20))
# A removal fails during a decommission, which is then cancelled
@example(max_attempts=3, events=[
    ("block", [IPS[0]]), ("dispatch", 0), ("dispatch", 1), ("reject", 0, [IPS[0]]),
    ("decommission", 0), ("dispatch", 0), ("cancel", 0)])
def test_prop_40_failure_reasons_and_resolution(max_attempts, events):
    """**Validates: Requirements 21.1, 21.2, 21.3**"""
    with temp_db() as (db, monkeypatch):
        fleet = FakeFleet().install(monkeypatch)
        with get_db(db) as conn:
            conn.execute("UPDATE app_settings SET max_retry_attempts = ?", (max_attempts,))
        ids = [add_device(db, "cisco_ios", ssh_password=SECRET) for _ in range(2)]
        rules, orchestrator = RulesEngine(db), PushOrchestrator(db)
        orchestrator._pool.shutdown(wait=False)

        expected = {}    # (device, action, ip) -> reason as it must be stored
        succeeded = set()  # keys whose latest call succeeded
        refused = {}     # device -> reason of its last refused login
        number = [0]
        sent_now = set()  # keys the current dispatch has sent

        def watch(device_id):
            fake = fleet.device(device_id)
            real = fake.apply

            def apply(action, sent):
                keys = {ip: (device_id, action, ip) for ip in sent}
                sent_now.update(keys.values())
                try:
                    result = real(action, sent)
                except DeviceError as error:
                    stored = str(error).replace(SECRET, "***").split(" password=")[0]
                    stored += " password=***"
                    for key in keys.values():
                        expected[key] = stored
                        succeeded.discard(key)
                    if error.kind == "auth":
                        refused[device_id] = stored
                    raise
                for item in result["failed"]:
                    expected[keys[item["ip"]]] = (
                        item["error"].split(" password=")[0].replace(SECRET, "***")
                        + " password=***")
                    succeeded.discard(keys[item["ip"]])
                succeeded.update(keys[ip] for ip in result["success"] + result["skipped"])
                return result

            monkeypatch.setattr(fake, "apply", apply)

        for device_id in ids:
            watch(device_id)

        def dispatch(device_id):
            with get_db(db) as conn:
                conn.execute("UPDATE operation_queue SET next_retry_at = "
                             "'2000-01-01 00:00:00' WHERE next_retry_at IS NOT NULL")
            rows = query(db, f"""SELECT action, COALESCE(pending_ips, ip_addresses) AS ips
                FROM operation_queue WHERE device_id = ? AND {_UNFINISHED}""", (device_id,))
            refused.pop(device_id, None)
            sent_now.clear()
            orchestrator.dispatch_batch(device_id)
            if device_id in refused:  # the rows after it fail with it, unsent
                for row in rows:
                    for ip in IPS:
                        if f'"{ip}"' in row["ips"]:
                            key = (device_id, row["action"], ip)
                            if key not in sent_now:  # a sent one has its own
                                expected[key] = refused[device_id]

        def check(event):
            listed = {r["ip_address"] for r in query(
                db, "SELECT ip_address FROM block_entries")}
            leaving = {r["id"] for r in query(
                db, "SELECT id FROM managed_devices WHERE decommissioning = 1")}
            for item in query(db, "SELECT * FROM failed_items"):
                assert SECRET not in (item["message"] or "")
                assert "swordfish" not in (item["message"] or "")
                if item["resolved_at"] or item["kind"] == "cancelled":
                    continue
                key = (item["device_id"], item["action"], item["ip"])
                assert key not in succeeded, f"{event}: {key} succeeded and is unresolved"
                assert item["message"] == expected[key], f"{event}: stale reason of {key}"
                if item["action"] == "add":
                    assert item["ip"] in listed, f"{event}: {key} is not needed"
                else:
                    assert item["ip"] not in listed or item["device_id"] in leaving, (
                        f"{event}: {key} is not needed")
            for table, column in (("operation_queue", "error_message"),
                                  ("operation_queue", "ip_errors"),
                                  ("push_statuses", "error_message"),
                                  ("audit_log", "details")):
                for row in query(db, f"SELECT {column} AS text FROM {table}"):
                    assert SECRET not in (row["text"] or ""), (event, table, column)

        for event in events:
            kind, args = event[0], event[1:]
            existing = {r["id"] for r in query(db, "SELECT id FROM managed_devices")}
            if kind == "block":
                rules.process_block(args[0], "u", skip_invalid=True)
                # An earlier success says nothing about a new block
                succeeded = {k for k in succeeded if k[2] not in args[0]}
            elif kind == "unblock":
                rules.process_unblock(args[0], "u")
                succeeded = {k for k in succeeded if k[2] not in args[0]}
            elif kind == "cancel":
                with get_db(db) as conn:
                    rows = operation_routes._unfinished_rows(conn)
                    if rows:
                        operation_routes._cancel(conn, [rows[args[0] % len(rows)]])
            elif ids[args[0]] not in existing:
                continue
            elif kind == "reject":
                number[0] += 1
                fleet.device(ids[args[0]]).fail_ips.update(
                    dict.fromkeys(args[1], reason(number[0])[0]))
            elif kind == "raise":
                number[0] += 1
                fleet.device(ids[args[0]]).raise_next(
                    DeviceError(args[1], reason(number[0])[0]))
            elif kind == "heal":
                fleet.device(ids[args[0]]).fail_ips.clear()
            elif kind == "dispatch":
                dispatch(ids[args[0]])
            else:
                rules.decommission_device(ids[args[0]], cleanup=True)
            check(event)
