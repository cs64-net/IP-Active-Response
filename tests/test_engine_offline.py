"""Unreachable devices in dispatch and the queue (task 24.1)."""

import pytest

from clients.errors import DeviceError
from database import get_db
from services import op_queue, pending_work, push_orchestrator
from services.push_orchestrator import PushOrchestrator
from services.rules_engine import RulesEngine
from tests.engine_fakes import FakeDeviceClient, FakeFleet, add_device, make_db, query

A, B = "203.0.113.1/32", "203.0.113.2/32"


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


@pytest.fixture
def fleet(monkeypatch):
    return FakeFleet().install(monkeypatch)


def dispatch(db, device_id):
    orchestrator = PushOrchestrator(db)
    orchestrator.reset_in_progress()
    return orchestrator.dispatch_batch(device_id)


def down(**confirmed):
    return DeviceError("unreachable", "connection refused", **confirmed)


def rows(db):
    return query(db, "SELECT * FROM operation_queue ORDER BY id")


def device(db, device_id):
    return query(db, "SELECT * FROM managed_devices WHERE id = ?", (device_id,))[0]


def statuses(db):
    return {r["ip_address"]: r["status"] for r in query(
        db, "SELECT b.ip_address, p.status FROM push_statuses p "
            "JOIN block_entries b ON b.id = p.block_entry_id")}


def assert_offline_without_cost(db, device_id):
    assert device(db, device_id)["status"] == "offline"
    for row in rows(db):
        assert (row["status"], row["failure_kind"], row["error_message"],
                row["attempt_count"]) == ("cancelled", "offline", "device offline", 0)
    assert query(db, "SELECT * FROM failed_items") == []


def test_e37_unreachable_call_uses_no_attempt_and_takes_the_device_offline(db, fleet):
    device_id = add_device(db)
    engine = RulesEngine(db)
    engine.process_block([A], "tester")
    engine.process_block([B], "tester")
    fleet.device(device_id).raise_next(down())

    dispatch(db, device_id)

    assert_offline_without_cost(db, device_id)
    assert len(fleet.device(device_id).calls) == 1  # the second row is not sent
    assert statuses(db) == {A: "pending", B: "pending"}
    assert [r["action"] for r in query(
        db, "SELECT action FROM audit_log WHERE event_type = 'push'")] == ["push add failed"]


def test_e37_ips_confirmed_before_the_failure_are_checkpointed(db, fleet):
    device_id = add_device(db)
    RulesEngine(db).process_block([A, B], "tester")
    fleet.device(device_id).raise_next(down(success=[A]))

    dispatch(db, device_id)

    assert_offline_without_cost(db, device_id)
    assert statuses(db) == {A: "success", B: "pending"}
    assert rows(db)[0]["remaining_count"] == 1
    with get_db(db) as conn:
        assert pending_work.pending_adds(conn, device_id) == [B]


@pytest.mark.parametrize("columns", [{"status": "offline"},
                                     {"status": "online", "recovery_pending": 1}])
def test_e38_no_row_for_an_offline_or_recovering_device_unless_forced(db, fleet, columns):
    device_id = add_device(db, **columns)
    engine = RulesEngine(db)

    engine.process_block([A], "tester")

    assert rows(db) == []
    assert statuses(db) == {A: "pending"}
    with get_db(db) as conn:
        forced = op_queue.enqueue(conn, device_id, "add", [A], "recovery", "op", force=True)
    assert [r["id"] for r in rows(db)] == forced and len(forced) == 1

    with get_db(db) as conn:
        conn.execute("DELETE FROM operation_queue")
    engine.process_unblock([A], "tester")
    assert rows(db) == []


@pytest.mark.parametrize("error", [DeviceError("auth", "refused"),
                                   DeviceError("timeout", "timed out"), None])
def test_any_response_reaches_the_device(db, fleet, error):
    device_id = add_device(db, status="unknown", release_delay=60)
    RulesEngine(db).process_block([A], "tester")
    if error:
        fleet.device(device_id).raise_next(error)

    dispatch(db, device_id)

    state = device(db, device_id)
    assert (state["status"], state["release_delay"]) == ("online", 0)
    assert state["last_attempt_at"]


def test_unclassified_error_is_not_counted_as_a_response(db, fleet):
    device_id = add_device(db, status="unknown")
    RulesEngine(db).process_block([A], "tester")
    fleet.device(device_id).raise_next(RuntimeError("client bug"))

    dispatch(db, device_id)

    assert device(db, device_id)["status"] == "unknown"


def test_e40_new_unreachable_device_keeps_its_initial_sync_as_pending_work(db, fleet):
    engine = RulesEngine(db)
    engine.process_block([A, B], "tester")
    device_id = add_device(db, status="unknown")
    engine.onboard_device(device_id)
    fleet.device(device_id).raise_next(down())

    dispatch(db, device_id)

    assert_offline_without_cost(db, device_id)
    # A restart keeps the state, and neither Sync nor a new poll queues anything
    dispatch(db, device_id)
    engine.onboard_device(device_id)
    assert len(rows(db)) == 1 and len(fleet.device(device_id).calls) == 1
    assert device(db, device_id)["offline_since"]
    with get_db(db) as conn:
        assert pending_work.pending_adds(conn, device_id) == [A, B]


def test_e37_unreachable_route_tagging_takes_the_device_offline(db, fleet, monkeypatch):
    class Untaggable(FakeDeviceClient):
        def tag_routes(self, ips):
            raise down()

    monkeypatch.setitem(push_orchestrator.CLIENT_REGISTRY, "linux",
                        lambda d: Untaggable(fleet.device(d["id"])))
    device_id = add_device(db)
    RulesEngine(db).process_block([A], "tester")
    with get_db(db) as conn:
        conn.execute("INSERT INTO linux_tag_backlog (device_id, ip_address) VALUES (?, ?)",
                     (device_id, B))

    dispatch(db, device_id)

    assert_offline_without_cost(db, device_id)
    assert fleet.device(device_id).calls == []
    assert [r["ip_address"] for r in query(db, "SELECT * FROM linux_tag_backlog")] == [B]
