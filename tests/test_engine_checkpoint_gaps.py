"""Regression tests for the gaps found before the final checkpoint (task 18)."""
import pytest

from clients.errors import DeviceError
from conftest import login
from database import get_db
from engine_fakes import FakeFleet, add_device, make_db, query
from services import rules_engine
from services.blocklist_service import BlocklistService
from services.feed_manager import FeedManager
from services.queue_processor import QueueProcessor
from services.reconciliation_engine import ReconciliationEngine
from services.rules_engine import RulesEngine

A, B = "203.0.113.1/32", "203.0.113.2/32"


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


@pytest.fixture
def feeds(db):
    with get_db(db) as conn:
        conn.execute("INSERT INTO feeds (id, name, url) VALUES (1, 'f', 'https://f.invalid/')")
        conn.execute("INSERT INTO dns_block_entries (id, domain, dns_server) "
                     "VALUES (1, 'x.invalid', '192.0.2.53')")
    return FeedManager(db_path=db).diff_sync_engine


def sync(engine, *ips):
    return engine.apply_diff(1, "f", engine.compute_diff(1, set(ips)))


def listed(db):
    return {r["ip_address"] for r in query(db, "SELECT ip_address FROM block_entries")}


def dns_reference(db, ip=A):
    with get_db(db) as conn:
        conn.execute("INSERT INTO dns_resolved_ips (dns_block_entry_id, ip_address) "
                     "VALUES (1, ?)", (ip,))


def test_manual_block_of_a_feed_ip_holds_it_after_the_feed_drops_it(db, feeds):
    sync(feeds, A, B)
    engine = RulesEngine(db)

    result = engine.process_block([A], "admin")
    assert (result["errors"], result["ips_added"], result["ips_held"]) == ([], [], [A])
    sync(feeds)
    assert listed(db) == {A}
    # Now it is a manual entry, and a second block is a duplicate as before
    assert "already in the blocklist" in engine.process_block([A], "admin")["errors"][0]


def test_manual_hold_is_not_recorded_by_a_rejected_batch(db, feeds):
    sync(feeds, A)
    assert RulesEngine(db).process_block([A, "not-an-ip"], "admin")["errors"]
    sync(feeds)
    assert listed(db) == set()


def test_source_added_before_the_removal_transaction_keeps_the_block(db, feeds, monkeypatch):
    sync(feeds, A)
    real = feeds.rules_engine.process_unblock

    def late(*args, **kwargs):  # after the feed's own ownership check
        dns_reference(db)
        return real(*args, **kwargs)

    monkeypatch.setattr(feeds.rules_engine, "process_unblock", late)
    result = sync(feeds)

    assert listed(db) == {A} and result.ips_removed == 0
    assert query(db, "SELECT * FROM feed_entries") == []


def test_reference_of_an_added_ip_commits_with_the_block(db, feeds, monkeypatch):
    RulesEngine(db).process_block([A], "dns:x.invalid")
    dns_reference(db)
    real = feeds.rules_engine.process_block

    def then_dns_drops_it(*args, **kwargs):
        result = real(*args, **kwargs)
        RulesEngine(db).process_unblock([A], "dns:x.invalid", releasing=("dns", 1))
        return result

    monkeypatch.setattr(feeds.rules_engine, "process_block", then_dns_drops_it)
    sync(feeds, A)

    assert listed(db) == {A}


def test_cleanup_keeps_rows_behind_an_active_excluding_failure(db):
    device_id = add_device(db)
    old = "2000-01-01 00:00:00"
    items = {  # operation -> (kind, resolved_at, dismissed_at)
        "auth": ("auth", None, None), "cancelled": ("cancelled", None, None),
        "resolved": ("auth", old, None), "dismissed": ("config", None, old),
        "rejected": ("rejected", None, None)}
    with get_db(db) as conn:
        for number, (name, (kind, resolved, dismissed)) in enumerate(items.items()):
            conn.execute(
                "INSERT INTO operation_queue (operation_id, device_id, action, ip_addresses,"
                " status, completed_at) VALUES (?, ?, 'add', '[]', 'failed', ?)",
                (name, device_id, old))
            conn.execute(
                "INSERT INTO failed_items (device_id, ip, action, kind, operation_id,"
                " failed_at, resolved_at, dismissed_at) VALUES (?, ?, 'add', ?, ?, ?, ?, ?)",
                (device_id, f"203.0.113.{number}/32", kind, name, old, resolved, dismissed))

    rules_engine.cleanup_audit_log(db)

    assert {r["operation_id"] for r in query(db, "SELECT operation_id FROM operation_queue")} == {
        "auth", "cancelled"}


def test_sweep_resolves_an_exhausted_add_found_on_the_device(db, monkeypatch):
    fleet = FakeFleet().install(monkeypatch)
    with get_db(db) as conn:
        conn.execute("UPDATE app_settings SET max_retry_attempts = 1")
    device_id = add_device(db, "linux")
    RulesEngine(db).process_block([A], "tester")
    fleet.device(device_id).raise_next(DeviceError("timeout", "no confirmation"))
    processor = QueueProcessor(db)
    processor.poll()
    assert processor.orchestrator.wait_idle(10)
    processor.orchestrator._pool.shutdown()
    assert query(db, "SELECT resolved_at FROM failed_items") == [{"resolved_at": None}]

    # The device had applied it after all
    monkeypatch.setattr(ReconciliationEngine, "get_actual_state", lambda self, device: {A})
    ReconciliationEngine(db).run_reconciliation()

    assert query(db, "SELECT resolved_at IS NULL AS active FROM failed_items") == [{"active": 0}]
    assert query(db, "SELECT status, error_message FROM push_statuses") == [
        {"status": "success", "error_message": None}]
    assert query(db, "SELECT 1 FROM audit_log WHERE action = 'failures resolved'")


@pytest.mark.parametrize("value", ["::ffff:127.0.0.1", "::ffff:127.255.0.0/112"])
def test_ipv4_mapped_loopback_is_rejected(db, value):
    result = BlocklistService(db).add_ips_bulk([value], "admin")
    assert result["added"] == [] and "protected range" in result["errors"][0]


@pytest.fixture
def web(client, tmp_path, monkeypatch):
    client.csrf = login(client)  # in the app's database, before the test one replaces it
    with client.session_transaction() as session:
        session.pop("must_change_password", None)
    client.db = make_db(tmp_path, monkeypatch)
    return client


def post(web, url, body):
    return web.post(url, json=body, headers={"X-CSRF-Token": web.csrf}).get_json()


def test_unblocking_an_ip_that_is_not_blocked_says_so(web):
    data = post(web, "/blocklist/remove/198.51.100.9", {})
    assert data["success"] and "not in the blocklist" in data["message"]


def test_blocking_a_feed_ip_by_hand_reports_the_hold(web):
    RulesEngine(web.db).process_block([A], "feed:f")
    data = post(web, "/blocklist/add", {"ip_address": A})
    assert data["success"] and "stays blocked until you unblock it" in data["message"]


def devices(db, count):
    return [add_device(db, friendly_name=f"edge-{n:03}") for n in range(count)]


def cards(page):
    return page.count('class="card device-card"')


def test_device_cards_are_paged_and_searched_above_the_threshold(web):
    ids = devices(web.db, 30)
    page = web.get("/devices").get_data(as_text=True)
    assert cards(page) == 24 and 'id="cardSearch"' in page
    second = web.get("/devices?page=2").get_data(as_text=True)
    assert cards(second) == 6
    found = web.get("/devices?search=EDGE-029").get_data(as_text=True)
    assert cards(found) == 1
    assert f'id="editModal{ids[29]}"' in found and f'id="removeModal{ids[29]}"' in found
    assert cards(web.get("/devices?search=nothing").get_data(as_text=True)) == 0
    assert web.get("/api/dashboard").get_json()["summary_threshold"] == 20


def test_device_cards_are_unchanged_at_the_threshold(web):
    devices(web.db, 20)
    page = web.get("/devices?search=edge-001&page=2").get_data(as_text=True)
    assert cards(page) == 20 and 'id="cardSearch"' not in page
