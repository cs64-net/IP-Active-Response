"""Compatibility with commit a5c30ed: response shapes, audit strings and schema migration.

Everything here passes on a5c30ed. Response checks allow new JSON keys and audit
checks allow new entries, but nothing that existed before may change.

**Validates: Requirements 2.4, 2.5, 11.7**
"""

import hashlib
import socket
import sqlite3
from pathlib import Path

import pytest
from apscheduler.schedulers.background import BackgroundScheduler

import app as app_module
from auth import hash_password
from conftest import PASSWORD, login
from database import get_db, init_db
from engine_fakes import FakeFleet, add_device, make_db, query
from routes import (auth_routes, dns_block_routes, feed_routes, geo_routes,
                    honeypot_routes)
from routes.geo_data import COUNTRIES
from services.dns_block_manager import DNSBlockManager
from services.feed_manager import FeedManager
from services.feed_parser import FeedParser
from services.feed_types import FeedFetchError, FeedParseResult
from services.honeypot_manager import HoneypotManager
from services.push_orchestrator import PushOrchestrator
from services.reconciliation_engine import ReconciliationEngine
from services.rules_engine import RulesEngine
from services.status_monitor import StatusMonitor

API_KEY = "placeholder-compat-key"
API = {"X-API-Key": API_KEY}
IP = "203.0.113.5/32"
IP2 = "203.0.113.6/32"
SCHEMA_A5C30ED = Path(__file__).parent / "fixtures" / "schema_a5c30ed.sql"

OPTIONAL_STR = (str, type(None))


@pytest.fixture
def env(tmp_path, monkeypatch):
    """A temporary database with fake devices; no network and no schedulers."""
    db_path = make_db(tmp_path, monkeypatch)
    monkeypatch.setenv("DATABASE_PATH", db_path)
    fleet = FakeFleet().install(monkeypatch)

    def no_network(*args, **kwargs):
        raise AssertionError("compatibility tests must not open network connections")

    monkeypatch.setattr(socket.socket, "connect", no_network)
    monkeypatch.setattr(BackgroundScheduler, "start", lambda self, *a, **k: None)
    return db_path, fleet


@pytest.fixture
def web(env, monkeypatch):
    """The application, with a logged-in browser client and an API key."""
    db_path, fleet = env
    # Restore the module globals afterwards: other tests may hold a running app
    for name in ("_status_monitor", "_queue_processor",
                 "_reconciliation_scheduler", "_alert_forwarder"):
        monkeypatch.setattr(app_module, name, None)
    for module, name in ((feed_routes, "_feed_scheduler"), (geo_routes, "_feed_scheduler"),
                         (dns_block_routes, "_dns_block_scheduler"),
                         (honeypot_routes, "_honeypot_manager"),
                         (honeypot_routes, "_alert_forwarder")):
        monkeypatch.setattr(module, name, getattr(module, name))

    application = app_module.create_app()
    with get_db(db_path) as conn:
        conn.execute(
            "INSERT INTO users (username, password_hash, role) VALUES ('analyst', ?, 'admin')",
            (hash_password(PASSWORD),),
        )
        conn.execute(
            "INSERT INTO api_keys (name, key_hash, key_prefix, created_by, permissions, expires_at) "
            "VALUES ('compat', ?, 'placeh...', 'tester', 'view,add_ips,delete_ips', '9999-12-31 00:00:00')",
            (hashlib.sha256(API_KEY.encode()).hexdigest(),),
        )
    auth_routes._login_limiter._attempts.clear()
    client = application.test_client()
    client.environ_base["HTTP_X_CSRF_TOKEN"] = login(client)
    yield application, client, db_path, fleet
    app_module._alert_forwarder.shutdown()  # the only thread that was started


def run_queue(db_path):
    """Run one poll and wait for the dispatch to finish."""
    orchestrator = PushOrchestrator(db_path)
    orchestrator.process_pending_operations()
    wait_idle = getattr(orchestrator, "wait_idle", None)  # once dispatch is asynchronous
    if wait_idle:
        wait_idle(10)


def assert_shape(value, shape, path="$"):
    """Check types. Dicts may have extra keys; ``[item]`` means a non-empty list."""
    if isinstance(shape, dict):
        assert isinstance(value, dict), f"{path}: {value!r} is not an object"
        missing = shape.keys() - value.keys()
        assert not missing, f"{path}: missing keys {sorted(missing)}"
        for key, expected in shape.items():
            assert_shape(value[key], expected, f"{path}.{key}")
    elif isinstance(shape, list):
        assert isinstance(value, list) and value, f"{path}: {value!r} is not a non-empty list"
        for index, item in enumerate(value):
            assert_shape(item, shape[0], f"{path}[{index}]")
    else:
        types = shape if isinstance(shape, tuple) else (shape,)
        assert type(value) in types, f"{path}: {value!r} has type {type(value).__name__}"


def check(response, status, shape):
    assert response.status_code == status, response.get_data(as_text=True)
    data = response.get_json()
    assert_shape(data, shape)
    if "success" in shape:
        assert data["success"] is (status == 200)
    return data


# ── API response shapes ──────────────────────────────────────────────────

ERROR = {"success": bool, "message": str}
BLOCKED = {"success": bool, "message": str, "operation_id": str}


def test_browser_block_and_unblock_responses(web):
    _, client, db_path, _ = web
    add_device(db_path)

    check(client.post("/blocklist/add", json={"ip_address": IP}), 200, BLOCKED)
    check(client.post("/blocklist/add", json={"ip_address": IP}), 400, ERROR)
    check(client.post("/blocklist/add", json={"ip_address": "bad"}), 400, ERROR)
    check(client.post(f"/blocklist/remove/{IP}", json={}), 200, BLOCKED)
    check(client.post("/blocklist/remove/bad", json={}), 400, ERROR)

    bulk = {**BLOCKED, "ips_added": [str]}
    check(client.post("/blocklist/add-bulk", json={"ip_addresses": [IP, IP2]}), 200, bulk)
    check(client.post("/blocklist/add-bulk", json={"ip_addresses": ["bad"]}), 400,
          {**BLOCKED, "errors": [str]})
    check(client.post("/blocklist/add-bulk", json={"ip_addresses": []}), 400, ERROR)

    check(client.post("/blocklist/remove-bulk", json={"ip_addresses": [IP, IP2]}), 200,
          {**BLOCKED, "ips_removed": [str]})
    check(client.post("/blocklist/remove-bulk", json={"ip_addresses": ["bad"]}), 400,
          {**BLOCKED, "errors": [str]})
    check(client.post("/blocklist/remove-bulk", json={"ip_addresses": []}), 400, ERROR)


def test_external_api_block_and_unblock_responses(web):
    application, _, db_path, _ = web
    add_device(db_path)
    client = application.test_client()

    def post(path, body, headers=API):
        return client.post(f"/api/v1/{path}", json=body, headers=headers)

    check(post("block", {"ip": IP}), 200, BLOCKED)
    check(post("block", {"ip": IP}), 400, ERROR)
    check(post("block", {}), 400, ERROR)
    check(post("block/bulk", {"ips": [IP2]}), 200, {**BLOCKED, "ips_added": [str]})
    check(post("block/bulk", {"ips": ["bad"]}), 400, {**BLOCKED, "ips_added": list})
    check(post("block/bulk", {"ips": []}), 400, ERROR)
    check(post("unblock", {"ip": IP}), 200, BLOCKED)
    check(post("unblock", {"ip": "bad"}), 400, ERROR)
    check(post("unblock", {}), 400, ERROR)
    for path in ("block", "block/bulk", "unblock"):
        check(post(path, {"ip": IP}, headers={}), 401, ERROR)
        check(post(path, {"ip": IP}, headers={"X-API-Key": "wrong"}), 401, ERROR)


OPERATION_STATUS = {
    "success": bool,
    "operation_id": str,
    "status": str,
    "devices": [{
        "device_id": int,
        "action": str,
        "status": str,
        "ip_addresses": [str],
        "error_message": OPTIONAL_STR,
        "push_statuses": list,
    }],
}
OPERATIONS = {
    "operations": [{
        "id": int,
        "operation_id": str,
        "device_hostname": str,
        "device_id": int,
        "action": str,
        "ip_addresses": [str],
        "status": str,
        "attempt_count": int,
        "created_at": str,
        "started_at": OPTIONAL_STR,
        "completed_at": OPTIONAL_STR,
        "error_message": OPTIONAL_STR,
    }],
    "summary": {name: int for name in
                ("pending", "in_progress", "completed", "failed", "cancelled")},
}


def test_operation_status_responses(web):
    _, client, db_path, fleet = web
    fleet.device(add_device(db_path)).fail_ips[IP2] = "rejected by device"
    operation_id = client.post(
        "/blocklist/add-bulk", json={"ip_addresses": [IP, IP2]}).get_json()["operation_id"]
    url = f"/api/operations/{operation_id}"

    for expected in ("pending", "failed"):
        data = check(client.get(url), 200, OPERATION_STATUS)
        assert data["status"] == data["devices"][0]["status"] == expected
        assert_shape(data["devices"][0]["push_statuses"],
                     [{"status": str, "error_message": OPTIONAL_STR}])
        run_queue(db_path)

    check(client.get("/api/operations/unknown"), 404, ERROR)


def test_operations_list_and_cancel_responses(web):
    _, client, db_path, _ = web
    add_device(db_path)
    client.post("/blocklist/add", json={"ip_address": IP})
    run_queue(db_path)
    client.post("/blocklist/add", json={"ip_address": IP2})

    data = check(client.get("/api/operations"), 200, OPERATIONS)
    assert [op["status"] for op in data["operations"]] == ["pending", "completed"]
    completed, pending = (data["operations"][1]["id"], data["operations"][0]["id"])
    filtered = check(client.get("/api/operations?status=completed"), 200, OPERATIONS)
    assert [op["id"] for op in filtered["operations"]] == [completed]

    check(client.post(f"/api/operations/{completed}/cancel"), 400, ERROR)
    check(client.post("/api/operations/999999/cancel"), 404, ERROR)
    check(client.post(f"/api/operations/{pending}/cancel"), 200, ERROR)
    check(client.post("/api/operations/cancel-all"), 200, ERROR)


def test_dashboard_responses(web, monkeypatch):
    _, client, db_path, fleet = web
    fleet.device(add_device(db_path)).fail_ips[IP2] = "rejected by device"
    client.post("/blocklist/add-bulk", json={"ip_addresses": [IP, IP2]})
    run_queue(db_path)
    with get_db(db_path) as conn:
        feed_id = conn.execute(
            "INSERT INTO feeds (name, url) VALUES ('list', 'https://feed.invalid/l')").lastrowid
        conn.execute("INSERT INTO feed_entries (feed_id, ip_address) VALUES (?, ?)",
                     (feed_id, IP))

    data = check(client.get("/api/dashboard"), 200, {
        "total_blocked": int,
        "total_devices": int,
        "online_count": int,
        "offline_count": int,
        "devices": [{
            "id": int, "hostname": str, "device_type": str, "block_method": str,
            "status": str, "friendly_name": str, "synced_count": int,
            "total_blocked": int,
        }],
        "total": int, "page": int, "page_size": int, "pages": int,
        "items": [{
            "ip_address": str, "added_by": str, "added_at": str, "note": str,
            "feed_sources": list,
            "push_status": {"badges": [{
                "hostname": str, "friendly_name": str, "device_type": str,
                "status": str, "error_message": OPTIONAL_STR,
            }]},
        }],
    })
    assert {e["ip_address"]: e["feed_sources"] for e in data["items"]} == {
        IP: ["list"], IP2: []}

    monkeypatch.setattr(StatusMonitor, "check_device", lambda self, device: "online")
    check(client.post("/dashboard/refresh-all"), 200,
          {"success": bool, "message": str, "online": int, "offline": int})
    check(client.post("/api/dashboard/clear-stats"), 200, {"success": bool})


def test_honeypot_dashboard_responses(web):
    _, client, db_path, _ = web
    add_device(db_path)
    manager = HoneypotManager(db_path=db_path)
    instance = manager.register_instance("trap", "192.0.2.10", ["ssh"])
    manager.process_alert(instance["id"], IP, "ssh", "2024-01-01 00:00:00", "{}")

    # Session list routes return pages (Requirement 2.4 exception)
    paged = {"total": int, "page": int, "page_size": int, "pages": int}
    check(client.get("/api/dashboard/honeypot"), 200, {**paged, "blocked_total": int, "items": [{
        "ip_address": str, "honeypots": [str], "services": [str],
        "lateral_movement": bool, "port_scanner": bool, "hits": int,
        "first_seen": str, "last_seen": str, "detail": str, "blocked": bool,
        "push_status": {"badges": [{
            "hostname": str, "friendly_name": str, "device_type": str,
            "status": str, "error_message": OPTIONAL_STR, "note": str,
        }]},
    }]})
    check(client.get("/api/dashboard/honeypot-alerts"), 200, {
        **paged,
        "items": [{
            "id": int, "attacker_ip": str, "service_name": str, "instance_id": int,
            "instance_name": str, "alert_timestamp": str, "received_at": str,
            "status": str, "raw_payload": OPTIONAL_STR,
        }],
    })


# ── Audit event types and actions ────────────────────────────────────────

def assert_audited(db_path, *expected):
    found = {(row["event_type"], row["action"])
             for row in query(db_path, "SELECT event_type, action FROM audit_log")}
    missing = set(expected) - found
    assert not missing, f"missing {sorted(missing)}; found {sorted(found)}"


@pytest.mark.parametrize("failing, outcome", [
    ((), "completed"),
    ((IP2,), "partial"),
    ((IP, IP2), "failed"),
])
def test_audit_block_push_and_unblock(env, failing, outcome):
    db_path, fleet = env
    device = fleet.device(add_device(db_path))
    device.fail_ips.update({ip: "rejected by device" for ip in failing})
    engine = RulesEngine(db_path=db_path)

    engine.process_block([IP, IP2], "tester")
    run_queue(db_path)
    engine.process_unblock([IP, IP2], "tester")
    run_queue(db_path)

    assert_audited(db_path,
                   ("block", "block requested"), ("push", f"push add {outcome}"),
                   ("unblock", "unblock requested"), ("push", f"push remove {outcome}"))


def test_audit_onboarding_and_device_removal(web):
    _, client, db_path, _ = web
    engine = RulesEngine(db_path=db_path)
    engine.process_block([IP], "tester")
    cleaned, dropped = add_device(db_path), add_device(db_path, hostname="other.invalid")
    engine.onboard_device(cleaned)
    run_queue(db_path)

    for device_id, cleanup in ((cleaned, True), (dropped, False)):
        check(client.post(f"/devices/remove/{device_id}", json={"cleanup": cleanup}),
              200, BLOCKED)
    run_queue(db_path)

    assert query(db_path, "SELECT id FROM managed_devices") == []
    # The last three are written after the device row is gone (E-58)
    assert_audited(db_path,
                   ("device_add", "device onboarded"),
                   ("device_remove", "device decommissioned"),
                   ("device_remove", "device removed immediately"),
                   ("device_remove", "device deleted after cleanup"),
                   ("push", "push remove completed"))


def test_audit_reconciliation(env, monkeypatch):
    db_path, _ = env
    RulesEngine(db_path=db_path).process_block([IP], "tester")
    add_device(db_path)
    monkeypatch.setattr(ReconciliationEngine, "get_actual_state", lambda self, device: set())

    ReconciliationEngine(db_path=db_path).run_reconciliation()

    assert_audited(db_path, ("reconciliation", "drift detected"),
                   ("reconciliation", "reconciliation completed"))


def fake_feed(monkeypatch, *ips):
    """Make every feed fetch return *ips*; none makes the fetch fail."""
    def fetch(self, url):
        if not ips:
            raise FeedFetchError("unavailable")
        return FeedParseResult(ip_set=set(ips), raw_line_count=len(ips), valid_count=len(ips))

    monkeypatch.setattr(FeedParser, "fetch_and_parse", fetch)


def test_audit_feeds(env, monkeypatch):
    db_path, _ = env
    add_device(db_path)
    manager = FeedManager(db_path=db_path)
    fake_feed(monkeypatch, IP, IP2)
    feed_id = manager.create_feed("list", "https://feed.invalid/list", 3600)["id"]
    manager.refresh_feed(feed_id)
    fake_feed(monkeypatch, IP)
    manager.refresh_feed(feed_id)  # drops IP2
    fake_feed(monkeypatch)
    manager.refresh_feed(feed_id, trigger="scheduled")
    manager.toggle_feed(feed_id, False)
    manager.delete_feed(feed_id)

    assert_audited(db_path,
                   ("feed_management", "Feed 'list' created"),
                   ("feed_refresh", "Feed 'list' refreshed (manual)"),
                   ("feed_refresh", "Feed 'list' refresh failed (scheduled)"),
                   ("feed_management", f"Feed id={feed_id} disabled"),
                   ("feed_management", "Feed 'list' deleted"),
                   ("block", "block requested"),
                   ("unblock", "unblock requested"))


def test_audit_geo_blocking(web, monkeypatch):
    _, client, db_path, _ = web
    fake_feed(monkeypatch, IP)
    body = {"country_code": next(iter(COUNTRIES))}

    check(client.post("/geo-blocks/enable", json=body), 200, ERROR)
    check(client.post("/geo-blocks/disable", json=body), 200, ERROR)

    assert_audited(db_path, ("geo_blocking", "enabled"), ("geo_blocking", "disabled"),
                   ("block", "block requested"), ("unblock", "unblock requested"))


def test_audit_dns_blocking(env, monkeypatch):
    db_path, _ = env
    add_device(db_path)
    answers = ["203.0.113.5"]

    def dig(self, domain, dns_server, record_type="A"):
        return "\n".join(answers) if record_type == "A" else ""

    monkeypatch.setattr(DNSBlockManager, "_execute_dig", dig)
    manager = DNSBlockManager(db_path=db_path)
    name = "blocked.example.com"
    entry_id = manager.create_entry(name, "192.0.2.53", 300, stale_cleanup=True)["id"]
    answers.clear()
    manager.refresh_entry(entry_id)  # no answer after a previous one: a failure
    manager.toggle_entry(entry_id, False)
    manager.delete_entry(entry_id)

    assert_audited(db_path,
                   ("dns_block_management", f"DNS block entry '{name}' created"),
                   ("dns_refresh", f"DNS refresh completed for '{name}' (initial)"),
                   ("dns_refresh", f"DNS refresh failed for '{name}' (manual)"),
                   ("dns_block_management", f"DNS block entry id={entry_id} disabled"),
                   ("dns_block_management", f"DNS block entry '{name}' deleted"),
                   ("block", "block requested"),
                   ("unblock", "unblock requested"))


def test_audit_honeypot(env):
    db_path, _ = env
    add_device(db_path)
    with get_db(db_path) as conn:
        conn.execute("UPDATE app_settings SET protected_ranges = '198.51.100.0/24', "
                     "honeypot_timeout = 60")
    manager = HoneypotManager(db_path=db_path)
    instance_id = manager.register_instance("trap", "192.0.2.10", ["ssh"])["id"]

    def alert(ip):
        manager.process_alert(instance_id, ip, "ssh", "2024-01-01 00:00:00", "{}")

    alert("198.51.100.1")
    alert(IP)
    alert(IP)
    manager.unblock_ip(IP)
    alert(IP2)
    with get_db(db_path) as conn:
        conn.execute("UPDATE honeypot_block_entries SET blocked_at = '2000-01-01 00:00:00'")
    manager.run_expiry_check()
    manager.delete_instance(instance_id)

    assert_audited(
        db_path,
        ("honeypot_management", "Registered honeypot instance 'trap' (192.0.2.10)"),
        ("honeypot_alert", "Skipped protected IP 198.51.100.1/32 from honeypot 'trap' (ssh)"),
        ("honeypot_block", f"Blocked {IP} via honeypot 'trap' (ssh)"),
        ("honeypot_alert", f"Repeat detection of {IP} from honeypot 'trap' (ssh)"),
        ("honeypot_management", f"Manually unblocked honeypot IP {IP}"),
        ("honeypot_expiry", f"Honeypot block expired for {IP2} (timeout=60s, retained=no)"),
        ("honeypot_management", "Deleted honeypot instance 'trap' (192.0.2.10)"),
        ("block", "block requested"),
        ("unblock", "unblock requested"),
    )


# ── Migration of a database created by a5c30ed ───────────────────────────

OLD_ROWS = f"""
INSERT INTO users (username, password_hash) VALUES ('admin', 'placeholder-hash');
INSERT INTO app_settings (id, monitor_interval, default_block_method)
    VALUES (1, 120, 'null_route');
INSERT INTO managed_devices (id, hostname, device_type, block_method, status)
    VALUES (1, 'a.invalid', 'linux', 'null_route', 'online'),
           (2, 'b.invalid', 'pfsense', 'floating_rule', 'offline');
INSERT INTO block_entries (id, ip_address, added_by) VALUES
    (1, '{IP}', 'tester'), (2, '{IP2}', 'feed:list');
INSERT INTO push_statuses (block_entry_id, device_id, status, error_message) VALUES
    (1, 1, 'success', NULL), (2, 1, 'failed', 'boom'),
    (1, 2, 'pending', NULL), (2, 2, 'in_progress', NULL);
INSERT INTO operation_queue
    (operation_id, device_id, action, ip_addresses, status, attempt_count,
     next_retry_at, error_message, source) VALUES
    ('a', 1, 'add', '["{IP}"]', 'completed', 0, NULL, NULL, 'api'),
    ('b', 1, 'add', '["{IP2}"]', 'failed', 1, '2030-01-01 00:00:00', 'boom', 'api'),
    ('c', 2, 'add', '["{IP}"]', 'pending', 0, NULL, NULL, 'onboarding'),
    ('d', 2, 'add', '["{IP2}"]', 'in_progress', 0, NULL, NULL, 'api'),
    ('e', 2, 'remove', '["203.0.113.7/32"]', 'failed', 3, NULL, 'boom', 'decommission');
INSERT INTO audit_log (event_type, action) VALUES ('block', 'block requested');
INSERT INTO feeds (id, name, url) VALUES (1, 'list', 'https://feed.invalid/list');
INSERT INTO feed_entries (feed_id, ip_address) VALUES (1, '{IP2}');
"""


def snapshot(conn):
    """``{table: (columns, rows)}`` and the set of index names."""
    tables = {}
    for (table,) in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%'").fetchall():
        columns = [row[1] for row in conn.execute(f"PRAGMA table_info({table})")]
        rows = conn.execute(f"SELECT {', '.join(columns)} FROM {table} ORDER BY rowid")
        tables[table] = (columns, rows.fetchall())
    indexes = {row[0] for row in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='index'")}
    return tables, indexes


def test_migrating_an_a5c30ed_database_keeps_every_row(tmp_path):
    path = str(tmp_path / "old.db")
    conn = sqlite3.connect(path)
    try:
        conn.executescript(SCHEMA_A5C30ED.read_text(encoding="utf-8") + OLD_ROWS)
        conn.commit()
        old_tables, old_indexes = snapshot(conn)
        # The one intended change: pfSense keeps the alias in use as its name (20.5)
        columns, rows = old_tables["managed_devices"]
        kind, name = columns.index("device_type"), columns.index("group_name")
        old_tables["managed_devices"] = (columns, [
            row[:name] + ("soc_blocklist",) + row[name + 1:] if row[kind] == "pfsense" else row
            for row in rows])

        for _ in range(2):  # the second run shows the migration is idempotent
            init_db(path)
            tables, indexes = snapshot(conn)
            assert old_indexes <= indexes
            for table, (columns, rows) in old_tables.items():
                assert set(columns) <= set(tables[table][0]), table
                kept = conn.execute(
                    f"SELECT {', '.join(columns)} FROM {table} ORDER BY rowid").fetchall()
                assert kept == rows, table
    finally:
        conn.close()
