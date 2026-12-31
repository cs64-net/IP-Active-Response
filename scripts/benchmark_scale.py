"""Fleet_Scale and List_View workloads of ``benchmark_engine.py``.

Both measure features the previous version did not have, so they report only
"after" values. Each phase stores its measurements in ``env.measured`` and
raises ``AssertionError`` if a requirement is not met.
"""

import statistics
import time
from concurrent.futures import wait

import benchmark_engine as bench

FLEET_DEVICES = 200
FLEET_IPS = 10_000
FLEET_OFFLINE = 50
EXTRA_IPS = 500
VIEW_SIZES = (10_000, 100_000)
VIEW_DEVICES = 20
ALERT_CAP = 10_000  # stored honeypot alerts
VIEW_LIMIT_SECONDS = 1.0
# Ids, totals and page counts gain a digit; nothing else may grow
SIZE_SLACK_BYTES = 256
RUNS = 5

PASSWORD = "benchmark-placeholder-password"


def web_client(env):
    """A logged-in test client of the app, with no background job running."""
    from apscheduler.schedulers.background import BackgroundScheduler
    BackgroundScheduler.start = lambda self, *a, **k: None
    from app import create_app
    from auth import hash_password
    application = create_app()
    application.config["TESTING"] = True
    env.sql("INSERT INTO users (username, password_hash) VALUES ('bench', ?)",
            [(hash_password(PASSWORD),)])
    client = application.test_client()

    def token():
        client.get("/login")
        with client.session_transaction() as session:
            return session["_csrf"]

    client.post("/login", data={"username": "bench", "password": PASSWORD,
                                "csrf_token": token()})
    return client


def request(client, url):
    """``(seconds, response bytes)`` of one GET that must succeed."""
    started = time.perf_counter()
    response = client.get(url)
    body = response.get_data()
    elapsed = time.perf_counter() - started
    if response.status_code != 200 or not response.is_json:
        raise AssertionError(f"GET {url} answered {response.status_code}")
    return elapsed, len(body)


# ---------------------------------------------------------------- Fleet_Scale

POLLS = {
    "dashboard": "/api/dashboard",
    "operations": "/api/operations?page=1",
    "operations_summary": "/api/operations/summary",
    "audit": "/api/audit",
    "devices": "/api/devices/status",
    "honeypot_blocked": "/api/dashboard/honeypot",
    "honeypot_alerts": "/api/dashboard/honeypot-alerts",
}


def fleet(env):
    from clients.errors import DeviceError
    from services.queue_processor import QueueProcessor
    from services.reconciliation_engine import ReconciliationEngine
    from services.status_monitor import StatusMonitor
    import clients.linux_client
    import clients.pfsense_client

    kinds = (bench.DEVICES * 10)[:FLEET_DEVICES]
    env.sql(
        "INSERT INTO managed_devices (hostname, device_type, block_method, status, "
        "web_username, web_password, ssh_username, ssh_password) "
        "VALUES (?, ?, ?, 'online', 'bench', 'placeholder', 'bench', 'placeholder')",
        [(f"device-{i}.invalid", kind, method) for i, (kind, method) in enumerate(kinds)])
    env.sql("UPDATE app_settings SET concurrency_limit = 10 WHERE id = 1")
    unreachable = set(range(1, FLEET_OFFLINE * 4, 4))  # ids spread over the types
    assert len(unreachable) == FLEET_OFFLINE
    in_list = ",".join(str(i) for i in sorted(unreachable))
    ips = bench.make_ips(FLEET_IPS)
    extra = bench.make_ips(EXTRA_IPS, FLEET_IPS)
    calls = {}  # device id -> bulk calls

    class Fake(bench.FakeClient):
        def __init__(self, device_id, state=frozenset()):
            super().__init__(state)
            self.device_id = device_id

        def add_rules_bulk(self, chunk):
            calls[self.device_id] = calls.get(self.device_id, 0) + 1
            if self.device_id in unreachable:
                bench.counters.call(len(chunk))
                raise DeviceError("unreachable", "connection refused")
            return super().add_rules_bulk(chunk)

        remove_rules_bulk = add_rules_bulk

    for name in list(env.po.CLIENT_REGISTRY):
        env.po.CLIENT_REGISTRY[name] = lambda device: Fake(device["id"])
    # State reads of the sweep report everything, so nothing drifts
    listed = frozenset(ips + extra)
    clients.linux_client.LinuxClient = lambda *a, **k: bench.FakeClient(listed)
    clients.pfsense_client.PfSenseClient = lambda *a, **k: bench.FakeClient(listed)
    StatusMonitor._is_reachable = lambda self, device, timeout: device["id"] not in unreachable

    processor = QueueProcessor(env.db_path)
    orchestrator = processor.orchestrator
    started_workers = []
    run_worker = orchestrator._run_worker

    def counting_worker(device_id, task=None):
        started_workers.append(device_id)
        run_worker(device_id, task)

    orchestrator._run_worker = counting_worker
    client = web_client(env)

    def scalar(statement):
        return env.sql(statement)[0][0]

    def unfinished_offline():
        return scalar(f"SELECT COUNT(*) FROM operation_queue WHERE device_id IN ({in_list}) "
                      "AND status IN ('pending', 'in_progress')")

    def drain():
        polls = 0
        while True:
            processor.poll()
            orchestrator.wait_idle(3600)
            polls += 1
            if not scalar("SELECT COUNT(*) FROM operation_queue WHERE status = 'pending'"):
                return polls
            if polls > 200:
                raise AssertionError("dispatch did not drain the queue")

    def block(addresses):
        result = env.rules.RulesEngine(env.db_path).process_block(addresses, "bench")
        if len(result["ips_added"]) != len(addresses):
            raise AssertionError(f"blocked {len(result['ips_added'])}: {result['errors'][:3]}")

    def dispatch_with_outage():
        env.measured["polls"] = drain()
        offline = scalar("SELECT COUNT(*) FROM managed_devices WHERE status = 'offline'")
        env.measured.update(devices_offline=offline, workers_started=len(started_workers))
        if offline != FLEET_OFFLINE:
            raise AssertionError(f"{offline} devices offline, expected {FLEET_OFFLINE}")

    def block_and_dispatch_while_offline():
        started_workers.clear()
        calls.clear()
        block(extra)
        queued = unfinished_offline()
        env.measured["polls"] = drain()
        env.measured.update(
            rows_queued_for_unreachable=queued,
            workers_for_unreachable=len(unreachable & set(started_workers)),
            calls_to_unreachable=sum(calls.get(i, 0) for i in unreachable),
            workers_started=len(started_workers))
        if queued or unreachable & set(started_workers) or unreachable & set(calls):
            raise AssertionError("an unreachable device had queued work or a worker")

    def idle_poll():
        started_workers.clear()
        processor.poll()
        orchestrator.wait_idle(3600)
        env.measured["workers_started"] = len(started_workers)
        if started_workers:
            raise AssertionError("an idle poll started workers")

    def device_checks():
        env.sql("UPDATE managed_devices SET next_check_at = NULL")
        monitor = StatusMonitor(env.db_path)
        futures = monitor.check_due_devices()
        wait(futures, timeout=600)
        monitor.stop()
        env.measured["checks"] = len(futures)
        if len(futures) != FLEET_DEVICES or unfinished_offline():
            raise AssertionError("not every device was checked, or work was queued")

    def sweep():
        ReconciliationEngine(env.db_path).run_reconciliation()
        queued = unfinished_offline()
        env.measured["rows_queued_for_unreachable"] = queued
        if queued:
            raise AssertionError("the sweep queued work for unreachable devices")
        drain()

    def forced_attempts():
        env.sql("UPDATE managed_devices SET last_attempt_at = '2000-01-01 00:00:00', "
                f"offline_since = '2000-01-01 00:00:00' WHERE id IN ({in_list})")
        calls.clear()
        started_workers.clear()
        # Forced attempts take dispatch slots too, so several polls may be needed
        env.measured["polls"] = drain()
        attempts = [calls.get(i, 0) for i in unreachable]
        env.measured.update(calls_to_unreachable=sum(attempts),
                            most_calls_to_one_device=max(attempts))
        if max(attempts) != 1 or unfinished_offline():
            raise AssertionError("a forced attempt is one call that leaves nothing queued")

    def web_polls():
        results = {}
        for name, url in POLLS.items():
            before = bench.counters.sql
            seconds, size = request(client, url)
            results[name] = {"sql_statements": bench.counters.sql - before,
                             "bytes": size, "seconds": round(seconds, 3)}
        env.measured["polls"] = results

    return [("block_request", lambda: block(ips)),
            ("dispatch_with_outage", dispatch_with_outage),
            ("block_while_offline", block_and_dispatch_while_offline),
            ("idle_queue_poll", idle_poll),
            ("device_checks", device_checks),
            ("sweep", sweep),
            ("forced_attempts", forced_attempts),
            ("web_polls", web_polls)]


# ---------------------------------------------------------------- List_Views

def _series(count):
    return f"WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {count}) "


# Fixed-width values, so that responses differ between sizes only in digits
_IP = "printf('%d.%03d.%03d.1/32', 11 + (i >> 16), (i >> 8) & 255, i & 255)"
_NUM = "printf('%06d', i)"
_TIME = "datetime('2026-01-01', '+' || i || ' seconds')"


def _seed_view(env, view, rows):
    def run(statement):
        env.sql(statement)

    def devices(count):
        run(_series(count) + "INSERT INTO managed_devices (hostname, device_type, block_method, "
            f"status) SELECT 'device-' || {_NUM} || '.invalid', 'linux', 'null_route', "
            "'online' FROM n")

    def entries(count):
        run(_series(count) + "INSERT INTO block_entries (ip_address, added_by, added_at, note) "
            f"SELECT {_IP}, 'bench', {_TIME}, 'note ' || {_NUM} FROM n")

    def pushed():
        run("INSERT INTO push_statuses (block_entry_id, device_id, status) "
            "SELECT b.id, d.id, 'success' FROM block_entries b, managed_devices d")
        run("INSERT INTO device_records (device_id, ip, confirmed) "
            "SELECT d.id, b.ip_address, 1 FROM block_entries b, managed_devices d")

    def instances():
        run(_series(VIEW_DEVICES) + "INSERT INTO honeypot_instances (name, ip_address, "
            f"token_hash, token_prefix) SELECT 'honeypot-' || {_NUM}, {_IP}, 'x', 'x' FROM n")

    def alerts(count):
        run(_series(count) + "INSERT INTO honeypot_alerts (attacker_ip, service_name, "
            f"instance_id, alert_timestamp, received_at) SELECT {_IP}, 'ssh', "
            f"1 + i % {VIEW_DEVICES}, {_TIME}, {_TIME} FROM n")

    if view == "devices":
        devices(rows)
        return
    devices(VIEW_DEVICES)
    if view == "audit":
        run(_series(rows) + "INSERT INTO audit_log (timestamp, event_type, user, action, "
            f"target_ips, device_id, details) SELECT {_TIME}, 'push', 'bench', "
            f"'push add completed ' || {_NUM}, '[\"' || {_IP} || '\"]', 1 + i % {VIEW_DEVICES}, "
            "'bench' FROM n")
    elif view == "operations":
        # One operation per row: the most groups the list can hold
        run(_series(rows) + "INSERT INTO operation_queue (operation_id, device_id, action, "
            "ip_addresses, status, ip_count, remaining_count, created_at, completed_at) "
            f"SELECT 'op-' || {_NUM}, 1 + i % {VIEW_DEVICES}, 'add', "
            f"'[\"' || {_IP} || '\"]', 'completed', 1, 0, {_TIME}, {_TIME} FROM n")
    elif view == "blocklist":
        entries(rows)
        pushed()
    elif view == "drill_down":
        entries(rows // VIEW_DEVICES)
        pushed()
    elif view == "feeds":
        run(_series(rows) + "INSERT INTO feeds (name, url, last_fetch_time, created_at) "
            f"SELECT 'feed-' || {_NUM}, 'http://feed.invalid/' || {_NUM}, {_TIME}, {_TIME} FROM n")
    elif view == "dns":
        run(_series(rows) + "INSERT INTO dns_block_entries (domain, dns_server, "
            f"last_refresh_time, created_at) SELECT 'd' || {_NUM} || '.invalid', '192.0.2.53', "
            f"{_TIME}, {_TIME} FROM n")
    elif view == "honeypot_alerts":
        instances()
        alerts(min(rows, ALERT_CAP))
    elif view == "honeypot_blocks":
        instances()
        run(_series(rows) + "INSERT INTO honeypot_block_entries (ip_address, instance_id, "
            f"service_name, blocked_at) SELECT {_IP}, 1 + i % {VIEW_DEVICES}, 'ssh', {_TIME} FROM n")
        entries(rows)
        pushed()
        alerts(min(rows, ALERT_CAP))
    else:
        raise ValueError(view)


VIEW_URLS = {
    "audit": "/api/audit",
    "operations": "/api/operations",
    "honeypot_alerts": "/api/dashboard/honeypot-alerts",
    "honeypot_blocks": "/api/dashboard/honeypot",
    "blocklist": "/api/dashboard",
    "feeds": "/api/feeds",
    "dns": "/api/dns-blocks",
    "devices": "/api/devices/status",
    "drill_down": "/api/push-status/items",
}


def _view_sorts(view):
    from routes import (dashboard_routes, device_routes, dns_block_routes,
                        feed_routes, operation_routes)
    from services import honeypot_manager
    return list({
        "audit": operation_routes._AUDIT_VIEW,
        "operations": operation_routes._GROUP_VIEW,
        "honeypot_alerts": honeypot_manager.ALERT_VIEW,
        "honeypot_blocks": honeypot_manager.BLOCKED_VIEW,
        "blocklist": dashboard_routes.DASHBOARD_VIEW,
        "feeds": feed_routes._FEED_VIEW,
        "dns": dns_block_routes._DNS_VIEW,
        "devices": device_routes._STATUS_VIEW,
        "drill_down": operation_routes._ITEM_VIEW,
    }[view].sorts)


def list_view_requests(client, view, rows):
    """Median and worst seconds and the size of each request on one List_View."""
    url = VIEW_URLS[view]
    paged = "page=1&" if view == "operations" else ""
    first = client.get(f"{url}?{paged}".rstrip("?&")).get_json()
    cases = {"first_page": "page=1",
             "middle_page": f"page={max(1, first['pages'] // 2)}",
             "search_no_match": "page=1&search=zzz-no-match"}
    cases.update({f"sort_{name}": f"page=1&sort={name}" for name in _view_sorts(view)})
    result = {"total": first["total"], "requests": {}}
    for case, query in cases.items():
        samples = [request(client, f"{url}?{query}") for _ in range(RUNS)]
        times = [seconds for seconds, _ in samples]
        result["requests"][case] = {
            "median_seconds": round(statistics.median(times), 3),
            "worst_seconds": round(max(times), 3), "bytes": samples[0][1]}
    return result


def list_view(view):
    """One phase per row count. Each phase reseeds an emptied database."""
    def workload(env):
        client = web_client(env)
        sizes = {}

        def measure(rows):
            def run():
                for table in ("push_statuses", "device_records", "operation_queue",
                              "audit_log", "block_entries", "feeds", "dns_block_entries",
                              "honeypot_alerts", "honeypot_block_entries",
                              "honeypot_instances", "managed_devices"):
                    env.sql(f"DELETE FROM {table}")
                env.sql("DELETE FROM sqlite_sequence")  # seeds refer to ids from 1
                _seed_view(env, view, rows)
                measured = list_view_requests(client, view, rows)
                env.measured.update(rows=rows, **measured)
                sizes[rows] = {k: v["bytes"] for k, v in measured["requests"].items()}
                problems = [
                    f"{case} took {v['median_seconds']} s"
                    for case, v in measured["requests"].items()
                    if v["median_seconds"] > VIEW_LIMIT_SECONDS]
                if rows == VIEW_SIZES[-1] and VIEW_SIZES[0] in sizes:
                    problems += [
                        f"{case} grew from {sizes[VIEW_SIZES[0]][case]} to {size} bytes"
                        for case, size in sizes[rows].items()
                        if size - sizes[VIEW_SIZES[0]][case] > SIZE_SLACK_BYTES]
                if problems:
                    raise AssertionError("; ".join(problems))
            return run

        counts = (ALERT_CAP,) if view == "honeypot_alerts" else VIEW_SIZES
        return [(f"rows_{rows}", measure(rows)) for rows in counts]

    workload.__name__ = f"view_{view}"
    return workload


WORKLOADS = {"fleet": fleet, **{f"view_{view}": list_view(view) for view in VIEW_URLS}}
