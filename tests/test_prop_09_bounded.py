"""Property 9: Work does not grow per IP.

Two IP counts that fill the same number of chunks run the same workflow on
copies of one database: block, the Web UI polls, dispatch, the polls again,
unblock, and a feed refresh that drops addresses.
"""
import shutil
import sqlite3
import tempfile
from collections import Counter
from itertools import groupby
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from conftest import login
from database import get_db
from engine_fakes import FakeFleet, add_device, make_db
from services.feed_manager import FeedManager
from services.push_orchestrator import PushOrchestrator
from services.rules_engine import RulesEngine

WAIT = 30
PAGE = 10

POLLS = (
    f"/api/dashboard?page_size={PAGE}",
    f"/api/dashboard/honeypot?page_size={PAGE}",
    f"/api/dashboard/honeypot-alerts?page_size={PAGE}",
    f"/api/operations?page_size={PAGE}",
    "/api/operations/summary",
    f"/api/push-status/items?page_size={PAGE}",
    f"/api/devices/status?page_size={PAGE}",
    f"/api/audit?page_size={PAGE}",
)
# Also reads the operation that the block created
OPERATION_POLL = f"/api/push-status/items?page_size={PAGE}&operation_id="


@pytest.fixture(scope="module")
def template(tmp_path_factory):
    with pytest.MonkeyPatch.context() as monkeypatch:
        return make_db(tmp_path_factory.mktemp("template"), monkeypatch)


@pytest.fixture(scope="module")
def browser_session(app):
    client = app.test_client()
    login(client)
    return client


@st.composite
def cases(draw):
    # Rows and chunks hold 500 IPs: both counts give one chunk, or both give two
    low, high = draw(st.sampled_from([(30, 120)] * 9 + [(506, 620)]))
    counts = draw(st.lists(st.integers(low, high), min_size=2, max_size=2, unique=True))
    return {
        "counts": counts,
        # Above and at or below the default Summary_Threshold of 20
        "offline_devices": draw(st.sampled_from([0, 0, 2, 22])),
        "kept": draw(st.integers(0, 5)),  # addresses the second feed refresh keeps
    }


def address(n):
    return f"45.{n >> 8}.{n & 255}.1/32"


class Tracer:
    """Every SQL statement run on a connection opened while installed."""

    def __init__(self, monkeypatch):
        self.statements = []
        connect = sqlite3.connect

        def traced(*args, **kwargs):
            conn = connect(*args, **kwargs)
            conn.set_trace_callback(self.statements.append)
            return conn

        monkeypatch.setattr(sqlite3, "connect", traced)

    def take(self):
        """Statement shapes since the last call, so a failure names the culprit."""
        # SQLite reports a statement again for each row whose foreign key action
        # it runs, so a repeat of the same text counts once
        shapes = Counter(" ".join(s.split())[:60].split("'")[0]
                         for s, _ in groupby(self.statements))
        self.statements.clear()
        return shapes


def run(template, client, count, case):
    """Return the statements and device calls of each step, and the poll sizes."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, \
            pytest.MonkeyPatch.context() as monkeypatch:
        db = str(Path(tmp) / "engine.db")
        shutil.copy(template, db)
        monkeypatch.setattr("config.Config.DATABASE_PATH", db)
        fleet = FakeFleet().install(monkeypatch)
        device_id = add_device(db)
        for i in range(case["offline_devices"]):
            add_device(db, hostname=f"off{i}.invalid", status="offline")
        ips = [address(n) for n in range(count)]
        with get_db(db) as conn:
            conn.execute("INSERT INTO honeypot_instances (id, name, ip_address, token_hash,"
                         " token_prefix) VALUES (1, 'trap', '192.0.2.1', 'h', 'p')")
            conn.executemany(
                "INSERT INTO honeypot_block_entries (ip_address, instance_id, service_name)"
                " VALUES (?, 1, 'ssh')", [(ip,) for ip in ips])
            conn.execute("INSERT INTO feeds (id, name, url) VALUES (1, 'f', 'https://f.invalid')")
        rules = RulesEngine(db)
        orchestrator = PushOrchestrator(db)
        feeds = FeedManager(db_path=db).diff_sync_engine
        tracer = Tracer(monkeypatch)
        work, sizes = {}, {}

        def step(name, action):
            tracer.take()
            result = action()
            work[name] = tracer.take()
            return result

        def dispatch():
            orchestrator.process_pending_operations()
            assert orchestrator.wait_idle(WAIT)

        def poll(stage, operation_id):
            for url in (*POLLS, OPERATION_POLL + operation_id):
                name = f"{stage} {url.split(operation_id)[0]}"
                response = step(name, lambda: client.get(url))
                assert response.status_code == 200, url
                body = response.get_json()
                assert len(body.get("items", [])) <= PAGE, url
                sizes[name] = len(response.data)

        def refresh(content):
            feeds.apply_diff(1, "f", feeds.compute_diff(1, set(content)))

        try:
            blocked = step("block", lambda: rules.process_block(ips, "analyst"))
            assert len(blocked["ips_added"]) == count
            poll("queued", blocked["operation_id"])
            step("dispatch", dispatch)
            assert fleet.device(device_id).present == set(ips)
            poll("sent", blocked["operation_id"])
            step("unblock", lambda: rules.process_unblock(ips, "analyst"))
            step("dispatch removal", dispatch)
            assert fleet.device(device_id).present == set()

            with get_db(db) as conn:  # or the honeypot keeps every address blocked
                conn.execute("DELETE FROM honeypot_block_entries")
            refresh(ips)
            dispatch()
            tracer.take()
            refresh(ips[:case["kept"]])
            # feed_entries is written one row per dropped address (Requirement 6.6)
            exclusivity = tracer.take()
            work["feed removal"] = Counter({
                shape: number for shape, number in exclusivity.items()
                if not shape.startswith(("DELETE FROM feed_entries", "BEGIN", "COMMIT"))})
            step("dispatch feed removal", dispatch)
            assert fleet.device(device_id).present == set(ips[:case["kept"]])
        finally:
            orchestrator._pool.shutdown(wait=False)
        work["device calls"] = Counter(action for action, _ in fleet.device(device_id).calls)
        return work, sizes


# Feature: engine-scale-review, Property 9: Work does not grow per IP
@settings(max_examples=100, deadline=None,
          suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow])
@given(case=cases())
def test_prop_09_work_does_not_grow_per_ip(template, browser_session, case):
    """**Validates: Requirements 6.1, 6.2, 6.3, 6.4, 6.8, 6.9, 6.10, 7.1, 16.7, 16.9**"""
    first, second = (run(template, browser_session, count, case) for count in case["counts"])
    for name, statements in first[0].items():
        other = second[0][name]
        assert statements == other, (name, statements - other, other - statements)
    for name, size in first[1].items():
        # Only the digits of totals may differ
        assert abs(size - second[1][name]) <= 200, (name, size, second[1][name])
