"""Bounded queries for operation status, blocklist and dashboard (task 11.5).

**Validates: Requirements 2.4, 6.8, 6.10**

No network access.
"""
import sqlite3

import pytest
from flask import Flask

from database import get_db
from routes.dashboard_routes import dashboard_bp
from services import op_queue
from services.blocklist_service import BlocklistService
from services.rules_engine import RulesEngine
from tests.engine_fakes import add_device, make_db


@pytest.fixture
def db(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


@pytest.fixture
def selects(monkeypatch):
    """Every SELECT run on connections opened from now on."""
    statements = []
    connect = sqlite3.connect

    def traced(*args, **kwargs):
        conn = connect(*args, **kwargs)
        conn.set_trace_callback(
            lambda sql: statements.append(sql) if sql.lstrip().startswith("SELECT") else None)
        return conn

    monkeypatch.setattr(sqlite3, "connect", traced)
    return statements


def block(db, ips):
    with get_db(db) as conn:
        conn.executemany("INSERT INTO block_entries (ip_address, added_by) VALUES (?, 'analyst')",
                         [(ip,) for ip in ips])


def add_feed(db, name, ips):
    with get_db(db) as conn:
        feed_id = conn.execute("INSERT INTO feeds (name, url) VALUES (?, ?)",
                               (name, f"https://{name}.invalid")).lastrowid
        conn.executemany("INSERT INTO feed_entries (feed_id, ip_address) VALUES (?, ?)",
                         [(feed_id, ip) for ip in ips])


def test_operation_status_with_40000_ips(db):
    device = add_device(db)
    ips = [f"10.{i >> 16}.{(i >> 8) & 255}.{i & 255}/32" for i in range(40000)]
    block(db, ips)
    with get_db(db) as conn:
        op_queue.enqueue(conn, device, "add", ips, "api", "op-1")

    result = RulesEngine(db).get_operation_status("op-1")

    assert sum(len(d["ip_addresses"]) for d in result["devices"]) == 40000
    assert sum(len(d["push_statuses"]) for d in result["devices"]) == 40000


def test_blocklist_uses_two_queries_and_keeps_its_shape(db, selects):
    devices = [add_device(db), add_device(db, hostname="second.invalid")]
    ips = [f"203.0.113.{i}/32" for i in range(30)]
    block(db, ips)
    with get_db(db) as conn:
        for device in devices:
            op_queue.enqueue(conn, device, "add", ips[1:], "api", "op-1")
    selects.clear()

    entries = {e["ip_address"]: e for e in BlocklistService(db).get_blocklist()}

    assert len(selects) == 2
    assert entries[ips[0]]["push_statuses"] == []
    statuses = entries[ips[1]]["push_statuses"]
    assert [s["device_id"] for s in statuses] == devices
    assert set(statuses[0]) == {"id", "device_id", "status", "error_message", "pushed_at",
                                "note", "hostname", "device_type", "friendly_name"}


def test_dashboard_routes_group_feed_sources(db, selects, monkeypatch):
    from config import Config
    monkeypatch.setattr(Config, "DATABASE_PATH", db)
    add_device(db)
    ips = [f"203.0.113.{i}/32" for i in range(30)]
    block(db, ips)
    add_feed(db, "one", ips[:2])
    add_feed(db, "two", ips[:1])
    app = Flask(__name__)
    app.secret_key = "placeholder"
    app.register_blueprint(dashboard_bp)
    client = app.test_client()
    with client.session_transaction() as session:
        session["user"] = "analyst"
    selects.clear()

    data = client.get("/api/dashboard").get_json()

    sources = {e["ip_address"]: sorted(e["feed_sources"]) for e in data["items"]}
    assert (sources[ips[0]], sources[ips[1]], sources[ips[2]]) == (["one", "two"], ["one"], [])
    assert sum("feed_entries" in sql for sql in selects) == 1