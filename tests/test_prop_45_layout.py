"""Property 45: Layout data follows the device count.

The server chooses the layout: the dashboard blocklist, the honeypot tab and the
page's first paint get badges up to the Summary_Threshold and counts above it.
"""
import json
import re
import shutil
import tempfile
from collections import Counter
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from conftest import login
from database import get_db
from engine_fakes import add_device, make_db
from routes.operation_routes import CATEGORIES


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
    threshold = draw(st.integers(1, 30))
    # Half of the device counts are next to the threshold, where the layout changes
    near = st.integers(max(1, threshold - 1), threshold + 1)
    devices = draw(near | st.integers(1, 40))
    # Which devices have a status for each listed IP
    entries = draw(st.lists(st.sets(st.integers(0, devices - 1)), min_size=1, max_size=4))
    return {"threshold": threshold, "devices": devices, "entries": entries}


def status_of(n):
    return ("success", "pending", "in_progress", "failed")[n % 4]


def check(entries, expected, case):
    assert {e["ip_address"] for e in entries} == set(expected)
    for entry in entries:
        holders = expected[entry["ip_address"]]
        status = entry["push_status"]
        if case["devices"] <= case["threshold"]:
            assert set(status) == {"badges"}
            assert Counter((b["hostname"], b["status"]) for b in status["badges"]) == Counter(
                (f"fw{n}.invalid", status_of(n)) for n in holders)
        else:
            assert set(status) == {"counts"} and set(status["counts"]) == set(CATEGORIES)
            assert sum(status["counts"].values()) == len(holders)
            # Nothing in the row names a device
            assert ".invalid" not in json.dumps(entry)


# Feature: engine-scale-review, Property 45: Layout data follows the device count
@settings(max_examples=100, deadline=None,
          suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow])
@given(case=cases())
def test_prop_45_layout_data_follows_the_device_count(template, browser_session, case):
    """**Validates: Requirements 27.1, 27.2, 27.3**"""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, \
            pytest.MonkeyPatch.context() as monkeypatch:
        db = str(Path(tmp) / "engine.db")
        shutil.copy(template, db)
        monkeypatch.setattr("config.Config.DATABASE_PATH", db)
        devices = [add_device(db, hostname=f"fw{n}.invalid") for n in range(case["devices"])]
        expected = {}
        with get_db(db) as conn:
            conn.execute("UPDATE app_settings SET status_summary_threshold = ?",
                         (case["threshold"],))
            conn.execute("INSERT INTO honeypot_instances (id, name, ip_address, token_hash,"
                         " token_prefix) VALUES (1, 'trap', '192.0.2.1', 'h', 'p')")
            for number, holders in enumerate(case["entries"]):
                ip = f"203.0.113.{number}/32"
                expected[ip] = holders
                entry = conn.execute("INSERT INTO block_entries (ip_address, added_by)"
                                     " VALUES (?, 'analyst')", (ip,)).lastrowid
                conn.execute("INSERT INTO honeypot_block_entries (ip_address, instance_id,"
                             " service_name) VALUES (?, 1, 'ssh')", (ip,))
                conn.executemany(
                    "INSERT INTO push_statuses (block_entry_id, device_id, status)"
                    " VALUES (?, ?, ?)",
                    [(entry, devices[n], status_of(n)) for n in holders])

        for url in ("/api/dashboard", "/api/dashboard/honeypot"):
            response = browser_session.get(url)
            assert response.status_code == 200
            check(response.get_json()["items"], expected, case)
        # The first paint carries the same shape as the refresh
        page = browser_session.get("/dashboard").get_data(as_text=True)
        embedded = json.loads(re.search(r"var firstPage = (.*);\n", page)[1])
        check(embedded["items"], expected, case)
