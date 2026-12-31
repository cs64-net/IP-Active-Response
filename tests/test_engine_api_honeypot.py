"""The honeypot tab poll is bounded (E-47, Requirements 16.6 to 16.9).

**Validates: Requirements 16.6, 16.7, 16.8, 16.9**
"""
import sqlite3
from pathlib import Path

import pytest

from database import get_db
from services import settings
from conftest import login

TEMPLATE = Path(__file__).resolve().parent.parent / "templates" / "_dashboard_honeypot.html"
# Queue rows first: they reference devices without a cascade, and other tests leave some
TABLES = ["operation_queue", "push_statuses", "block_entries", "honeypot_alerts", "honeypot_block_entries",
          "honeypot_instances", "managed_devices"]


def _clear():
    with get_db() as conn:
        for table in TABLES:
            conn.execute(f"DELETE FROM {table}")


@pytest.fixture
def clean(app):
    _clear()
    yield
    _clear()


def _seed(count):
    """``count`` honeypot-blocked IPs, each with an alert and a status on one device."""
    _clear()
    ips = [f"10.{i // 250}.{i % 250}.1/32" for i in range(count)]
    with get_db() as conn:
        conn.execute("INSERT INTO managed_devices (id, hostname, device_type, ssh_port, ssh_username,"
                     " ssh_password) VALUES (1, 'fw.invalid', 'linux', 22, 'u', 'p')")
        conn.execute("INSERT INTO honeypot_instances (id, name, ip_address, token_hash, token_prefix)"
                     " VALUES (1, 'trap', '192.0.2.1', 'h', 'p')")
        for ip in ips:
            conn.execute("INSERT INTO honeypot_block_entries (ip_address, instance_id, service_name)"
                         " VALUES (?, 1, 'ssh')", (ip,))
            conn.execute("INSERT INTO honeypot_alerts (attacker_ip, service_name, instance_id,"
                         " alert_timestamp) VALUES (?, 'ssh', 1, '2024-01-01')", (ip,))
            entry = conn.execute("INSERT INTO block_entries (ip_address, added_by)"
                                 " VALUES (?, 'honeypot')", (ip,)).lastrowid
            conn.execute("INSERT INTO push_statuses (block_entry_id, device_id, status)"
                         " VALUES (?, 1, 'success')", (entry,))


def _poll(client, monkeypatch):
    """One poll of the tab: the response and the number of SQL statements it ran."""
    statements = []
    real_connect = sqlite3.connect

    def connect(*args, **kwargs):
        conn = real_connect(*args, **kwargs)
        conn.set_trace_callback(statements.append)
        return conn

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, "connect", connect)
        response = client.get("/api/dashboard/honeypot")
    assert response.status_code == 200
    return response, len(statements)


def test_e47_poll_queries_and_size_do_not_grow_with_blocked_ips(client, clean, monkeypatch):
    login(client)
    _seed(60)
    small, small_statements = _poll(client, monkeypatch)
    _seed(600)
    large, large_statements = _poll(client, monkeypatch)

    assert small_statements == large_statements
    for response, total in ((small, 60), (large, 600)):
        data = response.get_json()
        assert (data["total"], data["blocked_total"], len(data["items"])) == (total, total, 50)
        assert all(len(item["push_status"]["badges"]) == 1 for item in data["items"])
    # Only the digits of the totals may differ between the two responses
    assert abs(len(large.data) - len(small.data)) < 100


def test_counts_replace_badges_above_the_threshold(client, clean):
    login(client)
    _seed(1)
    with get_db() as conn:
        threshold = settings.read_setting(conn, "status_summary_threshold")
        conn.executemany(
            "INSERT INTO managed_devices (id, hostname, device_type, ssh_port, ssh_username,"
            " ssh_password) VALUES (?, ?, 'linux', 22, 'u', 'p')",
            [(i, f"fw{i}.invalid") for i in range(2, threshold + 1)])

    def item():
        return client.get("/api/dashboard/honeypot").get_json()["items"][0]

    assert [b["hostname"] for b in item()["push_status"]["badges"]] == ["fw.invalid"]
    with get_db() as conn:
        conn.execute(
            "INSERT INTO managed_devices (hostname, device_type, ssh_port, ssh_username,"
            " ssh_password) VALUES ('extra.invalid', 'linux', 22, 'u', 'p')")

    above = item()
    assert above["push_status"] == {"counts": {
        "succeeded": 1, "failed": 0, "pending": 0, "waiting": 0, "cancelled": 0}}
    assert "fw.invalid" not in str(above)


def test_tab_uses_the_shared_status_renderer():
    source = TEMPLATE.read_text(encoding="utf-8")
    assert "ui.status(r.push_status" in source
    dashboard = TEMPLATE.with_name("dashboard.html").read_text(encoding="utf-8")
    assert "window.openDrill = openDrill;" in dashboard
    # Outside the tab panes, so it also opens from the honeypot tab
    assert dashboard.index('id="drill-modal"') > dashboard.index("_dashboard_alerts.html")


def test_tab_polls_one_request_at_a_time():
    source = TEMPLATE.read_text(encoding="utf-8")
    assert "ui.poll('honeypot-blocked', list.refresh, 5000)" in source
    assert "setInterval" not in source
