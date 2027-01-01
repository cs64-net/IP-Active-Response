"""Regression tests for E-11: the drift check must not unblock listed IPs."""

import json

import pytest

from clients.pfsense_client import PfSenseClient
from config import Config
from engine_fakes import set_web_password
from database import get_db, init_db
from services.ip_validation import canonical_ip
from services.reconciliation_engine import ReconciliationEngine
from tests.fake_routes import FakeLinux, FakePfSense, PfRoute, Route


@pytest.fixture
def db_path(tmp_path, monkeypatch):
    path = str(tmp_path / "reconcile.db")
    init_db(path)
    # Device security options are read from the configured database
    monkeypatch.setattr(Config, "DATABASE_PATH", path)
    return path


def add_device(db_path, device_type, block_method):
    with get_db(db_path) as conn:
        device_id = conn.execute(
            "INSERT INTO managed_devices (hostname, device_type, block_method, status, "
            "ssh_username) VALUES ('device.test', ?, ?, 'online', 'root')",
            (device_type, block_method),
        ).lastrowid
    set_web_password(db_path, "placeholder", device_id)


def block(db_path, *ips):
    with get_db(db_path) as conn:
        conn.executemany(
            "INSERT INTO block_entries (ip_address, added_by) VALUES (?, 'analyst')",
            [(canonical_ip(ip),) for ip in ips],
        )


def queued(db_path):
    """Return queued corrections as (action, ips) in insertion order."""
    with get_db(db_path) as conn:
        rows = conn.execute("SELECT action, ip_addresses FROM operation_queue ORDER BY id").fetchall()
    return [(r["action"], json.loads(r["ip_addresses"])) for r in rows]


def drift_records(db_path):
    with get_db(db_path) as conn:
        return conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'drift detected'"
        ).fetchone()[0]


@pytest.fixture
def host(monkeypatch):
    """A fake Linux device; the real LinuxClient parses its route listing."""
    device = FakeLinux()
    device.install(monkeypatch)
    return device


def app_routes(*destinations):
    return [Route(d, proto="201") for d in destinations]


def test_e11_listed_host_ip_present_on_linux_queues_nothing_for_two_cycles(db_path, host):
    add_device(db_path, "linux", "null_route")
    block(db_path, "1.2.3.4/32", "5.6.7.8", "10.0.0.0/24")
    host.routes += app_routes("1.2.3.4/32", "5.6.7.8/32", "10.0.0.0/24")
    engine = ReconciliationEngine(db_path)

    for _ in range(2):
        result = engine.run_reconciliation()
        assert result["drift_events"] == 0
        assert result["corrective_ops"] == 0

    assert queued(db_path) == []
    assert drift_records(db_path) == 0


def test_e11_missing_ip_is_added_with_original_string_then_nothing(db_path, host):
    add_device(db_path, "linux", "null_route")
    block(db_path, "1.2.3.4/32", "9.9.9.9/32")
    host.routes += app_routes("1.2.3.4/32")
    engine = ReconciliationEngine(db_path)

    engine.run_reconciliation()
    assert queued(db_path) == [("add", ["9.9.9.9/32"])]

    host.routes += app_routes("9.9.9.9/32")  # the device applies the add; it prints no /32
    assert engine.run_reconciliation()["corrective_ops"] == 0
    assert len(queued(db_path)) == 1


def test_e11_manual_linux_routes_are_not_removed_or_recorded(db_path, host):
    add_device(db_path, "linux", "null_route")
    block(db_path, "1.2.3.4/32")
    host.routes += app_routes("1.2.3.4/32") + [Route("192.0.2.1/32"), Route("198.51.100.0/24")]
    engine = ReconciliationEngine(db_path)

    for _ in range(2):
        assert engine.run_reconciliation()["drift_events"] == 0

    assert queued(db_path) == []
    assert drift_records(db_path) == 0


def test_e11_manual_pfsense_null_routes_are_not_removed(db_path, monkeypatch):
    add_device(db_path, "pfsense", "null_route")
    block(db_path, "1.2.3.4", "9.9.9.9/32")
    FakePfSense(
        PfRoute("1.2.3.4/32", descr="SOC IP Blocker - blocked 1.2.3.4/32"),
        PfRoute("192.0.2.1/32", descr="manual"),
    ).install(monkeypatch)

    ReconciliationEngine(db_path).run_reconciliation()

    assert queued(db_path) == [("add", ["9.9.9.9/32"])]
    with get_db(db_path) as conn:
        details = conn.execute(
            "SELECT details FROM audit_log WHERE action = 'drift detected'"
        ).fetchone()[0]
    assert json.loads(details) == {"missing_count": 1, "extraneous_count": 0}


def test_e11_pfsense_alias_removals_are_unchanged(db_path, monkeypatch):
    add_device(db_path, "pfsense", "floating_rule")
    block(db_path, "1.2.3.4", "2001:DB8:0:0:0:0:0:1")
    monkeypatch.setattr(
        PfSenseClient,
        "get_alias_entries",
        lambda self, name: {"1.2.3.4/32", "2001:db8::1/128", "192.0.2.1/32"},
    )

    ReconciliationEngine(db_path).run_reconciliation()

    assert queued(db_path) == [("remove", ["192.0.2.1/32"])]


def test_e11_listed_ipv6_on_linux_is_never_removed(db_path, host):
    add_device(db_path, "linux", "null_route")
    block(db_path, "1.2.3.4/32", "2001:DB8::0001", "2001:db8::2/128")
    host.routes += app_routes("1.2.3.4/32", "2001:db8::1/128")
    engine = ReconciliationEngine(db_path)

    engine.run_reconciliation()

    assert queued(db_path) == [("add", ["2001:db8::2/128"])]
    host.routes += app_routes("2001:db8::2/128")
    assert engine.run_reconciliation()["corrective_ops"] == 0


@pytest.mark.parametrize(
    "value, expected",
    [
        ("1.2.3.4", "1.2.3.4/32"),
        ("1.2.3.4/32", "1.2.3.4/32"),
        (" 10.0.0.5/24 ", "10.0.0.0/24"),
        ("2001:DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1/128"),
        ("2001:db8::1/128", "2001:db8::1/128"),
        ("2001:db8:0::/48", "2001:db8::/48"),
        ("not-an-ip", "not-an-ip"),
        ("evil.example/32", "evil.example/32"),
        ("fe80::1%eth0", "fe80::1%eth0"),
        ("0.0.0.0/0", "0.0.0.0/0"),
        ("", ""),
        (None, None),
    ],
)
def test_e11_canonical_ip(value, expected):
    from services.ip_validation import canonical_ip

    assert canonical_ip(value) == expected


def test_e11_compute_drift_compares_canonically_and_keeps_original_strings():
    drift = ReconciliationEngine().compute_drift(
        {"1.2.3.4/32", "2001:DB8::0001", "bad value", "8.8.8.8"},
        {"1.2.3.4", "2001:db8::1/128", "bad value", "4.4.4.4"},
    )

    assert drift == {"missing": {"8.8.8.8"}, "extraneous": {"4.4.4.4"}}
