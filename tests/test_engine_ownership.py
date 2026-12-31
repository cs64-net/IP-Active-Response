"""Tests for services/source_ownership.py."""
import pytest

from database import get_db
from engine_fakes import make_db
from services.source_ownership import held_elsewhere


@pytest.fixture
def db_path(tmp_path, monkeypatch):
    return make_db(tmp_path, monkeypatch)


def block(conn, ip, added_by):
    conn.execute("INSERT INTO block_entries (ip_address, added_by) VALUES (?, ?)",
                 (ip, added_by))


def feed_ref(conn, feed_id, ip):
    conn.execute("INSERT OR IGNORE INTO feeds (id, name, url) VALUES (?, ?, ?)",
                 (feed_id, f"f{feed_id}", f"https://f{feed_id}.invalid/"))
    conn.execute("INSERT INTO feed_entries (feed_id, ip_address) VALUES (?, ?)",
                 (feed_id, ip))


def dns_ref(conn, entry_id, ip):
    conn.execute("INSERT OR IGNORE INTO dns_block_entries (id, domain, dns_server)"
                 " VALUES (?, ?, '192.0.2.53')", (entry_id, f"d{entry_id}.invalid"))
    conn.execute("INSERT INTO dns_resolved_ips (dns_block_entry_id, ip_address)"
                 " VALUES (?, ?)", (entry_id, ip))


def honeypot_ref(conn, instance_id, ip):
    conn.execute(
        "INSERT OR IGNORE INTO honeypot_instances"
        " (id, name, ip_address, token_hash, token_prefix) VALUES (?, ?, ?, 'h', 'p')",
        (instance_id, f"h{instance_id}", f"192.0.2.{instance_id}"))
    conn.execute("INSERT INTO honeypot_block_entries (ip_address, instance_id, service_name)"
                 " VALUES (?, ?, 'ssh')", (ip, instance_id))


@pytest.mark.parametrize("add_ref, kind", [
    (feed_ref, "feed"), (dns_ref, "dns"), (honeypot_ref, "honeypot"),
])
def test_only_other_references_of_a_source_hold(db_path, add_ref, kind):
    with get_db(db_path) as conn:
        add_ref(conn, 1, "10.0.0.1/32")
        add_ref(conn, 1, "10.0.0.2/32")
        add_ref(conn, 2, "10.0.0.2/32")
        ips = ["10.0.0.1/32", "10.0.0.2/32"]
        assert held_elsewhere(conn, ips, (kind, 1)) == {"10.0.0.2/32"}
        assert held_elsewhere(conn, ips, (kind, None)) == set()
        assert held_elsewhere(conn, ips) == set(ips)


def test_references_of_another_kind_hold(db_path):
    with get_db(db_path) as conn:
        feed_ref(conn, 1, "10.0.0.1/32")
        dns_ref(conn, 1, "10.0.0.2/32")
        honeypot_ref(conn, 1, "10.0.0.3/32")
        ips = [f"10.0.0.{i}/32" for i in (1, 2, 3)]
        assert held_elsewhere(conn, ips, ("feed", 1)) == set(ips[1:])
        assert held_elsewhere(conn, ips, ("dns", 1)) == {ips[0], ips[2]}
        assert held_elsewhere(conn, ips, ("honeypot", 1)) == set(ips[:2])


def test_only_manual_and_api_entries_hold_by_themselves(db_path):
    with get_db(db_path) as conn:
        for i, added_by in enumerate(
                ["analyst", "siem-key", "feed:a", "dns:a.invalid", "honeypot:a"]):
            block(conn, f"10.0.0.{i}/32", added_by)
        ips = [f"10.0.0.{i}/32" for i in range(5)]
        assert held_elsewhere(conn, ips, ("feed", 1)) == set(ips[:2])


@pytest.mark.parametrize("stored, asked", [
    ("10.0.0.1", "10.0.0.1/32"),
    ("10.0.0.1/32", "10.0.0.1"),
    ("2001:db8::1/128", "2001:0DB8:0:0::1"),
])
def test_spellings_match_and_are_returned_as_passed(db_path, stored, asked):
    with get_db(db_path) as conn:
        feed_ref(conn, 1, stored)
        assert held_elsewhere(conn, [asked], ("dns", 1)) == {asked}


def test_uses_four_queries_per_500_ips(db_path):
    ips = [f"10.1.{i // 256}.{i % 256}/32" for i in range(1001)]
    with get_db(db_path) as conn:
        feed_ref(conn, 1, ips[0])
        feed_ref(conn, 2, ips[-1])
        statements = []
        conn.set_trace_callback(statements.append)
        assert held_elsewhere(conn, ips) == {ips[0], ips[-1]}
        conn.set_trace_callback(None)
    assert len(statements) == 12


def test_unknown_kind_is_rejected(db_path):
    with get_db(db_path) as conn:
        with pytest.raises(ValueError):
            held_elsewhere(conn, ["10.0.0.1/32"], ("feeds", 1))
