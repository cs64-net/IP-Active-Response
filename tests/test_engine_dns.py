"""Regression tests for DNS refresh and deletion (dns_block_manager.py)."""

import pytest

from database import get_db
from engine_fakes import make_db
from services.dns_block_manager import DNSBlockManager

A, B, C = "203.0.113.1", "203.0.113.2", "203.0.113.3"


@pytest.fixture
def manager(tmp_path, monkeypatch):
    manager = DNSBlockManager(db_path=make_db(tmp_path, monkeypatch))
    manager.answers = []
    monkeypatch.setattr(
        manager, "_execute_dig",
        lambda domain, server, record_type="A":
            "\n".join(manager.answers) if record_type == "A" else "")
    return manager


@pytest.fixture
def unblocks(manager, monkeypatch):
    """Record the IP list of every unblock request."""
    calls = []
    real = manager.rules_engine.process_unblock

    def unblock(ips, user, **kwargs):
        calls.append(sorted(ips))
        return real(ips, user, **kwargs)

    monkeypatch.setattr(manager.rules_engine, "process_unblock", unblock)
    return calls


def create(manager, *ips):
    manager.answers = list(ips)
    return manager.create_entry("x.example.com", "192.0.2.53", 300, stale_cleanup=True)["id"]


def refresh(manager, entry_id, *ips):
    manager.answers = list(ips)
    return manager.refresh_entry(entry_id)


def stored(manager, table="dns_resolved_ips"):
    with get_db(manager.db_path) as conn:
        return {r[0].removesuffix("/32") for r in conn.execute(f"SELECT ip_address FROM {table}")}


def add_manual(manager, ip):
    """A person's entry, stored in prefix form unlike the resolved IP."""
    with get_db(manager.db_path) as conn:
        conn.execute("INSERT INTO block_entries (ip_address, added_by) VALUES (?, 'admin')",
                     (f"{ip}/32",))


def fail(*args, **kwargs):
    raise RuntimeError("database is locked")


def test_stale_ips_are_unblocked_in_one_request_and_manual_ip_stays(manager, unblocks):
    add_manual(manager, A)
    entry_id = create(manager, A, B, C, "203.0.113.4")

    result = refresh(manager, entry_id, "203.0.113.4")

    assert unblocks == [[B, C]]
    assert result["ips_removed"] == 2
    assert stored(manager) == {"203.0.113.4"}
    assert stored(manager, "block_entries") == {A, "203.0.113.4"}


def test_failed_unblock_keeps_rows_until_it_succeeds(manager, monkeypatch):
    entry_id = create(manager, A, B)
    real = manager.rules_engine.process_unblock
    monkeypatch.setattr(manager.rules_engine, "process_unblock", fail)

    assert refresh(manager, entry_id, A)["ips_removed"] == 0
    assert stored(manager) == stored(manager, "block_entries") == {A, B}

    monkeypatch.setattr(manager.rules_engine, "process_unblock", real)
    assert refresh(manager, entry_id, A)["ips_removed"] == 1
    assert stored(manager) == stored(manager, "block_entries") == {A}


@pytest.mark.parametrize("broken_block", [
    fail,
    lambda *args, **kwargs: {"ips_added": [], "errors": ["rejected"]},
], ids=["raises", "returns errors"])
def test_failed_block_is_not_recorded_and_is_retried(manager, monkeypatch, broken_block):
    real = manager.rules_engine.process_block
    monkeypatch.setattr(manager.rules_engine, "process_block", broken_block)

    entry_id = create(manager, A)  # the add path: create_entry runs a refresh
    assert stored(manager) == stored(manager, "block_entries") == set()
    assert manager.get_entry(entry_id)["last_refresh_ip_count"] == 0

    monkeypatch.setattr(manager.rules_engine, "process_block", real)
    assert refresh(manager, entry_id, A)["ips_added"] == 1
    assert stored(manager) == stored(manager, "block_entries") == {A}


def test_delete_unblocks_only_ips_nothing_else_holds(manager, unblocks):
    add_manual(manager, A)
    entry_id = create(manager, A, B, C)
    with get_db(manager.db_path) as conn:
        conn.execute("INSERT INTO honeypot_instances "
                     "(id, name, ip_address, token_hash, token_prefix) "
                     "VALUES (1, 'trap', '192.0.2.10', 'x', 'x')")
        conn.execute("INSERT INTO honeypot_block_entries (instance_id, ip_address, service_name) "
                     "VALUES (1, ?, 'ssh')", (f"{C}/32",))

    manager.delete_entry(entry_id)

    assert unblocks == [[B]]
    assert stored(manager, "block_entries") == {A, C}
    assert stored(manager) == set()


def test_entry_deletion_completes_when_unblock_fails(manager, monkeypatch, caplog):
    entry_id = create(manager, A)
    monkeypatch.setattr(manager.rules_engine, "process_unblock", fail)

    manager.delete_entry(entry_id)

    assert manager.get_all_entries() == []
    assert stored(manager, "block_entries") == {A}
    assert "database is locked" in caplog.text
