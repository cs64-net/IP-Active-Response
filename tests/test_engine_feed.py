"""Regression tests for feed sync (diff_sync_engine.py, feed_manager.py)."""
import pytest

from database import get_db
from engine_fakes import make_db
from services.feed_manager import FeedManager

A, B, C = "203.0.113.1/32", "203.0.113.2/32", "203.0.113.3/32"


@pytest.fixture
def manager(tmp_path, monkeypatch):
    manager = FeedManager(db_path=make_db(tmp_path, monkeypatch))
    with get_db(manager.db_path) as conn:
        for feed_id in (1, 2):
            conn.execute("INSERT INTO feeds (id, name, url) VALUES (?, ?, ?)",
                         (feed_id, f"f{feed_id}", f"https://f{feed_id}.invalid/list"))
    return manager


def sync(manager, feed_id, *ips):
    engine = manager.diff_sync_engine
    return engine.apply_diff(feed_id, f"f{feed_id}", engine.compute_diff(feed_id, set(ips)))


def stored(manager, table="feed_entries", where="1"):
    with get_db(manager.db_path) as conn:
        return {r[0] for r in conn.execute(f"SELECT ip_address FROM {table} WHERE {where}")}


def row_ids(manager):
    with get_db(manager.db_path) as conn:
        return {r[0]: r[1] for r in conn.execute("SELECT ip_address, id FROM feed_entries")}


def fail(*args, **kwargs):
    raise RuntimeError("database is locked")


def test_failed_add_chunk_is_not_recorded_and_is_retried(manager, monkeypatch):
    manager.diff_sync_engine.CHUNK_SIZE = 1
    real = manager.rules_engine.process_block

    def block(ips, *args, **kwargs):
        if B in ips:
            fail()
        return real(ips, *args, **kwargs)

    monkeypatch.setattr(manager.rules_engine, "process_block", block)
    assert sync(manager, 1, A, B, C).errors
    assert stored(manager) == {A, C}

    monkeypatch.setattr(manager.rules_engine, "process_block", real)
    sync(manager, 1, A, B, C)
    assert stored(manager) == stored(manager, "block_entries") == {A, B, C}


def test_failed_removal_keeps_rows_until_it_succeeds(manager, monkeypatch):
    sync(manager, 1, A, B)
    real = manager.rules_engine.process_unblock
    monkeypatch.setattr(manager.rules_engine, "process_unblock", fail)
    assert sync(manager, 1, A).errors
    assert stored(manager) == {A, B}

    monkeypatch.setattr(manager.rules_engine, "process_unblock", real)
    assert sync(manager, 1, A).ips_removed == 1
    assert stored(manager) == stored(manager, "block_entries") == {A}


def test_only_ips_held_elsewhere_stay_blocked(manager):
    """A was first added by DNS with no reference left, B by a person, C is in feed 2."""
    with get_db(manager.db_path) as conn:
        conn.execute("INSERT INTO block_entries (ip_address, added_by) VALUES (?, 'dns:x')", (A,))
        conn.execute("INSERT INTO block_entries (ip_address, added_by) VALUES (?, 'admin')", (B,))
    sync(manager, 1, A, B, C)
    sync(manager, 2, C)

    sync(manager, 1)

    assert stored(manager, "block_entries") == {B, C}
    assert stored(manager, where="feed_id = 1") == set()


def test_only_changed_rows_are_written(manager):
    long_form, short_form = "2001:0DB8::1/128", "2001:db8::1/128"
    sync(manager, 1, A, B)
    with get_db(manager.db_path) as conn:
        conn.execute("UPDATE feed_entries SET ip_address = ? WHERE ip_address = ?",
                     (long_form, B))
    before = row_ids(manager)

    # The same address in another spelling is not a change
    result = sync(manager, 1, A, short_form)
    assert (result.ips_added, result.ips_removed) == (0, 0)
    sync(manager, 1, A, short_form, C)

    after = row_ids(manager)
    assert set(after) == {A, C, long_form}
    assert after[A] == before[A] and after[long_form] == before[long_form]


def test_feed_deletion_completes_when_unblock_fails(manager, monkeypatch, caplog):
    sync(manager, 1, A)
    monkeypatch.setattr(manager.rules_engine, "process_unblock", fail)

    manager.delete_feed(1)

    assert stored(manager) == set()
    with get_db(manager.db_path) as conn:
        assert conn.execute("SELECT 1 FROM feeds WHERE id = 1").fetchone() is None
    assert stored(manager, "block_entries") == {A}
    assert "database is locked" in caplog.text
