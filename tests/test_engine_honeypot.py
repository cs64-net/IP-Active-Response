"""Regression tests for honeypot removal paths (E-24)."""
import threading

import pytest

from database import get_db
from engine_fakes import make_db
from services.honeypot_manager import HoneypotManager

IP = "203.0.113.5/32"


@pytest.fixture
def manager(tmp_path, monkeypatch):
    return HoneypotManager(db_path=make_db(tmp_path, monkeypatch))


def add_instance(manager, n=1):
    return manager.register_instance(f"trap{n}", f"192.0.2.{n}", ["ssh"])["id"]


def alert(manager, instance_id, ip=IP):
    manager.process_alert(instance_id, ip, "ssh", "2024-01-01 00:00:00")


def add_feed_ref(manager, ip=IP):
    with get_db(manager.db_path) as conn:
        conn.execute("INSERT INTO feeds (id, name, url) VALUES (1, 'f', 'https://f.invalid/')")
        conn.execute("INSERT INTO feed_entries (feed_id, ip_address) VALUES (1, ?)", (ip,))


def age(manager, instance_id=None):
    with get_db(manager.db_path) as conn:
        conn.execute("UPDATE honeypot_block_entries SET blocked_at = '2000-01-01 00:00:00'"
                     " WHERE ? IS NULL OR instance_id = ?", (instance_id, instance_id))


def blocked(manager):
    with get_db(manager.db_path) as conn:
        return [r[0] for r in conn.execute("SELECT ip_address FROM block_entries")]


def references(manager):
    with get_db(manager.db_path) as conn:
        return conn.execute("SELECT COUNT(*) FROM honeypot_block_entries").fetchone()[0]


def fail_unblock(manager, monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError("database is locked")
    monkeypatch.setattr(manager.rules_engine, "process_unblock", fail)


def test_expiry_keeps_an_ip_with_a_newer_hit(manager):
    first, second = add_instance(manager, 1), add_instance(manager, 2)
    alert(manager, first)
    alert(manager, second)
    age(manager, first)
    assert manager.run_expiry_check()["expired_count"] == 0
    assert blocked(manager) == [IP]
    age(manager)
    assert manager.run_expiry_check()["expired_ips"] == [IP]
    assert blocked(manager) == [] and references(manager) == 0


@pytest.mark.parametrize("remove", [
    lambda m, i: (age(m), m.run_expiry_check()),
    lambda m, i: m.unblock_ip(IP),
    lambda m, i: m.delete_instance(i),
], ids=["expiry", "manual", "delete"])
def test_removal_keeps_an_ip_a_feed_holds(manager, remove):
    instance_id = add_instance(manager)
    alert(manager, instance_id)
    add_feed_ref(manager)
    remove(manager, instance_id)
    assert blocked(manager) == [IP] and references(manager) == 0


def test_failed_expiry_unblock_is_retried(manager, monkeypatch):
    alert(manager, add_instance(manager))
    age(manager)
    with monkeypatch.context() as patch:
        fail_unblock(manager, patch)
        assert manager.run_expiry_check()["expired_count"] == 0
    assert references(manager) == 1
    assert manager.run_expiry_check()["expired_count"] == 1
    assert blocked(manager) == [] and references(manager) == 0


@pytest.mark.parametrize("remove", [
    lambda m, i: m.unblock_ip(IP),
    lambda m, i: m.delete_instance(i),
], ids=["manual", "delete"])
def test_failed_unblock_keeps_references(manager, monkeypatch, remove):
    instance_id = add_instance(manager)
    alert(manager, instance_id)
    fail_unblock(manager, monkeypatch)
    with pytest.raises(RuntimeError):
        remove(manager, instance_id)
    assert blocked(manager) == [IP] and references(manager) == 1
    assert manager.get_instance(instance_id)


def test_a_repeat_hit_restarts_the_expiry_clock(manager):
    instance_id = add_instance(manager)
    alert(manager, instance_id)
    age(manager)
    alert(manager, instance_id)
    assert manager.run_expiry_check()["expired_count"] == 0
    assert blocked(manager) == [IP] and references(manager) == 1


@pytest.mark.parametrize("remove", [
    lambda m, i: (age(m), m.run_expiry_check()),
    lambda m, i: m.unblock_ip(IP),
    lambda m, i: m.delete_instance(i),
], ids=["expiry", "manual", "delete"])
def test_an_alert_during_an_unblock_leaves_the_ip_blocked(manager, monkeypatch, remove):
    first, second = add_instance(manager, 1), add_instance(manager, 2)
    alert(manager, first)
    other = HoneypotManager(db_path=manager.db_path)  # as another request would
    hit = threading.Thread(target=alert, args=(other, second))
    unblock = manager.rules_engine.process_unblock

    def unblock_then_alert(*args, **kwargs):
        result = unblock(*args, **kwargs)
        hit.start()
        hit.join(0.5)  # the alert waits for the removal to finish
        return result

    monkeypatch.setattr(manager.rules_engine, "process_unblock", unblock_then_alert)
    remove(manager, first)
    hit.join(10)
    assert not hit.is_alive()
    assert blocked(manager) == [IP] and references(manager) == 1
