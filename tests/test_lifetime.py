"""Lifetimes, and the upgrade of API keys and honeypot tokens that predate them."""
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from database import get_db, init_db
from services import clock, lifetime

SCHEMA_A5C30ED = Path(__file__).parent / "fixtures" / "schema_a5c30ed.sql"
NOW = datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc)


def test_a_secret_is_valid_strictly_before_its_expiry():
    expiry = lifetime.expires_at(NOW, 30)
    assert expiry == "2027-01-31 12:00:00"
    end = NOW + timedelta(days=30)
    assert not lifetime.is_expired(expiry, end - timedelta(seconds=1))
    assert lifetime.remaining(expiry, end - timedelta(seconds=1)) == timedelta(seconds=1)
    for later in (end, end + timedelta(days=1)):
        assert lifetime.is_expired(expiry, later)
        assert lifetime.remaining(expiry, later) == timedelta(0)


def test_a_missing_expiry_is_not_valid():
    assert lifetime.is_expired(None, NOW)
    assert lifetime.remaining(None, NOW) == timedelta(0)


@pytest.mark.parametrize("days", [0, 366, -1, 1.5, 30.0, True, "30", None])
def test_only_whole_days_from_1_to_365_are_accepted(days):
    with pytest.raises(ValueError):
        lifetime.expires_at(NOW, days)


def test_upgrade_gives_existing_keys_and_tokens_365_days_once(tmp_path, monkeypatch):
    path = str(tmp_path / "old.db")
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA_A5C30ED.read_text(encoding="utf-8"))
    with conn:
        conn.execute("INSERT INTO api_keys (name, key_hash, key_prefix, created_by) "
                     "VALUES ('old', 'h', 'p', 'admin')")
        conn.execute("INSERT INTO honeypot_instances (name, ip_address, token_hash, "
                     "token_prefix) VALUES ('old', '192.0.2.1', 'h', 'p')")
    conn.close()

    monkeypatch.setattr(clock, "now", lambda: NOW)
    init_db(path)
    # A later run leaves the upgraded values alone, whatever the time then is
    monkeypatch.setattr(clock, "now", lambda: NOW + timedelta(days=100))
    init_db(path)

    with get_db(path) as conn:
        key = conn.execute("SELECT permissions, expires_at FROM api_keys").fetchone()
        token = conn.execute("SELECT token_expires_at FROM honeypot_instances").fetchone()
    assert tuple(key) == ("view,add_ips,delete_ips", "2028-01-01 12:00:00")
    assert token[0] == "2028-01-01 12:00:00"
