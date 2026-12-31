"""Loopback addresses can never be blocked, whatever the protected ranges setting holds."""
import pytest

from database import get_db
from services.blocklist_service import BlocklistService
from tests.engine_fakes import make_db, query

LOOPBACK = ["127.0.0.1", "127.255.255.254/32", "127.0.0.0/8", "::1", "::1/128",
            "0.0.0.0/1", "::/64"]  # the last two contain loopback addresses


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = make_db(tmp_path, monkeypatch)
    with get_db(path) as conn:  # the rule must not depend on the setting
        conn.execute("UPDATE app_settings SET protected_ranges = '' WHERE id = 1")
    return path


@pytest.mark.parametrize("value", LOOPBACK)
def test_loopback_is_not_added(db, value):
    service = BlocklistService(db)
    with pytest.raises(ValueError, match="protected range"):
        service.add_ip(value, "u")
    result = service.add_ips_bulk([value, "203.0.113.1"], "u")
    assert result["added"] == [] and "protected range" in result["errors"][0]
    skipping = service.add_ips_bulk([value], "u", skip_invalid=True)
    assert skipping["added"] == [] and len(skipping["skipped"]) == 1
    assert query(db, "SELECT * FROM block_entries") == []


def test_neighbouring_ranges_are_still_accepted(db):
    values = ["126.255.255.255", "128.0.0.1", "::2", "10.0.0.1"]
    assert len(BlocklistService(db).add_ips_bulk(values, "u")["added"]) == len(values)


def test_an_existing_loopback_entry_can_still_be_removed(db):
    with get_db(db) as conn:
        conn.execute("INSERT INTO block_entries (ip_address, added_by) VALUES ('127.0.0.1/32', 't')")
    BlocklistService(db).remove_ip("127.0.0.1")
    assert query(db, "SELECT * FROM block_entries") == []
