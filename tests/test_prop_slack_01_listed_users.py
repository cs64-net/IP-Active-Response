"""Property 1: Only listed users change the blocklist.

**Validates: Requirements 2.2**
"""

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from config import Config
from database import get_db, init_db
from services import access_audit
from services.slack import commands
from services.slack import config as slack_config

MEMBER, CHANNEL, SEEDED = "U0LISTED01", "C0CHANNEL1", "198.51.100.1"


@pytest.fixture(scope="module")
def db(tmp_path_factory):
    path = str(tmp_path_factory.mktemp("slack") / "prop.db")
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(Config, "DATABASE_PATH", path)
        init_db(path)
        with get_db(path) as conn:
            conn.execute("INSERT INTO managed_devices (hostname, device_type) "
                         "VALUES ('192.0.2.10', 'linux')")
        yield path


def state(db):
    with get_db(db) as conn:
        return tuple(
            [tuple(row) for row in conn.execute(f"SELECT * FROM {table} ORDER BY id")]
            for table in ("block_entries", "operation_queue", "managed_devices"))


arguments = st.lists(st.one_of(
    st.sampled_from([SEEDED, "203.0.113.5", "2001:db8::1", "all", "1", "note"]),
    st.ip_addresses().map(str), st.text(max_size=12)), max_size=3).map(" ".join)
texts = st.one_of(
    st.tuples(st.sampled_from(["add", "remove", "resync", "status", "help", "ADD"]),
              arguments).map(" ".join),
    st.text(max_size=40))
users = st.one_of(st.just(MEMBER), st.sampled_from(["U0STRANGER", "", MEMBER.lower(),
                                                    MEMBER + "1", MEMBER[:-1]]))
channels = st.sampled_from([CHANNEL, "C0ELSEWHERE", ""])


@settings(max_examples=150, deadline=None,
          suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(text=texts, user=users, channel=channels, enabled=st.booleans(),
       listed=st.booleans(), restriction=st.sampled_from(["", CHANNEL]))
def test_only_listed_users_change_the_blocklist(db, text, user, channel, enabled,
                                                listed, restriction):
    access_audit.clear()
    with get_db(db) as conn:
        conn.execute("DELETE FROM operation_queue")
        conn.execute("DELETE FROM block_entries")
        conn.execute("INSERT INTO block_entries (ip_address, added_by) VALUES (?, 'seed')",
                     (f"{SEEDED}/32",))
        conn.execute("INSERT OR REPLACE INTO slack_settings (id, enabled, allowed_members, "
                     "command_channel) VALUES (1, ?, ?, ?)",
                     (enabled, MEMBER if listed else "", restriction))
    allowed = (enabled and listed and user == MEMBER
               and (not restriction or channel == restriction))
    before = state(db)

    commands.handle({"user_id": user, "channel_id": channel, "text": text}, db)

    if not allowed:
        assert state(db) == before


def test_the_listed_user_can_change_it(db):
    """So that the property does not hold merely because nothing ever changes."""
    with get_db(db) as conn:
        conn.execute("INSERT OR REPLACE INTO slack_settings (id, enabled, allowed_members) "
                     "VALUES (1, 1, ?)", (MEMBER,))
    before = state(db)
    commands.handle({"user_id": MEMBER, "channel_id": CHANNEL, "text": "add 203.0.113.200"}, db)
    assert state(db) != before
    assert slack_config.load(db).allowed_members == {MEMBER}
