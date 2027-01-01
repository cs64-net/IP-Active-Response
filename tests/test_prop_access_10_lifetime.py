"""Property 10: Lifetime bounds and expiry (Requirements 7.1, 7.4, 8.1, 8.3).

Each example creates an API key or registers a honeypot with any Lifetime input
at any time, then uses the secret at later times on a controlled clock. An expiry
is stored in whole seconds, so it counts from the creation second.
"""
from datetime import datetime, timedelta, timezone

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from clock_fake import FakeClock
from conftest import sign_in_session
from database import get_db
from services import guess_limits
from services.honeypot_manager import HoneypotManager

MISSING = object()  # the request names no Lifetime
DAY = 86400

lifetimes = st.one_of(
    st.integers(1, 365),
    st.sampled_from([MISSING, None, True, False, 0, 366, -1, 30.0, 1.5, "30", "", [30], {}]),
    st.integers(),
    st.floats(allow_nan=False, allow_infinity=False),
    st.text(max_size=5),
)
creation_times = st.datetimes(datetime(2000, 1, 1), datetime(2100, 1, 1),
                              timezones=st.just(timezone.utc))
# Seconds before (negative) or after the expiry at which the secret is used
offsets = st.lists(st.one_of(
    st.sampled_from([-7 * DAY - 1, -7 * DAY, -7 * DAY + 1, -1, -0.5, 0, 1]),
    st.integers(-366 * DAY, 30 * DAY)), min_size=1, max_size=5)


def clear_tables():
    with get_db() as conn:
        for table in ("api_keys", "honeypot_instances"):
            conn.execute(f"DELETE FROM {table}")


def count(table):
    with get_db() as conn:
        return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


@settings(max_examples=100, deadline=None)
@given(kind=st.sampled_from(["api key", "honeypot token"]), days=lifetimes,
       created=creation_times, used_at=offsets)
# Both bounds and the default, each read on both sides of the warning and expiry
@example("api key", 1, datetime(2027, 1, 1, tzinfo=timezone.utc), [-1, 0])
@example("honeypot token", 365, datetime(2027, 1, 1, tzinfo=timezone.utc),
         [-7 * DAY - 1, -7 * DAY, -1, 0])
@example("api key", MISSING, datetime(2027, 1, 1, 0, 0, 0, 999999, tzinfo=timezone.utc),
         [-7 * DAY, -0.5])
@example("honeypot token", 366, datetime(2027, 1, 1, tzinfo=timezone.utc), [0])
def test_property_10_lifetime_bounds_and_expiry(app, kind, days, created, used_at):
    """**Validates: Requirements 7.1, 7.4, 8.1, 8.3**"""
    clear_tables()
    guess_limits.credentials.clear()
    try:
        with pytest.MonkeyPatch.context() as monkeypatch:
            clock = FakeClock(created).install(monkeypatch)
            admin = app.test_client()
            with admin.session_transaction() as sess:
                sign_in_session(sess)
                sess["_csrf"] = "t"
            if kind == "api key":
                url, table = "/api/v1/keys", "api_keys"
                body = {"name": "p10", "permissions": ["view"]}
            else:
                url, table = "/honeypot/instances/add", "honeypot_instances"
                body = {"name": "p10", "ip_address": "192.0.2.61", "services": {"ssh": 2222}}
            if days is not MISSING:
                body["lifetime_days"] = days
            response = admin.post(url, json=body, headers={"X-CSRF-Token": "t"})

            if days is not MISSING and not (type(days) is int and 1 <= days <= 365):
                assert response.status_code == 400
                assert count(table) == 0
                return
            assert response.status_code == 200, response.get_data(as_text=True)
            secret = response.get_json()["key" if kind == "api key" else "token"]
            lasts = timedelta(days=30 if days is MISSING else days)
            expiry = created.replace(microsecond=0) + lasts

            client = app.test_client()
            for offset in sorted(used_at):
                wanted = expiry + timedelta(seconds=offset)
                if wanted < clock.now():
                    continue  # before the secret was created
                now = clock.advance((wanted - clock.now()).total_seconds())
                valid = now < expiry
                soon = expiry - now <= timedelta(days=7)
                if kind == "api key":
                    (shown,) = admin.get("/api/v1/keys").get_json()["keys"]
                    use = client.get("/api/v1/honeypot/stats", headers={"X-API-Key": secret})
                else:
                    (shown,) = HoneypotManager(db_path=None).get_all_instances()
                    blocked = count("block_entries")
                    # A heartbeat while valid; an attack, which must block nothing, after
                    use = client.post(
                        "/api/v1/honeypot/alert", headers={"X-Honeypot-Token": secret},
                        json={"logtype": 1001, "src_host": ""} if valid
                        else {"logtype": 4002, "src_host": "203.0.113.9"})
                    assert count("block_entries") == blocked
                assert use.status_code == (200 if valid else 401), (now, expiry)
                assert (shown["expired"], shown["expiring_soon"]) == (not valid, soon), (now, expiry)
    finally:
        clear_tables()
